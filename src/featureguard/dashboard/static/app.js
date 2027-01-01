(() => {
  const PLANNED_META = {};

  let currentPage = "overview";
  let projectSelected = false;
  let csrfToken = "";
  let verificationOptions = null;
  let lastCreatedRunId = null;
  let currentM10SnapshotId = null;
  let m10NavSeq = 0;

  const $ = (id) => document.getElementById(id);

  function showAlert(msg, kind = "error") {
    const box = $("alert-box");
    box.textContent = msg;
    box.className = `alert ${kind}`;
  }

  function clearAlert() {
    $("alert-box").className = "alert hidden";
  }

  function badgeClass(val) {
    const v = String(val || "").toLowerCase();
    if (["pass", "completed", "implemented", "clear", "ok"].includes(v)) return "ok";
    if (["fail", "invalid", "missing", "error"].includes(v)) return "fail";
    if (["partially_implemented", "unverified", "insufficient_evidence", "blocked_by_spec", "not_evaluable", "ambiguous"].includes(v)) return "warn";
    return "info";
  }

  function friendlyStatus(verdict) {
    const v = String(verdict || "").toLowerCase();
    if (v === "pass") return { label: "Working", tone: "ok" };
    if (v === "fail") return { label: "Problem found", tone: "fail" };
    if (v === "insufficient_evidence") return { label: "Couldn't check", tone: "warn" };
    if (v === "blocked_by_spec") return { label: "Rule unclear", tone: "warn" };
    if (v === "not_evaluable") return { label: "Not proven yet", tone: "warn" };
    return { label: "Not checked", tone: "warn" };
  }

  function summarizeRunCounts(run) {
    const c = run.verdict_counts || {};
    const parts = [];
    if (c.pass) parts.push(`${c.pass} working`);
    if (c.fail) parts.push(`${c.fail} problem${c.fail === 1 ? "" : "s"}`);
    if (c.insufficient_evidence) parts.push(`${c.insufficient_evidence} couldn't check`);
    if (c.blocked_by_spec) parts.push(`${c.blocked_by_spec} unclear`);
    if (c.not_evaluable) parts.push(`${c.not_evaluable} not proven yet`);
    return parts.join(" · ") || "No rules recorded";
  }

  function summarizeRunBanner(run) {
    if (run.is_finished === false || String(run.overall_verdict || "").toLowerCase() === "unfinished") {
      return {
        tone: "info",
        title: "Not finished",
        desc: "This check did not finish, so no result was recorded."
      };
    }
    const c = run.verdict_counts || {};
    const verdict = String(run.overall_verdict || "").toLowerCase();
    const total = Number(run.requirement_count ?? (run.requirements ? run.requirements.length : 0));
    const allPass = Boolean(run.all_rules_pass) && verdict === "pass" && total > 0;
    if (allPass) {
      return {
        tone: "ok",
        title: "All rules working",
        desc: "Every rule passed during this check."
      };
    }
    if (verdict === "fail" || (c.fail || 0) > 0) {
      return {
        tone: "fail",
        title: "Problems found",
        desc: "At least one rule did not match what the app returned."
      };
    }
    if (verdict === "insufficient_evidence" || (c.insufficient_evidence || 0) > 0) {
      return {
        tone: "warn",
        title: "Couldn't check",
        desc: "SpecTrace could not get enough responses from your app to finish checking."
      };
    }
    if (verdict === "blocked_by_spec" || (c.blocked_by_spec || 0) > 0) {
      return {
        tone: "warn",
        title: "Rule unclear",
        desc: "One or more rules need to be clarified before they can be checked."
      };
    }
    return {
      tone: "warn",
      title: "Not proven yet",
      desc: "Some rules were not proven by this check."
    };
  }

  function formatFriendlyDate(iso) {
    if (!iso) return "";
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return String(iso);
    return d.toLocaleString(undefined, { dateStyle: "medium", timeStyle: "short" });
  }

  function describeStatusCode(code, { expected = false } = {}) {
    const n = Number(code);
    if (!Number.isFinite(n)) return expected ? "—" : "No response received";
    if (expected) {
      if (n === 200) return "should allow it (200)";
      if (n === 302) return "should redirect (302)";
      if (n === 401 || n === 403) return `should refuse it (${n})`;
      if (n === 404) return "should be not found (404)";
      if (n >= 500) return "should have an error";
      return `should answer with code ${n}`;
    }
    if (n === 200) return "The app allowed it (200)";
    if (n === 302) return "The app redirected (302)";
    if (n === 401 || n === 403) return `The app refused it (${n})`;
    if (n === 404) return "Not found (404)";
    if (n >= 500) return "The app had an error";
    return `The app answered with code ${n}`;
  }

  function plainAssertionSummary(a) {
    const reason = String(a.reason || "");
    const err = String((a.evidence && a.evidence.error) || "");
    const status = a.evidence ? a.evidence.status_code : null;
    const combined = `${reason} ${err}`.toLowerCase();

    let expected = "—";
    let happened = status !== null && status !== undefined ? describeStatusCode(status) : "No response received";
    let plainNote = "";

    const matchMatched = reason.match(/Observed HTTP status (\d+) matched expected (\d+)/i);
    const matchMismatch = reason.match(/Observed HTTP status (\d+), expected (\d+)/i);
    const matchExpGot = reason.match(/Expected status (\d+), got (\d+)/i);
    if (matchMatched) {
      expected = describeStatusCode(matchMatched[2], { expected: true });
      happened = describeStatusCode(matchMatched[1]);
    } else if (matchMismatch) {
      expected = describeStatusCode(matchMismatch[2], { expected: true });
      happened = describeStatusCode(matchMismatch[1]);
    } else if (matchExpGot) {
      expected = describeStatusCode(matchExpGot[1], { expected: true });
      happened = describeStatusCode(matchExpGot[2]);
    }

    if (
      combined.includes("winerror 10061")
      || combined.includes("connection refused")
      || combined.includes("actively refused")
      || combined.includes("failed to establish a new connection")
    ) {
      happened = "Could not connect";
      plainNote = "Your app was not running or could not be reached.";
    } else if (combined.includes("timed out") || combined.includes("timeout")) {
      happened = "Timed out";
      plainNote = "Your app took too long to answer.";
    } else if (a.redacted_placeholder_observed) {
      plainNote = "Part of the response was hidden for safety, so it could not be checked.";
    }
    return { expected, happened, plainNote };
  }

  function renderPlainRuleCard(r) {
    const st = friendlyStatus(r.verdict);
    const card = document.createElement("div");
    card.className = `rule-card tone-${st.tone}`;
    const displayText = (typeof r.original_text === "string" && r.original_text.trim())
      ? r.original_text.trim()
      : r.title;
    const allAssertions = [...(r.setup_assertions || []), ...(r.target_assertions || [])];
    const showCheckLabel = allAssertions.length > 1;

    let checksHtml = "";
    if (!allAssertions.length) {
      checksHtml = `
        <div class="rule-facts">
          <div class="rule-fact">
            <div class="rule-fact-label">Expected</div>
            <div class="rule-fact-value">Needs more information</div>
          </div>
          <div class="rule-fact">
            <div class="rule-fact-label">What happened</div>
            <div class="rule-fact-value">Not checked automatically</div>
          </div>
        </div>
      `;
    } else {
      checksHtml = `<div class="rule-checks-list">${allAssertions.map((a, idx) => {
        const aSt = friendlyStatus(a.verdict);
        const parsed = plainAssertionSummary(a);
        const noteHtml = parsed.plainNote
          ? `<div class="rule-plain-note">${escapeHtml(parsed.plainNote)}</div>`
          : "";
        return `
          <div class="rule-check-row tone-${aSt.tone}">
            ${showCheckLabel ? `
              <div class="rule-check-head">
                <span class="rule-check-label">Check ${idx + 1}</span>
                <span class="badge ${aSt.tone}">${escapeHtml(aSt.label)}</span>
              </div>
            ` : ""}
            <div class="rule-facts">
              <div class="rule-fact">
                <div class="rule-fact-label">Expected</div>
                <div class="rule-fact-value">${escapeHtml(parsed.expected)}</div>
              </div>
              <div class="rule-fact">
                <div class="rule-fact-label">What happened</div>
                <div class="rule-fact-value">${escapeHtml(parsed.happened)}</div>
              </div>
            </div>
            ${noteHtml}
          </div>
        `;
      }).join("")}</div>`;
    }

    const extraNotes = [];
    if (r.verdict === "not_evaluable" && !allAssertions.some((a) => plainAssertionSummary(a).plainNote)) {
      extraNotes.push("This rule includes a condition that SpecTrace could not check automatically.");
    } else if (r.verdict === "blocked_by_spec" && !allAssertions.some((a) => plainAssertionSummary(a).plainNote)) {
      extraNotes.push("This rule is unclear and needs an answer before it can be checked.");
    }
    const notesHtml = extraNotes
      .map((n) => `<div class="rule-plain-note">${escapeHtml(n)}</div>`)
      .join("");
    const attestedHtml = (r.attested_conditions && r.attested_conditions.length)
      ? r.attested_conditions.map((a) => `
          <div class="attested-box">
            <strong>Confirmed by ${escapeHtml(a.reviewer_id)}, not checked by SpecTrace</strong>
            ${a.claim_text ? ` — ${escapeHtml(a.claim_text)}` : ""}
          </div>
        `).join("")
      : "";

    card.innerHTML = `
      <div class="rule-card-head">
        <h3 class="rule-card-title">${escapeHtml(displayText)}</h3>
        <span class="badge ${st.tone}">${escapeHtml(st.label)}</span>
      </div>
      ${checksHtml}
      ${notesHtml}
      ${attestedHtml}
    `;
    return card;
  }

  async function api(url, opts = {}) {
    const method = String(opts.method || "GET").toUpperCase();
    const headers = { "Content-Type": "application/json", ...(opts.headers || {}) };
    if (["POST", "PUT", "PATCH", "DELETE"].includes(method) && csrfToken) {
      headers["X-SpecTrace-CSRF"] = csrfToken;
    }
    const res = await fetch(url, { ...opts, method, headers });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      const fallback = res.status >= 500
        ? "Something unexpected went wrong. Please try again."
        : `Request failed (${res.status})`;
      throw new Error(data.detail || data.error || fallback);
    }
    return data;
  }

  function setPage(page) {
    currentPage = page;
    clearAlert();
    document.querySelectorAll(".nav-item").forEach((b) => {
      b.classList.toggle("active", b.dataset.page === page);
    });
    document.querySelectorAll(".page").forEach((p) => p.classList.remove("active"));

    if (PLANNED_META[page]) {
      $("page-title").textContent = PLANNED_META[page].title;
      $("planned-title").textContent = PLANNED_META[page].title;
      $("planned-desc").textContent = PLANNED_META[page].desc;
      $("page-planned").classList.add("active");
      return;
    }

    const titles = {
      overview: "Home",
      projects: "Projects",
      requirements: "Requirements",
      "run-saved": "Run saved check",
      "code-intel": "Code Intelligence (Advisory)",
      verification: "New check",
      results: "Past results",
      coverage: "Coverage & Traceability (M18 / M19)",
      reports: "Reports & Evidence"
    };
    const advancedPages = new Set(["projects", "requirements", "run-saved", "code-intel", "coverage", "reports"]);
    if (advancedPages.has(page)) {
      const adv = $("nav-advanced");
      if (adv) adv.open = true;
    }
    $("page-title").textContent = titles[page] || "SpecTrace";
    $(`page-${page}`).classList.add("active");

    if (page === "overview") loadOverview();
    if (page === "requirements") loadRequirementsList();
    if (page === "code-intel") loadCodeIntelSources();
    if (page === "verification") loadWizardStart();
    if (page === "run-saved") loadVerificationOptions();
    if (page === "results") loadRunsList();
    if (page === "coverage") loadCoverageSelectors();
    if (page === "reports") loadReportsPage();
  }

  async function loadHealth() {
    try {
      const h = await api("/api/health");
      csrfToken = h.csrf_token || "";
      $("health-status").textContent = `● ${h.product} (Local)`;
      $("health-status").style.color = "var(--ok)";
    } catch {
      $("health-status").textContent = "● Disconnected";
      $("health-status").style.color = "var(--fail)";
    }
  }

  function renderProjectDetail(proj) {
    const card = $("project-detail-card");
    if (!proj) {
      card.classList.add("hidden");
      $("active-project-label").textContent = "No project workspace selected";
      return;
    }
    $("active-project-label").textContent = `${proj.project_name} — ${proj.root_path}`;
    const dl = $("project-detail-list");
    dl.innerHTML = "";
    const entries = [
      ["Project Name", proj.project_name],
      ["Project ID", proj.project_id],
      ["Schema Version", proj.schema_version],
      ["Location", proj.root_path]
    ];
    for (const [k, v] of entries) {
      const dt = document.createElement("dt");
      dt.textContent = k;
      const dd = document.createElement("dd");
      dd.textContent = String(v);
      dl.append(dt, dd);
    }
    card.classList.remove("hidden");
  }

  async function loadOverview() {
    try {
      const data = await api("/api/overview");
      projectSelected = Boolean(data.project_selected);
      if (!projectSelected) {
        $("overview-empty").classList.remove("hidden");
        $("overview-content").classList.add("hidden");
        renderProjectDetail(null);
        return;
      }
      $("overview-empty").classList.add("hidden");
      $("overview-content").classList.remove("hidden");
      renderProjectDetail(data.project);

      const grid = $("recent-cards");
      grid.innerHTML = "";
      if (!data.recent_runs.length) {
        $("runs-empty").classList.remove("hidden");
        return;
      }
      $("runs-empty").classList.add("hidden");
      for (const r of data.recent_runs) {
        const banner = summarizeRunBanner(r);
        const card = document.createElement("button");
        card.type = "button";
        card.className = `recent-card tone-${banner.tone}`;
        const when = formatFriendlyDate(r.recorded_at) || "Date unknown";
        card.innerHTML = `
          <div class="recent-card-top">
            <span class="recent-card-title">${escapeHtml(when)}</span>
            <span class="badge ${banner.tone}">${escapeHtml(banner.title)}</span>
          </div>
          <div class="recent-card-counts">${escapeHtml(summarizeRunCounts(r))}</div>
          <div class="recent-card-meta">${escapeHtml(r.run_id)}</div>
        `;
        card.addEventListener("click", () => {
          setPage("results");
          loadRunsList(r.run_id);
        });
        grid.appendChild(card);
      }
    } catch (err) {
      showAlert(err.message);
    }
  }

  async function loadRequirementsList() {
    if (!projectSelected) {
      $("reqs-no-project").classList.remove("hidden");
      $("reqs-workspace").classList.add("hidden");
      return;
    }
    $("reqs-no-project").classList.add("hidden");
    $("reqs-workspace").classList.remove("hidden");
    try {
      const data = await api("/api/requirements");
      const sel = $("spec-select");
      sel.innerHTML = "";
      if (!data.specs.length) {
        $("reqs-empty").classList.remove("hidden");
        $("reqs-list").innerHTML = "";
        return;
      }
      $("reqs-empty").classList.add("hidden");
      for (const s of data.specs) {
        const opt = document.createElement("option");
        opt.value = s.name;
        opt.textContent = s.name;
        sel.appendChild(opt);
      }
      await loadRequirementSpec(data.specs[0].name);
    } catch (err) {
      showAlert(err.message);
    }
  }

  async function loadRequirementSpec(specName) {
    try {
      const spec = await api(`/api/requirements/${encodeURIComponent(specName)}`);
      const container = $("reqs-list");
      container.innerHTML = "";
      for (const r of spec.requirements) {
        const card = document.createElement("div");
        card.className = "card req-card";
        const outcomes = r.expected_outcomes
          .map((o) => `<li>${escapeHtml(o.text)} <span class="badge info">${escapeHtml(o.provenance)}</span></li>`)
          .join("");
        const ambs = r.ambiguities
          .map((a) => `<li><strong>${escapeHtml(a.code)}:</strong> ${escapeHtml(a.message)}</li>`)
          .join("");
        card.innerHTML = `
          <h3>
            <code>${escapeHtml(r.requirement_id)}</code>
            <span>${escapeHtml(r.title)}</span>
            <span class="badge ${badgeClass(r.status)}">${escapeHtml(r.status)}</span>
          </h3>
          <div class="req-meta">Action: ${escapeHtml(r.action.text)} (${escapeHtml(r.action.provenance)})</div>
          ${outcomes ? `<div class="helper"><strong>Expected Outcomes</strong><ul class="req-list">${outcomes}</ul></div>` : ""}
          ${ambs ? `<div class="helper"><strong>Open Ambiguities</strong><ul class="req-list">${ambs}</ul></div>` : ""}
        `;
        container.appendChild(card);
      }
    } catch (err) {
      showAlert(err.message);
    }
  }

  function renderKpis(containerId, items) {
    const el = $(containerId);
    el.innerHTML = "";
    for (const [label, value] of items) {
      const card = document.createElement("div");
      card.className = "card kpi";
      card.innerHTML = `<div class="kpi-label">${escapeHtml(label)}</div><div class="kpi-value small">${escapeHtml(value)}</div>`;
      el.appendChild(card);
    }
  }

  function renderTable(containerId, headers, rows, emptyMsg) {
    const el = $(containerId);
    if (!rows.length) {
      el.innerHTML = `<div class="empty-inline">${escapeHtml(emptyMsg)}</div>`;
      return;
    }
    const ths = headers.map((h) => `<th>${escapeHtml(h)}</th>`).join("");
    const trs = rows
      .map((r) => `<tr>${r.map((c) => `<td>${escapeHtml(c)}</td>`).join("")}</tr>`)
      .join("");
    el.innerHTML = `<table class="data-table"><thead><tr>${ths}</tr></thead><tbody>${trs}</tbody></table>`;
  }

  function renderM10Stages(stages) {
    const el = $("ci-m10-stages");
    el.innerHTML = "";
    if (!stages.length) {
      el.innerHTML = '<div class="empty-inline">No stage-level observability details available.</div>';
      return;
    }
    for (const st of stages) {
      const card = document.createElement("div");
      const status = String(st.status || "unknown").toLowerCase();
      card.className = `stage-card stage-${escapeHtml(status)}`;

      let statusBadge = "";
      if (status === "complete") {
        statusBadge = '<span class="badge ok">Complete</span>';
      } else if (status === "incomplete") {
        statusBadge = '<span class="badge warn">Incomplete</span>';
      } else if (status === "skipped") {
        statusBadge = '<span class="badge info">Skipped</span>';
      } else if (status === "not_truncated") {
        statusBadge = '<span class="badge info">Completion Not Exposed</span>';
      } else {
        statusBadge = '<span class="badge info">Unknown</span>';
      }

      const truncBadge =
        st.truncated === true
          ? '<span class="badge fail">Truncated</span>'
          : st.truncated === false
            ? '<span class="badge ok">Not Truncated</span>'
            : '<span class="badge info">Truncation N/A</span>';

      const obsParts = Object.entries(st.observed || {}).map(([k, v]) => `${k}=${v}`);
      const limParts = st.limits
        ? Object.entries(st.limits).map(([k, v]) => `${k}=${v}`)
        : [];
      const diagSummary = st.diagnostics && st.diagnostics.summary;
      const diagCounts = (st.diagnostics && st.diagnostics.counts_by_code) || {};
      const diagExamples = (st.diagnostics && st.diagnostics.examples) || {};
      let diagHtml = "";
      if (diagSummary && Array.isArray(diagSummary.groups) && diagSummary.groups.length) {
        const metaNote = diagSummary.truncated
          ? `<div class="stage-metrics"><strong>Grouped Summary:</strong> showing ${escapeHtml(diagSummary.returned_groups)} of ${escapeHtml(diagSummary.total_groups)} groups (${escapeHtml(diagSummary.omitted_groups)} omitted; raw diagnostics total=${escapeHtml(diagSummary.total_diagnostics)}). Samples are bounded.</div>`
          : `<div class="stage-metrics"><strong>Grouped Summary:</strong> ${escapeHtml(diagSummary.total_groups)} groups from ${escapeHtml(diagSummary.total_diagnostics)} original diagnostics (samples are bounded).</div>`;
        const groupCards = diagSummary.groups.map((g) => {
          const promBadge = g.prominent ? '<span class="badge warn">Limit / Prominent</span>' : "";
          const clsBadge = g.classification ? `<span class="badge info">${escapeHtml(g.classification)}</span>` : "";
          const shownFiles = (g.affected_files || []).length;
          const totalFiles = typeof g.affected_file_total === "number" ? g.affected_file_total : shownFiles;
          const fileLabel = g.affected_files_truncated
            ? `${totalFiles} affected files; showing ${shownFiles}`
            : `${totalFiles} file${totalFiles === 1 ? "" : "s"}`;
          const exItems = (g.representative_examples || []).map((ex) => `<li>${escapeHtml(ex)}</li>`).join("");
          const idNote = (g.sample_diagnostic_ids || []).length
            ? `<div class="helper" style="margin-top:4px;">Sample IDs: <code>${escapeHtml(g.sample_diagnostic_ids.join(", "))}</code></div>`
            : "";
          return `<div class="diag-group ${g.prominent ? "prominent" : ""}">
            <div class="diag-group-head">
              <div><code>${escapeHtml(g.code)}</code> <strong>×${escapeHtml(g.occurrence_count)}</strong> <span class="helper">(${escapeHtml(fileLabel)})</span></div>
              <div class="stage-badges">${promBadge} ${clsBadge}</div>
            </div>
            <details><summary>Representative examples (${escapeHtml((g.representative_examples || []).length)}, bounded sample)</summary><ul class="stage-diags">${exItems}</ul>${idNote}</details>
            ${currentM10SnapshotId ? `<div class="diag-nav-actions"><button type="button" class="diag-btn" data-nav-stage="${escapeHtml(st.stage_id)}" data-nav-group="${escapeHtml(g.group_id)}">View all diagnostics (${escapeHtml(g.occurrence_count)})</button></div><div class="diag-records hidden" id="rec-${escapeHtml(st.stage_id)}-${escapeHtml(g.group_id)}"></div>` : ""}
          </div>`;
        }).join("");
        diagHtml = metaNote + groupCards;
      } else {
        const diagItems = Object.entries(diagCounts).map(([code, cnt]) => {
          const ex = diagExamples[code] ? ` — ${diagExamples[code]}` : "";
          return `<li><code>${escapeHtml(code)}</code>: <strong>${escapeHtml(cnt)}</strong>${escapeHtml(ex)}</li>`;
        });
        diagHtml = diagItems.length ? `<ul class="stage-diags">${diagItems.join("")}</ul>` : "";
      }

      card.innerHTML = `
        <div class="stage-header">
          <div class="stage-title">${escapeHtml(st.display_name || st.stage_id)}</div>
          <div class="stage-badges">${statusBadge} ${truncBadge}</div>
        </div>
        <div class="helper" style="margin-bottom:4px;">${escapeHtml(st.explanation || "")}</div>
        ${obsParts.length ? `<div class="stage-metrics"><strong>Observed:</strong> ${escapeHtml(obsParts.join(", "))}</div>` : ""}
        ${limParts.length ? `<div class="stage-metrics"><strong>Configured Limits:</strong> ${escapeHtml(limParts.join(", "))}</div>` : '<div class="stage-metrics"><strong>Configured Limits:</strong> Not exposed by stage model</div>'}
        ${diagHtml}
      `;
      el.appendChild(card);
    }

    el.querySelectorAll("[data-nav-group]").forEach((btn) => {
      btn.addEventListener("click", () => {
        loadGroupDiagnostics(btn.dataset.navStage, btn.dataset.navGroup, 0);
      });
    });
  }

  async function loadGroupDiagnostics(stageId, groupId, offset) {
    const snapId = currentM10SnapshotId;
    if (!snapId) return;
    const mySeq = ++m10NavSeq;
    const box = document.getElementById(`rec-${stageId}-${groupId}`);
    if (!box) return;
    box.classList.remove("hidden");
    box.textContent = "Loading original diagnostics…";
    try {
      const limit = 25;
      const data = await api(
        `/api/code-intel/deep/${encodeURIComponent(snapId)}/stages/${encodeURIComponent(stageId)}/groups/${encodeURIComponent(groupId)}/diagnostics?offset=${offset}&limit=${limit}`
      );
      // Ignore stale responses if snapshot or navigation changed
      if (mySeq !== m10NavSeq || snapId !== currentM10SnapshotId) return;
      box.innerHTML = "";
      const head = document.createElement("div");
      head.className = "helper";
      head.textContent = `Original records ${data.total ? offset + 1 : 0}–${offset + data.returned} of ${data.total} (indexed by record_index; diagnostic_id is display metadata only).`;
      box.appendChild(head);

      for (const item of data.items) {
        const row = document.createElement("div");
        row.className = "diag-record-row";
        const loc = item.relative_path
          ? `${item.relative_path}${item.line ? `:${item.line}` : ""}`
          : "no location";
        row.innerHTML = `
          <div><code>#${escapeHtml(item.record_index)}</code> <span class="badge info">${escapeHtml(item.severity)}</span> <code>${escapeHtml(item.code)}</code> — ${escapeHtml(loc)}</div>
          <div style="margin-top:2px;">${escapeHtml(item.message)}</div>
          <div class="helper">ID (metadata): <code>${escapeHtml(item.diagnostic_id)}</code></div>
        `;
        if (item.relative_path && item.line && item.line > 0) {
          const srcBtn = document.createElement("button");
          srcBtn.type = "button";
          srcBtn.className = "diag-btn";
          srcBtn.textContent = "View source";
          const srcBox = document.createElement("div");
          srcBox.className = "hidden";
          srcBtn.addEventListener("click", () => loadDiagnosticSource(snapId, stageId, item.record_index, srcBox));
          const act = document.createElement("div");
          act.className = "diag-nav-actions";
          act.appendChild(srcBtn);
          row.appendChild(act);
          row.appendChild(srcBox);
        }
        box.appendChild(row);
      }

      const pager = document.createElement("div");
      pager.className = "diag-nav-actions";
      const prevBtn = document.createElement("button");
      prevBtn.type = "button";
      prevBtn.className = "diag-btn";
      prevBtn.textContent = "Prev";
      prevBtn.disabled = offset <= 0;
      prevBtn.addEventListener("click", () => loadGroupDiagnostics(stageId, groupId, Math.max(0, offset - limit)));
      const nextBtn = document.createElement("button");
      nextBtn.type = "button";
      nextBtn.className = "diag-btn";
      nextBtn.textContent = "Next";
      nextBtn.disabled = !data.has_more;
      nextBtn.addEventListener("click", () => loadGroupDiagnostics(stageId, groupId, offset + limit));
      pager.append(prevBtn, nextBtn);
      box.appendChild(pager);
    } catch (err) {
      if (mySeq !== m10NavSeq || snapId !== currentM10SnapshotId) return;
      box.textContent = err.message;
    }
  }

  async function loadDiagnosticSource(snapId, stageId, recordIndex, container) {
    container.classList.remove("hidden");
    container.textContent = "Loading source excerpt…";
    try {
      const data = await api(
        `/api/code-intel/deep/${encodeURIComponent(snapId)}/stages/${encodeURIComponent(stageId)}/diagnostics/${recordIndex}/source?context=5`
      );
      if (snapId !== currentM10SnapshotId) return;
      container.innerHTML = "";
      const note = document.createElement("div");
      note.className = "helper";
      note.textContent = `[${data.status}] ${data.message || ""}`;
      container.appendChild(note);
      if (Array.isArray(data.lines) && data.lines.length) {
        const pre = document.createElement("pre");
        pre.className = "source-excerpt";
        for (const ln of data.lines) {
          const span = document.createElement("div");
          if (ln.is_target) span.className = "source-line-target";
          span.textContent = `${String(ln.line).padStart(4, " ")} | ${ln.text}`;
          pre.appendChild(span);
        }
        container.appendChild(pre);
      }
    } catch (err) {
      if (snapId !== currentM10SnapshotId) return;
      container.textContent = err.message;
    }
  }

  function renderList(containerId, items, emptyMsg) {
    const el = $(containerId);
    if (!items.length) {
      el.innerHTML = `<li class="empty-inline">${escapeHtml(emptyMsg)}</li>`;
      return;
    }
    el.innerHTML = items.map((i) => `<li>${escapeHtml(i)}</li>`).join("");
  }

  async function loadCodeIntelSources() {
    try {
      const data = await api("/api/code-intel/sources");
      const sel = $("ci-source-select");
      sel.innerHTML = "";
      if (!data.sources.length) {
        $("ci-no-sources").classList.remove("hidden");
        $("ci-controls").classList.add("hidden");
        return;
      }
      $("ci-no-sources").classList.add("hidden");
      $("ci-controls").classList.remove("hidden");
      for (const s of data.sources) {
        const opt = document.createElement("option");
        opt.value = s.source_id;
        opt.textContent = `${s.source_id} (${s.label})`;
        sel.appendChild(opt);
      }

      const specSel = $("ci-spec-select");
      specSel.innerHTML = '<option value="">None</option>';
      if (projectSelected) {
        try {
          const rdata = await api("/api/requirements");
          for (const sp of rdata.specs) {
            const opt = document.createElement("option");
            opt.value = sp.name;
            opt.textContent = sp.name;
            specSel.appendChild(opt);
          }
        } catch {
          // Optional spec selector
        }
      }
    } catch (err) {
      showAlert(err.message);
    }
  }

  async function runCodeIntel(mode) {
    clearAlert();
    const sourceId = $("ci-source-select").value;
    const specName = $("ci-spec-select").value || null;
    if (!sourceId) return;

    $("ci-loading").classList.remove("hidden");
    $("ci-m5-results").classList.add("hidden");
    $("ci-m10-results").classList.add("hidden");
    try {
      const data = await api(`/api/code-intel/${mode}`, {
        method: "POST",
        body: JSON.stringify({ source_id: sourceId, spec_name: specName })
      });
      if (mode === "inspect") {
        renderKpis("ci-m5-kpis", [
          ["Files", data.counts.files],
          ["Routes (M5)", data.counts.routes],
          ["Symbols", data.counts.symbols],
          ["Schemas", data.counts.schemas],
          ["Dependencies", data.counts.dependencies],
          ["Truncated", data.truncated ? "Yes" : "No"]
        ]);
        renderList("ci-m5-files", data.files, "No files reported.");
        renderList("ci-m5-deps", data.dependencies, "No dependencies reported.");
        renderTable(
          "ci-m5-routes",
          ["Method", "Path", "Framework", "Handler", "Location"],
          data.routes.map((r) => [
            r.http_method,
            r.path,
            r.framework,
            r.handler_qualified_name,
            `${r.relative_path}:${r.line_start}`
          ]),
          "No top-level routes discovered by M5."
        );
        renderTable(
          "ci-m5-schemas",
          ["Schema", "File", "Fields"],
          data.schemas.map((s) => [s.name, s.relative_path, s.field_count]),
          "No schemas discovered."
        );
        renderTable(
          "ci-m5-symbols",
          ["Symbol", "Kind", "File"],
          data.symbols.map((s) => [s.name, s.kind, s.relative_path]),
          "No symbols discovered."
        );
        const notes = [
          ...data.issues.map((i) => `[${i.severity}] ${i.code}: ${i.message}`),
          ...data.limitations
        ];
        renderList("ci-m5-issues", notes, "No advisory issues.");
        $("ci-m5-results").classList.remove("hidden");
      } else {
        renderKpis("ci-m10-kpis", [
          ["Modules", data.counts.modules],
          ["Symbols", data.counts.symbols],
          ["Routes (M10)", data.counts.routes],
          ["Call Edges", data.counts.call_graph_edges],
          ["Data-Flow", `${data.counts.data_flow_nodes} / ${data.counts.data_flow_edges}`],
          ["Paths / Complete", `${data.counts.execution_paths} / ${data.complete ? "Yes" : "Partial"}`]
        ]);
        currentM10SnapshotId = data.snapshot_id || null;
        renderM10Stages(data.stages || []);
        renderList("ci-m10-modules", data.modules, "No modules reported.");
        renderTable(
          "ci-m10-paths",
          ["Entry", "Paths", "Truncated"],
          data.execution_summaries.map((p) => [p.entry, p.path_count, p.truncated ? "Yes" : "No"]),
          "No execution-path summaries."
        );
        renderTable(
          "ci-m10-routes",
          ["Method", "Path", "Handler"],
          data.routes.map((r) => [r.method || "—", r.path || "—", r.handler || "—"]),
          "No routes reported."
        );
        renderTable(
          "ci-m10-edges",
          ["Caller", "Callee", "Resolution"],
          data.call_edges.map((e) => [e.caller || "—", e.callee || "—", e.resolution || "—"]),
          "No call-graph edges."
        );
        renderList("ci-m10-warnings", [...data.warnings, ...data.limitations], "No warnings.");
        $("ci-m10-results").classList.remove("hidden");
      }
    } catch (err) {
      showAlert(err.message);
    } finally {
      $("ci-loading").classList.add("hidden");
    }
  }

  function fillSelect(id, items, emptyLabel = "None") {
    const sel = $(id);
    sel.innerHTML = "";
    if (!items.length) {
      const opt = document.createElement("option");
      opt.value = "";
      opt.textContent = emptyLabel;
      sel.appendChild(opt);
      return;
    }
    for (const val of items) {
      const opt = document.createElement("option");
      opt.value = val;
      opt.textContent = val;
      sel.appendChild(opt);
    }
  }

  function updateTargetDisplay() {
    if (!verificationOptions) return;
    const candName = $("ver-cand-cfg").value;
    let url = verificationOptions.default_target_base_url;
    if (candName) {
      const match = verificationOptions.candidates.find((c) => c.candidate_name === candName);
      if (match && match.target_base_url) url = match.target_base_url;
    }
    $("ver-target-display").textContent = url || "(not configured — set in featureguard.json or CandidateConfig)";
  }

  async function loadVerificationOptions() {
    if (!projectSelected) {
      $("rs-no-project").classList.remove("hidden");
      $("rs-workspace").classList.add("hidden");
      return;
    }
    $("rs-no-project").classList.add("hidden");
    $("rs-workspace").classList.remove("hidden");
    try {
      const opts = await api("/api/verification/options");
      verificationOptions = opts;
      fillSelect("ver-spec", opts.specs, "No specs found");
      fillSelect("ver-model", opts.models, "candidate_model");
      fillSelect("ver-approval", opts.approvals, "approval");
      fillSelect("ver-bindings", opts.bindings, "bindings");
      const candSel = $("ver-cand-cfg");
      candSel.innerHTML = '<option value="">Project default target</option>';
      for (const c of opts.candidates) {
        const opt = document.createElement("option");
        opt.value = c.candidate_name;
        opt.textContent = `${c.candidate_name} (${c.target_base_url || "no url"})`;
        candSel.appendChild(opt);
      }
      updateTargetDisplay();
    } catch (err) {
      showAlert(err.message);
    }
  }

  async function loadRunsList(selectRunId = null) {
    if (!projectSelected) {
      $("res-no-project").classList.remove("hidden");
      $("res-workspace").classList.add("hidden");
      return;
    }
    $("res-no-project").classList.add("hidden");
    $("res-workspace").classList.remove("hidden");
    try {
      const data = await api("/api/runs");
      const sel = $("res-run-select");
      sel.innerHTML = "";
      if (!data.runs.length) {
        $("res-empty").classList.remove("hidden");
        $("res-detail").classList.add("hidden");
        return;
      }
      $("res-empty").classList.add("hidden");
      for (const r of data.runs) {
        const opt = document.createElement("option");
        const banner = summarizeRunBanner(r);
        opt.value = r.run_id;
        opt.textContent = `${r.run_id} — ${banner.title}`;
        sel.appendChild(opt);
      }
      const firstFinished = data.runs.find((r) => r.is_finished !== false && r.overall_verdict !== "unfinished");
      const target = selectRunId && data.runs.some((r) => r.run_id === selectRunId)
        ? selectRunId
        : (firstFinished ? firstFinished.run_id : data.runs[0].run_id);
      sel.value = target;
      await loadRunDetail(target);
    } catch (err) {
      showAlert(err.message);
    }
  }

  async function loadRunDetail(runId) {
    if (!runId) return;
    try {
      const run = await api(`/api/runs/${encodeURIComponent(runId)}`);
      $("res-detail").classList.remove("hidden");

      const banner = summarizeRunBanner(run);
      const bannerEl = $("res-banner");
      bannerEl.className = `result-banner tone-${banner.tone}`;
      bannerEl.innerHTML = `
        <div>
          <h2>${escapeHtml(banner.title)}</h2>
          <p>${escapeHtml(banner.desc)}</p>
        </div>
        <div class="result-banner-stats">${escapeHtml(summarizeRunCounts(run))}</div>
      `;

      const plainContainer = $("res-requirements");
      plainContainer.innerHTML = "";
      if (run.is_finished === false || run.overall_verdict === "unfinished") {
        // Never show a verdict card for an unfinished run
      } else {
        for (const r of run.requirements) {
          plainContainer.appendChild(renderPlainRuleCard(r));
        }
      }

      // Technical details (collapsed by default)
      renderKpis("res-kpis", [
        ["Run ID", run.run_id],
        ["Spec ID", run.spec_id || "—"],
        ["Stored M4 Verdict", run.overall_verdict],
        ["Requirements", run.requirements.length],
        ["M19 Sidecar", run.assertion_meta_ref ? "Linked" : "None"],
        ["Model Approval", run.model_approval_verified ? "Verified" : "Not Verified"]
      ]);

      const techContainer = $("res-tech-rules");
      techContainer.innerHTML = "";
      for (const r of run.requirements) {
        const card = document.createElement("div");
        card.className = "card req-card";
        card.style.boxShadow = "none";
        const allAssertions = [...r.setup_assertions, ...r.target_assertions];
        const rows = allAssertions
          .map((a) => {
            const ev = a.evidence
              ? `${a.evidence.sequence_id}${a.evidence.step_id ? ` / ${a.evidence.step_id}` : ""} (HTTP ${a.evidence.status_code ?? "—"})`
              : "No runtime observation";
            const flag = a.redacted_placeholder_observed ? " [redacted]" : "";
            return `<tr>
              <td><code>${escapeHtml(a.assertion_id)}</code></td>
              <td>${escapeHtml(a.claim_ref)}</td>
              <td><span class="badge ${badgeClass(a.verdict)}">${escapeHtml(a.verdict)}</span></td>
              <td>${escapeHtml(a.reason)}${escapeHtml(flag)}</td>
              <td>${escapeHtml(ev)}</td>
            </tr>`;
          })
          .join("");
        const unmapped = r.unmapped_authoritative_claims.length
          ? `<div class="helper" style="margin-top:8px;"><strong>Unmapped Authoritative Claims:</strong> ${escapeHtml(r.unmapped_authoritative_claims.join(", "))}</div>`
          : "";
        const attested = (r.attested_conditions && r.attested_conditions.length)
          ? `<div class="helper" style="margin-top:8px;"><strong>Attested Conditions:</strong><ul>${r.attested_conditions.map((a) => `<li><code>${escapeHtml(a.claim_ref)}</code>: <span class="badge warn">${escapeHtml(a.status_label || `confirmed by reviewer ${a.reviewer_id}, not verified by SpecTrace`)}</span>${a.claim_text ? ` — ${escapeHtml(a.claim_text)}` : ""}</li>`).join("")}</ul></div>`
          : "";
        card.innerHTML = `
          <h3>
            <code>${escapeHtml(r.requirement_id)}</code>
            <span>${escapeHtml(r.title)}</span>
            <span class="badge ${badgeClass(r.implementation_status)}">${escapeHtml(r.implementation_status)}</span>
            <span class="badge ${badgeClass(r.verdict)}">M4: ${escapeHtml(r.verdict)}</span>
          </h3>
          <div class="req-meta">${escapeHtml(r.summary || "Evaluated by M4 Independent Verification Oracle.")}</div>
          ${rows ? `<div class="table-wrap"><table class="data-table"><thead><tr><th>Assertion</th><th>Claim</th><th>Verdict</th><th>Reason</th><th>Evidence</th></tr></thead><tbody>${rows}</tbody></table></div>` : `<div class="empty-inline">No executable assertions mapped for this requirement.</div>`}
          ${attested}
          ${unmapped}
        `;
        techContainer.appendChild(card);
      }

      if (run.diagnostics && run.diagnostics.length) {
        $("res-diagnostics-card").classList.remove("hidden");
        renderList("res-diagnostics", run.diagnostics, "");
      } else {
        $("res-diagnostics-card").classList.add("hidden");
      }
    } catch (err) {
      showAlert(err.message);
    }
  }

  async function loadCoverageSelectors() {
    if (!projectSelected) {
      $("cov-no-project").classList.remove("hidden");
      $("cov-workspace").classList.add("hidden");
      return;
    }
    $("cov-no-project").classList.add("hidden");
    $("cov-workspace").classList.remove("hidden");
    try {
      const [reqs, runs, sources] = await Promise.all([
        api("/api/requirements"),
        api("/api/runs"),
        api("/api/code-intel/sources")
      ]);
      fillSelect("cov-spec", reqs.specs.map((s) => s.name), "No specs found");
      fillSelect("cov-run", runs.runs.map((r) => r.run_id), "No runs found");
      const srcSel = $("cov-source");
      srcSel.innerHTML = '<option value="">None</option>';
      for (const s of sources.sources) {
        const opt = document.createElement("option");
        opt.value = s.source_id;
        opt.textContent = `${s.source_id} (${s.label})`;
        srcSel.appendChild(opt);
      }
    } catch (err) {
      showAlert(err.message);
    }
  }

  async function runCoverageAnalyze() {
    clearAlert();
    const specName = $("cov-spec").value;
    const runName = $("cov-run").value;
    const sourceId = $("cov-source").value || null;
    if (!specName || !runName) {
      showAlert("Select both a specification and a verification run.");
      return;
    }
    $("cov-loading").classList.remove("hidden");
    $("cov-results").classList.add("hidden");
    try {
      const data = await api("/api/coverage/analyze", {
        method: "POST",
        body: JSON.stringify({
          spec_name: specName,
          run_name: runName,
          source_id: sourceId
        })
      });
      renderKpis("cov-kpis", [
        ["Coverage ID", data.coverage_id],
        ["Run ID", data.run_id],
        ["M19 Metadata", String(data.assertion_meta_status).toUpperCase()],
        ["Coverage Gaps", data.gaps.length]
      ]);
      renderKpis("cov-strength-kpis", [
        ["STRONG", data.strength_totals.strong],
        ["MODERATE", data.strength_totals.moderate],
        ["WEAK", data.strength_totals.weak]
      ]);
      renderKpis("cov-sufficiency-kpis", [
        ["SUFFICIENT", data.sufficiency_counts.sufficient ?? 0],
        ["PARTIAL", data.sufficiency_counts.partial ?? 0],
        ["INSUFFICIENT", data.sufficiency_counts.insufficient ?? 0],
        ["UNEXERCISED", data.sufficiency_counts.unexercised ?? 0]
      ]);
      renderTable(
        "cov-requirements",
        ["Requirement", "M4 Verdict", "Status", "Sufficiency", "Assertions (S/M/W)", "Note"],
        data.requirements.map((r) => [
          r.requirement_id,
          String(r.m4_verdict).toUpperCase(),
          r.m4_implementation_status,
          String(r.evidence_sufficiency).toUpperCase(),
          `${r.strong_assertion_count} / ${r.moderate_assertion_count} / ${r.weak_assertion_count}`,
          r.advisory_note || "—"
        ]),
        "No requirements found in coverage matrix."
      );
      renderTable(
        "cov-gaps",
        ["Gap ID", "Certainty", "Category", "Requirement", "Explanation"],
        data.gaps.map((g) => [
          g.gap_id,
          String(g.certainty).toUpperCase(),
          g.kind,
          g.requirement_id || "—",
          g.description
        ]),
        "No coverage gaps identified."
      );
      renderList(
        "cov-warnings",
        [
          `M19 Assertion Metadata Status: ${String(data.assertion_meta_status).toUpperCase()}`,
          ...data.warnings
        ],
        "No warnings."
      );
      $("cov-results").classList.remove("hidden");
    } catch (err) {
      showAlert(err.message);
    } finally {
      $("cov-loading").classList.add("hidden");
    }
  }

  async function loadReportsPage() {
    if (!projectSelected) {
      $("rep-no-project").classList.remove("hidden");
      $("rep-workspace").classList.add("hidden");
      return;
    }
    $("rep-no-project").classList.add("hidden");
    $("rep-workspace").classList.remove("hidden");
    try {
      const [runs, reps] = await Promise.all([
        api("/api/runs"),
        api("/api/reports")
      ]);
      fillSelect("rep-run", runs.runs.map((r) => r.run_id), "No runs found");
      if (!reps.reports.length) {
        $("rep-list-empty").classList.remove("hidden");
        $("rep-list-table").innerHTML = "";
        return;
      }
      $("rep-list-empty").classList.add("hidden");
      const rows = reps.reports
        .map(
          (r) => `<tr>
            <td><code>${escapeHtml(r.filename)}</code></td>
            <td><span class="badge info">${escapeHtml(r.format)}</span></td>
            <td><a class="btn secondary" href="/api/reports/download/${encodeURIComponent(r.filename)}" download>Download</a></td>
          </tr>`
        )
        .join("");
      $("rep-list-table").innerHTML = `<table class="data-table"><thead><tr><th>Filename</th><th>Format</th><th>Action</th></tr></thead><tbody>${rows}</tbody></table>`;
    } catch (err) {
      showAlert(err.message);
    }
  }

  async function generateReport() {
    clearAlert();
    const runName = $("rep-run").value;
    const fmt = $("rep-format").value;
    if (!runName) {
      showAlert("Select a verification run first.");
      return;
    }
    $("rep-loading").classList.remove("hidden");
    $("rep-preview-card").classList.add("hidden");
    try {
      const data = await api("/api/reports/generate", {
        method: "POST",
        body: JSON.stringify({ run_name: runName, format: fmt, overwrite: true })
      });
      $("rep-preview-title").textContent = `Preview: ${data.filename}`;
      $("rep-download-link").href = data.download_url;
      $("rep-download-link").setAttribute("download", data.filename);
      renderKpis("rep-meta-kpis", [
        ["Run ID", data.run_id],
        ["Spec ID", data.spec_id || "—"],
        ["M4 Verdict", data.overall_verdict],
        ["Format", data.format.toUpperCase()]
      ]);
      // Render strictly as plain text (never executable HTML)
      $("rep-preview-text").textContent = data.preview_text;
      $("rep-preview-card").classList.remove("hidden");
      showAlert(`Generated '${data.filename}'.`, "success");
      await loadReportsPage();
    } catch (err) {
      showAlert(err.message);
    } finally {
      $("rep-loading").classList.add("hidden");
    }
  }

  function escapeHtml(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  document.querySelectorAll(".nav-item").forEach((btn) => {
    btn.addEventListener("click", () => setPage(btn.dataset.page));
  });
  document.querySelectorAll("[data-goto]").forEach((btn) => {
    btn.addEventListener("click", () => setPage(btn.dataset.goto));
  });
  $("refresh-btn").addEventListener("click", () => setPage(currentPage));
  $("spec-select").addEventListener("change", (e) => loadRequirementSpec(e.target.value));

  $("open-project-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    clearAlert();
    try {
      const proj = await api("/api/projects/open", {
        method: "POST",
        body: JSON.stringify({ path: $("open-path").value })
      });
      projectSelected = true;
      renderProjectDetail(proj);
      showAlert(`Opened workspace '${proj.project_name}'.`, "success");
    } catch (err) {
      showAlert(err.message);
    }
  });

  $("create-project-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    clearAlert();
    try {
      const proj = await api("/api/projects/create", {
        method: "POST",
        body: JSON.stringify({
          name: $("create-name").value,
          path: $("create-path").value
        })
      });
      projectSelected = true;
      renderProjectDetail(proj);
      showAlert(`Created workspace '${proj.project_name}'.`, "success");
    } catch (err) {
      showAlert(err.message);
    }
  });

  $("ci-run-m5").addEventListener("click", () => runCodeIntel("inspect"));
  $("ci-run-m10").addEventListener("click", () => runCodeIntel("deep"));
  $("cov-analyze-btn").addEventListener("click", runCoverageAnalyze);
  $("rep-generate-btn").addEventListener("click", generateReport);
  $("ver-cand-cfg").addEventListener("change", updateTargetDisplay);
  $("ver-explicit-confirm").addEventListener("change", (e) => {
    $("ver-run-btn").disabled = !e.target.checked;
  });
  $("res-run-select").addEventListener("change", (e) => loadRunDetail(e.target.value));
  $("ver-view-results-btn").addEventListener("click", () => {
    setPage("results");
    if (lastCreatedRunId) loadRunsList(lastCreatedRunId);
  });

  $("ver-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    clearAlert();
    if (!$("ver-explicit-confirm").checked) {
      showAlert("Please confirm before starting the check.");
      return;
    }
    $("ver-loading").classList.remove("hidden");
    $("ver-success").classList.add("hidden");
    try {
      const res = await api("/api/verification/run", {
        method: "POST",
        body: JSON.stringify({
          spec_name: $("ver-spec").value,
          candidate_name: $("ver-model").value || "candidate_model",
          approval_name: $("ver-approval").value || "approval",
          bindings_name: $("ver-bindings").value || null,
          candidate_config_name: $("ver-cand-cfg").value || null,
          run_name: $("ver-run-name").value.trim() || null,
          setup_authorized: $("ver-setup-auth").checked,
          explicit_confirm: true
        })
      });
      lastCreatedRunId = res.run_id;
      const banner = summarizeRunBanner(res);
      $("ver-success-msg").textContent = `Check '${res.run_id}' finished: ${banner.title}.`;
      $("ver-success").classList.remove("hidden");
      showAlert(`Saved check '${res.run_id}'.`, "success");
    } catch (err) {
      showAlert(err.message);
    } finally {
      $("ver-loading").classList.add("hidden");
    }
  });

  // Guided 3-step New check wizard (M29 step 2b part 1)
  let wizardState = {
    specName: null,
    ambiguities: [],
    template: null
  };

  function setWizardStep(step) {
    ["wiz-step-1", "wiz-step-2", "wiz-step-3", "wiz-summary-card"].forEach((id) => {
      $(id).classList.add("hidden");
    });
    if (step === 1) $("wiz-step-1").classList.remove("hidden");
    if (step === 2) $("wiz-step-2").classList.remove("hidden");
    if (step === 3) $("wiz-step-3").classList.remove("hidden");
    if (step === 4) $("wiz-summary-card").classList.remove("hidden");

    const visualStep = step === 4 ? 3 : step;
    [1, 2, 3].forEach((n) => {
      const pill = $(`wiz-pill-${n}`);
      pill.classList.remove("active", "done");
      if (n < visualStep) pill.classList.add("done");
      else if (n === visualStep) pill.classList.add("active");
    });
  }

  async function loadWizardStart() {
    if (!projectSelected) {
      $("ver-no-project").classList.remove("hidden");
      $("ver-workspace").classList.add("hidden");
      return;
    }
    $("ver-no-project").classList.add("hidden");
    $("ver-workspace").classList.remove("hidden");
    if (!wizardState.specName) {
      setWizardStep(1);
    }
    try {
      const info = await api("/api/wizard/models");
      const sel = $("wiz-model-select");
      const statusBox = $("wiz-ollama-status");
      sel.innerHTML = "";
      if (!info.available || !info.models.length) {
        const opt = document.createElement("option");
        opt.value = "";
        opt.textContent = "No model available";
        sel.appendChild(opt);
        statusBox.textContent = info.error || "Your local AI (Ollama) is not running.";
        statusBox.classList.remove("hidden");
        $("wiz-analyze-btn").disabled = true;
      } else {
        for (const m of info.models) {
          const opt = document.createElement("option");
          opt.value = m;
          opt.textContent = m;
          sel.appendChild(opt);
        }
        sel.value = info.default_model || info.models[0];
        statusBox.classList.add("hidden");
        $("wiz-analyze-btn").disabled = false;
      }
    } catch {
      $("wiz-ollama-status").textContent = "Your local AI (Ollama) is not running. Start Ollama and try again.";
      $("wiz-ollama-status").classList.remove("hidden");
      $("wiz-analyze-btn").disabled = true;
    }
  }

  function renderWizardAmbiguities(items) {
    wizardState.ambiguities = items;
    const list = $("wiz-amb-list");
    list.innerHTML = "";
    items.forEach((amb, idx) => {
      const card = document.createElement("div");
      card.className = "wizard-summary-item";
      card.dataset.ambIndex = String(idx);
      card.innerHTML = `
        <div style="font-weight:600; margin-bottom:6px;">${escapeHtml(amb.requirement_id)}: ${escapeHtml(amb.question_for_user || amb.message || "Please clarify this rule.")}</div>
        <div class="two-col" style="margin-top:8px;">
          <div>
            <label for="wiz-amb-ans-${idx}">Your answer</label>
            <input id="wiz-amb-ans-${idx}" type="text" placeholder="Type your answer" />
          </div>
          <div>
            <label for="wiz-amb-field-${idx}">Which part is this about?</label>
            <select id="wiz-amb-field-${idx}">
              <option value="">Choose...</option>
              <option value="expected_outcomes">Expected result</option>
              <option value="preconditions">What must happen first</option>
              <option value="constraints">Condition or limit</option>
              <option value="action">Action</option>
              <option value="actor">Who does it</option>
            </select>
            <div class="helper" style="margin-top:4px; margin-bottom:0; font-size:0.8rem;">Example: choose “Expected result” for what status comes back, or “What must happen first” for login or setup.</div>
          </div>
        </div>
        <div style="display:flex; flex-wrap:wrap; justify-content:space-between; align-items:center; gap:10px; margin-top:10px;">
          <label class="checkbox-row">
            <input id="wiz-amb-resolved-${idx}" type="checkbox" />
            <span>I've answered this</span>
          </label>
          <button id="wiz-amb-complete-${idx}" class="btn secondary" type="button" style="font-size:0.84rem; padding:6px 12px;">Nothing to add - the rule is complete as written</button>
        </div>
      `;
      list.appendChild(card);

      $(`wiz-amb-complete-${idx}`).addEventListener("click", () => {
        $(`wiz-amb-ans-${idx}`).value = "No other conditions apply";
        $(`wiz-amb-field-${idx}`).value = "preconditions";
        $(`wiz-amb-resolved-${idx}`).checked = true;
      });
    });
  }

  async function loadWizardChecksTemplate(specName) {
    const tpl = await api(`/api/wizard/checks/template/${encodeURIComponent(specName)}`);
    wizardState.template = tpl;
    const list = $("wiz-checks-list");
    list.innerHTML = "";
    tpl.checks.forEach((entry, idx) => {
      const card = document.createElement("div");
      card.className = "wizard-summary-item";
      card.dataset.checkIndex = String(idx);
      if (!entry.checkable) {
        card.innerHTML = `
          <div style="display:flex; justify-content:space-between; gap:10px; align-items:flex-start;">
            <strong>${escapeHtml(entry.requirement_text)}</strong>
            <span class="badge warn">Cannot check yet</span>
          </div>
          <div class="helper" style="margin-top:8px; margin-bottom:0;">${escapeHtml(entry.not_checkable_reason || "This rule is not ready to check.")}</div>
        `;
        list.appendChild(card);
        return;
      }
      const hintHtml = entry.suggested_status
        ? `<div class="wizard-hint">Hint: rule mentions ${escapeHtml(entry.suggested_status)}</div>`
        : "";
      card.innerHTML = `
        <div style="display:flex; justify-content:space-between; gap:10px; align-items:flex-start; margin-bottom:10px;">
          <strong>${escapeHtml(entry.requirement_text)}</strong>
          <select id="wiz-chk-decision-${idx}" style="width:auto; min-width:160px;">
            <option value="check">Check this rule</option>
            <option value="skip">Skip this rule</option>
          </select>
        </div>
        <div id="wiz-chk-fields-${idx}">
          <div class="wizard-req-grid">
            <div>
              <label for="wiz-chk-method-${idx}">Method</label>
              <select id="wiz-chk-method-${idx}">
                <option value="">Choose...</option>
                <option value="GET">GET</option>
                <option value="POST">POST</option>
                <option value="PUT">PUT</option>
                <option value="PATCH">PATCH</option>
                <option value="DELETE">DELETE</option>
              </select>
            </div>
            <div>
              <label for="wiz-chk-path-${idx}">Path</label>
              <input id="wiz-chk-path-${idx}" type="text" placeholder="/student" />
            </div>
            <div>
              <label for="wiz-chk-status-${idx}">Expected status</label>
              <select id="wiz-chk-status-${idx}">
                <option value="">Choose…</option>
                <option value="200">200 — Allow it</option>
                <option value="302">302 — Redirect</option>
                <option value="401">401 — Refuse (not logged in)</option>
                <option value="403">403 — Refuse (not allowed)</option>
                <option value="404">404 — Not found</option>
                <option value="other">Other code</option>
              </select>
              <input id="wiz-chk-status-other-${idx}" type="number" min="100" max="599" placeholder="e.g. 201" class="hidden" style="margin-top:6px;" />
              ${hintHtml}
            </div>
          </div>
          <details class="wizard-extra">
            <summary>More options (query, headers, body)</summary>
            <div class="form" style="margin-top:10px;">
              <div>
                <label for="wiz-chk-query-${idx}">Query text (optional, e.g. action=REJECTED)</label>
                <input id="wiz-chk-query-${idx}" type="text" placeholder="key=value" />
              </div>
              <div>
                <label for="wiz-chk-headers-${idx}">Headers (optional, Name: Value per line)</label>
                <textarea id="wiz-chk-headers-${idx}" rows="2" placeholder="Accept: application/json"></textarea>
              </div>
              <div>
                <label for="wiz-chk-body-${idx}">Request body (optional)</label>
                <textarea id="wiz-chk-body-${idx}" rows="2" placeholder="Leave blank for none"></textarea>
              </div>
            </div>
          </details>
        </div>
      `;
      list.appendChild(card);

      const decSel = $(`wiz-chk-decision-${idx}`);
      decSel.addEventListener("change", () => {
        $(`wiz-chk-fields-${idx}`).classList.toggle("hidden", decSel.value === "skip");
      });
      const stSel = $(`wiz-chk-status-${idx}`);
      stSel.addEventListener("change", () => {
        $(`wiz-chk-status-other-${idx}`).classList.toggle("hidden", stSel.value !== "other");
      });
    });
    setWizardStep(3);
  }

  function parseWizardQuery(raw) {
    const trimmed = String(raw || "").trim();
    if (!trimmed) return { ok: true, value: {} };
    const out = {};
    const parts = trimmed.split(/[&\r\n]+/).map((s) => s.trim()).filter(Boolean);
    for (const part of parts) {
      const eq = part.indexOf("=");
      if (eq <= 0) {
        return { ok: false, error: `Query line "${part}" must look like key=value.` };
      }
      const key = part.slice(0, eq).trim();
      const val = part.slice(eq + 1).trim();
      if (!key) {
        return { ok: false, error: `Query line "${part}" is missing a key.` };
      }
      out[key] = val;
    }
    return { ok: true, value: out };
  }

  function parseWizardHeaders(raw) {
    const trimmed = String(raw || "").trim();
    if (!trimmed) return { ok: true, value: {} };
    const out = {};
    const lines = trimmed.split(/\r?\n/).map((s) => s.trim()).filter(Boolean);
    for (const line of lines) {
      const col = line.indexOf(":");
      if (col <= 0) {
        return { ok: false, error: `Header line "${line}" must look like Name: Value.` };
      }
      const key = line.slice(0, col).trim();
      const val = line.slice(col + 1).trim();
      if (!key) {
        return { ok: false, error: `Header line "${line}" is missing a header name.` };
      }
      out[key] = val;
    }
    return { ok: true, value: out };
  }

  function renderWizardSummary() {
    const tpl = wizardState.template;
    if (!tpl) return;
    const summaryList = $("wiz-summary-list");
    summaryList.innerHTML = "";
    const problems = [];

    tpl.checks.forEach((entry, idx) => {
      if (!entry.checkable) return;
      const decision = $(`wiz-chk-decision-${idx}`).value;
      const item = document.createElement("div");
      item.className = "wizard-summary-item";
      if (decision === "skip") {
        item.innerHTML = `<strong>${escapeHtml(entry.requirement_text)}</strong><div class="helper" style="margin:6px 0 0;">Skipped</div>`;
      } else {
        const ruleLabel = entry.requirement_id || `Rule ${idx + 1}`;
        const method = $(`wiz-chk-method-${idx}`).value;
        const path = $(`wiz-chk-path-${idx}`).value.trim();
        const stVal = $(`wiz-chk-status-${idx}`).value;
        const finalStatus = stVal === "other" ? $(`wiz-chk-status-other-${idx}`).value.trim() : stVal;
        const rawQuery = $(`wiz-chk-query-${idx}`).value;
        const rawHeaders = $(`wiz-chk-headers-${idx}`).value;
        const rawBody = $(`wiz-chk-body-${idx}`).value.trim();

        const missing = [];
        if (!method) missing.push("method");
        if (!path) missing.push("path");
        else if (!path.startsWith("/")) missing.push("path starting with '/'");
        if (!finalStatus || Number.isNaN(Number(finalStatus)) || Number(finalStatus) < 100 || Number(finalStatus) > 599) {
          missing.push("expected status (100–599)");
        }
        if (missing.length) {
          problems.push(`${ruleLabel} is missing: ${missing.join(", ")}.`);
        }

        const qParsed = parseWizardQuery(rawQuery);
        if (!qParsed.ok) problems.push(`${ruleLabel}: ${qParsed.error}`);
        const hParsed = parseWizardHeaders(rawHeaders);
        if (!hParsed.ok) problems.push(`${ruleLabel}: ${hParsed.error}`);

        const queryText = qParsed.ok && Object.keys(qParsed.value).length
          ? Object.entries(qParsed.value).map(([k, v]) => `${k}=${v}`).join(", ")
          : "none";
        const headersText = hParsed.ok && Object.keys(hParsed.value).length
          ? Object.entries(hParsed.value).map(([k, v]) => `${k}: ${v}`).join(", ")
          : "none";
        const bodyText = rawBody || "none";
        const expLabel = finalStatus ? describeStatusCode(Number(finalStatus), { expected: true }) : "none";

        item.innerHTML = `
          <strong>${escapeHtml(entry.requirement_text)}</strong>
          <div class="rule-facts" style="margin-top:10px;">
            <div class="rule-fact"><div class="rule-fact-label">Method</div><div class="rule-fact-value">${escapeHtml(method || "none")}</div></div>
            <div class="rule-fact"><div class="rule-fact-label">Path</div><div class="rule-fact-value"><code>${escapeHtml(path || "none")}</code></div></div>
            <div class="rule-fact"><div class="rule-fact-label">Expected status</div><div class="rule-fact-value">${escapeHtml(expLabel)}</div></div>
            <div class="rule-fact"><div class="rule-fact-label">Query</div><div class="rule-fact-value">${escapeHtml(queryText)}</div></div>
            <div class="rule-fact"><div class="rule-fact-label">Headers</div><div class="rule-fact-value">${escapeHtml(headersText)}</div></div>
            <div class="rule-fact"><div class="rule-fact-label">Body</div><div class="rule-fact-value">${escapeHtml(bodyText)}</div></div>
          </div>
        `;
      }
      summaryList.appendChild(item);
    });

    if (problems.length) {
      showAlert(problems.join(" "));
      return;
    }
    clearAlert();
    setWizardStep(4);
  }

  $("wiz-rules-form").addEventListener("submit", async (e) => {
    e.preventDefault();
    clearAlert();
    const rulesText = $("wiz-rules-text").value.trim();
    if (!rulesText) {
      showAlert("Write at least one rule before continuing.");
      return;
    }
    $("wiz-analyzing").classList.remove("hidden");
    $("wiz-analyze-btn").disabled = true;
    try {
      const res = await api("/api/wizard/requirements/analyze", {
        method: "POST",
        body: JSON.stringify({
          rules_text: rulesText,
          model: $("wiz-model-select").value || null
        })
      });
      wizardState.specName = res.spec_name;
      if (res.ambiguity_count > 0) {
        renderWizardAmbiguities(res.ambiguities);
        setWizardStep(2);
      } else {
        await loadWizardChecksTemplate(res.spec_name);
      }
    } catch (err) {
      showAlert(err.message);
    } finally {
      $("wiz-analyzing").classList.add("hidden");
      $("wiz-analyze-btn").disabled = false;
    }
  });

  $("wiz-save-clarify-btn").addEventListener("click", async () => {
    clearAlert();
    const answers = wizardState.ambiguities.map((amb, idx) => ({
      clarification_id: amb.clarification_id,
      requirement_id: amb.requirement_id,
      question: amb.question_for_user || amb.message || "",
      answer: $(`wiz-amb-ans-${idx}`).value.trim(),
      target_field: $(`wiz-amb-field-${idx}`).value,
      resolved: $(`wiz-amb-resolved-${idx}`).checked
    }));

    const issues = [];
    answers.forEach((a, idx) => {
      const label = a.requirement_id || `Question ${idx + 1}`;
      if (a.answer && !a.resolved) {
        issues.push(`${label}: you typed an answer but did not tick "I've answered this".`);
      } else if (a.resolved && !a.answer) {
        issues.push(`${label}: ticked without an answer.`);
      } else if (a.resolved && !a.target_field) {
        issues.push(`${label}: please choose which part this is about.`);
      }
    });
    if (issues.length) {
      showAlert(issues.join(" "));
      return;
    }
    if (!answers.some((a) => a.resolved)) {
      showAlert("Answer at least one question and tick \"I've answered this\" before saving.");
      return;
    }

    try {
      const res = await api(`/api/wizard/requirements/${encodeURIComponent(wizardState.specName)}/clarify`, {
        method: "POST",
        body: JSON.stringify({ answers })
      });
      wizardState.specName = res.spec_name;
      if (res.ambiguity_count > 0) {
        renderWizardAmbiguities(res.ambiguities);
        showAlert("Saved your answers. Please answer the remaining unclear points.", "success");
      } else {
        await loadWizardChecksTemplate(res.spec_name);
      }
    } catch (err) {
      showAlert(err.message);
    }
  });

  $("wiz-back-to-1").addEventListener("click", () => {
    wizardState = { specName: null, ambiguities: [], template: null };
    clearAlert();
    setWizardStep(1);
  });
  $("wiz-restart-btn").addEventListener("click", () => {
    wizardState = { specName: null, ambiguities: [], template: null };
    clearAlert();
    setWizardStep(1);
  });
  $("wiz-summary-btn").addEventListener("click", renderWizardSummary);
  $("wiz-edit-step-3").addEventListener("click", () => setWizardStep(3));

  loadHealth();
  loadOverview();
})();
