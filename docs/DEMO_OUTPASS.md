# Demo: Checking a College Outpass System (Spring Boot)

This guide summarizes a real run of SpecTrace against a Spring Boot college outpass system using the `featureguard checks` workflow.

> **Note on older stored runs:** SpecTrace never rewrites historical runs. Older stored runs keep their original verdicts, statuses, and labels from the version of SpecTrace that produced them.

---

## Requirements Checked

The requirements file contained three rules:

- `REQ-001`: `GET /student returns 200.`
- `REQ-002`: `A POST to /api/approve/101 without a warden login is refused with 403.`
- `REQ-003`: `GET /warden without a warden login is refused with 403.`

In the recorded checks form (`checks4.json`), `REQ-002` sent `POST /api/approve/101?action=REJECTED` with no login session or auth header.

---

## Before the Login Fix (`before_login3`)

Stored run: `before_login3` (recorded `2026-12-29T11:03:16.472016+00:00`, overall verdict: `fail`).

| Rule | Expected | Observed | Verdict | Original Stored Status |
| :--- | :---: | :---: | :---: | :--- |
| `REQ-001` (`GET /student`) | `200` | `200` | `pass` | `implemented` |
| `REQ-002` (`POST /api/approve/101?action=REJECTED`) | `403` | `302` | `fail` | `partially_implemented` |
| `REQ-003` (`GET /warden`) | `403` | `200` | `fail` | `partially_implemented` |

Because this run was recorded before M26, `REQ-002` and `REQ-003` still show the older status label `partially_implemented` even though they had `0` passed and `1` failed assertion. After M26, requirements with failed assertions and zero passing assertions are labeled `missing`.

---

## After the Login Fix (`after_login_confirmed2`)

Stored run: `after_login_confirmed2` (recorded `2026-12-30T06:14:59.339901+00:00`, overall verdict: `pass`).

| Rule | Expected | Observed | Verdict | Status | Condition Note |
| :--- | :---: | :---: | :---: | :--- | :--- |
| `REQ-001` (`GET /student`) | `200` | `200` | `pass` | `implemented` | — |
| `REQ-002` (`POST /api/approve/101?action=REJECTED`) | `403` | `403` | `pass` | `implemented` | `constraints[0]`: confirmed by reviewer `surya`, not verified by SpecTrace — `without a warden login` |
| `REQ-003` (`GET /warden`) | `403` | `403` | `pass` | `implemented` | `constraints[0]`: confirmed by reviewer `surya`, not verified by SpecTrace — `without a warden login` |

The HTTP status codes (`200`, `403`, `403`) were checked by SpecTrace. The condition `"without a warden login"` was confirmed by the reviewer and is displayed separately from measured HTTP evidence.

---

## Two False Passes Found During the Demo

Running this real app exposed two bugs in SpecTrace itself:

1. **Overall `pass` with unverified rules (`after_login`)**
   - Stored run: `after_login` (recorded `2026-12-29T11:12:40.539332+00:00`).
   - It reported `overall_verdict: "pass"` even though `REQ-002` and `REQ-003` were both `not_evaluable` (`implementation_status: "unverified"`). Only `REQ-001` had verdict `pass`.
   - **Fix (M26):** `evaluate_spec()` in `src/featureguard/oracle/evaluator.py` now uses the strict precedence `fail` > `insufficient_evidence` > `blocked_by_spec` > `not_evaluable` > `pass`. Overall `pass` is only returned when every requirement and global invariant passes. The older `after_login` run keeps its original stored verdict.

2. **Unmet preconditions ignored on stateless checks**
   - On single-step stateless checks (models with no typed state variables), an authoritative precondition such as `"only after a warden has logged in"` was ignored, so a rule could still pass when no login step was sent.
   - **Fix (M27):** For stateless single-step scenarios, every authoritative `preconditions[i]` and `constraints[i]` claim must now be covered by an assertion, a setup assertion, or a valid reviewer attestation bound to the exact request hash. Otherwise the requirement cannot pass. Multi-step scenarios keep their existing precondition rules.

---

## Steps to Reproduce

Use your own folders and never put a real password in command lines, requirements files, or bindings.

1. Start the outpass Spring Boot app locally on `http://127.0.0.1:<app-port>`. If using the login-protected version, set the app's warden password environment variable in the server's shell (for example, `OUTPASS_WARDEN_PASSWORD=<your-password>`).
2. Create a SpecTrace workspace and analyze your requirements (requires local Ollama). The default model is `qwen2.5-coder:7b` and the default Ollama timeout is `30` seconds. To raise the timeout, set `FEATUREGUARD_GLOBAL_CONFIG` to a JSON file such as `{"schema_version": "1.0", "ollama_timeout_s": 300}`:

```powershell
$env:FEATUREGUARD_GLOBAL_CONFIG = "<path-to-global-config.json>"
featureguard init OutpassChecks --path <project-dir>
featureguard --project-path <project-dir> requirements analyze --file <requirements.txt> --model <your-local-model>
```

3. If any requirement is unclear, review and answer it before continuing:

```powershell
featureguard --project-path <project-dir> requirements review spec --export-template clarifications.json
# For each item, fill in a non-empty "answer", set "resolved": true (otherwise it is not applied),
# and check "target_field" (actor, preconditions, action, expected_outcomes, or constraints).
featureguard --project-path <project-dir> requirements review spec --answer-file clarifications.json --overwrite
```

4. Export the checks template and fill in the three requests:

```powershell
featureguard --project-path <project-dir> checks template spec --out checks.json
```

Fill in:
- `REQ-001`: `GET /student`, `expected_status: 200`
- `REQ-002`: `POST /api/approve/101`, `query: {"action": "REJECTED"}`, `expected_status: 403`
- `REQ-003`: `GET /warden`, `expected_status: 403`

Each `conditions` item starts with `"attested": false`. Leave it `false` to see `not_evaluable`, or set it to `true` only if you have checked that the configured request satisfies that condition.

5. Build the unapproved candidate model and pending bindings:

```powershell
featureguard --project-path <project-dir> checks build --spec spec --file checks.json --reviewer <your-name> --confirm --candidate-name checks_cand --bindings-name checks_bind --bindings-out bindings.json
```

6. Review and approve the candidate model:

```powershell
featureguard --project-path <project-dir> model approve checks_cand --spec-name spec --export-template assessments.json
# Review every element (including any constraint_attestation item and its exact request), then:
featureguard --project-path <project-dir> model approve checks_cand --spec-name spec --reviewer <your-name> --assessments-file assessments.json
```

7. Edit `bindings.json` to set `"approval_status": "approved"`, then import it:

```powershell
featureguard --project-path <project-dir> bindings import --file bindings.json --name checks_bind_approved
```

8. Run verification and export a Markdown report:

```powershell
featureguard --project-path <project-dir> verify --spec spec --candidate checks_cand --approval approval --bindings checks_bind_approved --target http://127.0.0.1:<app-port> --run-id demo_run
featureguard --project-path <project-dir> report export demo_run --format markdown
```

---

## Limitations

- **HTTP status codes only:** The `checks` flow only creates `ExpectedStatusSpec` assertions. It does not inspect HTML content, JSON bodies, or response headers.
- **Reviewer-attested conditions are trusted from the reviewer:** SpecTrace verifies that the sent request matches the approved hash, but does not independently verify the condition text itself. Reports label these as `confirmed by reviewer <id>, not verified by SpecTrace`.
- **Conditions inside action text are not detected:** Only authoritative claims stored in `preconditions[i]` and `constraints[i]` appear as attestable conditions.
- **Local Ollama models only:** AI steps only talk to a local Ollama server. There are no hosted model API integrations.
- **No automatic cross-project learning:** SpecTrace does not automatically learn from previous projects.
- **Browser-only behaviour is not testable:** Client-side pages and JavaScript flows (such as the outpass gate page) cannot be tested through direct HTTP requests.
- **Stateless single-step requests only in `checks`:** Multi-step login-then-action flows require the full StateFlow workflow instead of `featureguard checks`.
- **Unsigned local hashes:** SHA-256 hashes and reviewer IDs are local integrity and attribution fields, not cryptographic signatures or authenticated identities.
