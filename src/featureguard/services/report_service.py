"""Secret-safe report export service (M8.2)."""

from pathlib import Path
import re

from featureguard.explainer import sanitize_evidence_text
from featureguard.project import (
    ArtifactCategory,
    FEATUREGUARD_COMPAT_VERSION,
    ProjectError,
    ProjectNotFoundError,
    open_project,
    save_artifact,
    write_atomic_json_file,
)
from featureguard.services.errors import ServiceNotFoundError, ServiceValidationError
from featureguard.services.models import DOMAIN_SERIALIZATION_VERSION, RunRecord
from featureguard.services.serialization import serialize_run_record
from featureguard.services.verdict_explainer import explain_verification_report
from featureguard.services.verification_service import VerificationService

_SAFE_REPORT_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")


def _safe_text(text: str, max_chars: int = 500) -> str:
    sanitized, _ = sanitize_evidence_text(text, max_chars=max_chars)
    cleaned = "".join(ch for ch in sanitized if ch in ("\n", "\t") or ord(ch) >= 32)
    return cleaned.replace("`", "'")


class ReportService:
    """Application service for exporting JSON and sanitized Markdown verification reports."""

    def __init__(
        self,
        verification_service: VerificationService | None = None,
    ) -> None:
        self._verification_service = verification_service or VerificationService()

    def list_reports(self, project_root: str | Path) -> tuple[str, ...]:
        """List exported report filenames in the project's reports directory."""
        try:
            handle = open_project(project_root)
        except ProjectNotFoundError as exc:
            raise ServiceNotFoundError(str(exc)) from exc
        except ProjectError as exc:
            raise ServiceValidationError(str(exc)) from exc

        reports_dir = (handle.root_path / ArtifactCategory.REPORTS.value).resolve()
        if not reports_dir.is_dir():
            return ()
        return tuple(
            sorted(
                p.name
                for p in reports_dir.iterdir()
                if p.is_file() and not p.name.startswith(".")
            )
        )

    @staticmethod
    def _resolve_output_path(
        project_root: Path,
        output_path: str | Path,
        *,
        expected_suffix: str,
    ) -> Path:
        root_resolved = project_root.resolve()
        reports_dir = (root_resolved / ArtifactCategory.REPORTS.value).resolve()
        raw = Path(output_path)
        if not str(output_path).strip():
            raise ServiceValidationError("Report output path cannot be empty.")
        if ".." in raw.parts:
            raise ServiceValidationError(
                "Report output path must not contain '..' traversal segments."
            )
        candidate = (raw if raw.is_absolute() else (reports_dir / raw)).resolve()
        try:
            candidate.relative_to(root_resolved)
        except ValueError as exc:
            raise ServiceValidationError(
                "Report output path escapes the project workspace."
            ) from exc
        if candidate.suffix.lower() != expected_suffix:
            raise ServiceValidationError(
                f"Report output path must end with {expected_suffix!r}."
            )
        candidate.parent.mkdir(parents=True, exist_ok=True)
        return candidate

    def export_run_json(
        self,
        project_root: str | Path,
        run_name: str,
        *,
        report_name: str | None = None,
        output_path: str | Path | None = None,
        overwrite: bool = False,
    ) -> Path:
        """Export a persisted RunRecord as a structured JSON report artifact."""
        try:
            handle = open_project(project_root)
        except ProjectNotFoundError as exc:
            raise ServiceNotFoundError(str(exc)) from exc
        except ProjectError as exc:
            raise ServiceValidationError(str(exc)) from exc

        record = self._verification_service.load_run(handle.root_path, run_name)
        payload = {
            "featureguard_version": FEATUREGUARD_COMPAT_VERSION,
            "schema_version": DOMAIN_SERIALIZATION_VERSION,
            "run_record": serialize_run_record(record),
            "verdict_summary": explain_verification_report(record),
        }

        if output_path is not None:
            target = self._resolve_output_path(
                handle.root_path, output_path, expected_suffix=".json"
            )
            try:
                write_atomic_json_file(target, payload, overwrite=overwrite)
            except ProjectError as exc:
                raise ServiceValidationError(str(exc)) from exc
            return target

        target_name = report_name or f"{run_name}_report"
        try:
            return save_artifact(
                handle.root_path,
                ArtifactCategory.REPORTS,
                target_name,
                payload,
                schema_version=DOMAIN_SERIALIZATION_VERSION,
                overwrite=overwrite,
            )
        except ProjectError as exc:
            raise ServiceValidationError(str(exc)) from exc

    def render_run_markdown(self, record: RunRecord) -> str:
        """Render a secret-safe Markdown report separating M4 verdicts from M7.5B explanation."""
        cand_label = (
            f"{_safe_text(record.candidate_id, 80)} (v{record.candidate_version})"
            if record.candidate_id
            else "N/A"
        )
        lines: list[str] = [
            f"# FeatureGuard Verification Report: {_safe_text(record.workflow_id, 120)}",
            "",
            f"- **FeatureGuard Version**: `{FEATUREGUARD_COMPAT_VERSION}`",
            f"- **Project ID**: `{_safe_text(record.project_id, 80)}`",
            f"- **Workflow Status**: `{record.status.value}`",
            f"- **Spec ID**: `{_safe_text(record.spec_id or 'N/A', 80)}`",
            f"- **Candidate**: `{cand_label}`",
            f"- **Model Approval Verified**: `{record.model_approval_verified}`",
            f"- **Recorded At**: `{record.recorded_at.isoformat()}`",
            "",
            "## AUTHORITATIVE VERIFICATION RESULTS",
        ]

        verdict_summary = explain_verification_report(record)
        report = record.verification_report
        if report is None:
            lines.append("No M4 verification report was produced for this run.")
        else:
            lines.extend(
                [
                    f"- **Report ID**: `{_safe_text(report.report_id, 80)}`",
                    f"- **Overall Verdict**: `{report.overall_verdict.value}`",
                    f"- **Global Invariants**: `{len(report.global_invariant_results)}`",
                    "",
                    "### Requirement Results",
                ]
            )
            req_exps = verdict_summary.get("requirement_explanations") or []
            for exp_item in req_exps:
                counts = exp_item.get("assertion_counts") or {}
                lines.append(
                    f"- `{_safe_text(str(exp_item['requirement_id']), 64)}`: "
                    f"verdict=`{exp_item['oracle_verdict']}`, "
                    f"status=`{exp_item['implementation_status']}`, "
                    f"assertions=(passed={counts.get('passed', 0)}, "
                    f"failed={counts.get('failed', 0)}, "
                    f"unverified={counts.get('unverified', 0)})"
                )
                lines.append(f"  - **Explanation**: {_safe_text(str(exp_item['explanation']), 400)}")
                for ev in (exp_item.get("unmet_assertions") or [])[:3]:
                    cit = f" [{_safe_text(str(ev['citation']), 120)}]" if ev.get("citation") else ""
                    lines.append(
                        f"  - **Unmet Assertion**: `{_safe_text(str(ev['assertion_id']), 64)}` "
                        f"(`{_safe_text(str(ev['claim_ref']), 64)}`): "
                        f"{_safe_text(str(ev['reason']), 240)}{cit}"
                    )
                for ev in (exp_item.get("unverified_assertions") or [])[:3]:
                    cit = f" [{_safe_text(str(ev['citation']), 120)}]" if ev.get("citation") else ""
                    lines.append(
                        f"  - **Unverified Assertion**: `{_safe_text(str(ev['assertion_id']), 64)}` "
                        f"(`{_safe_text(str(ev['claim_ref']), 64)}`): "
                        f"{_safe_text(str(ev['reason']), 240)}{cit}"
                    )
                for lim in exp_item.get("limitations") or []:
                    lines.append(f"  - **Limitation**: {_safe_text(str(lim), 240)}")
                if exp_item.get("investigation_next"):
                    lines.append(
                        f"  - **Next Investigation**: {_safe_text(str(exp_item['investigation_next']), 240)}"
                    )

        limitations = verdict_summary.get("limitations") or []
        if limitations:
            lines.extend(["", "### Run Limitations"])
            for lim in limitations:
                lines.append(f"- {_safe_text(str(lim), 240)}")

        defs = verdict_summary.get("verdict_definitions") or {}
        if defs:
            lines.extend(["", "### Verdict Definitions & Evidence Rules"])
            for key in ("implemented", "partially_implemented", "missing", "unverified"):
                if key in defs:
                    lines.append(f"- **`{key.upper()}`**: {_safe_text(str(defs[key]), 240)}")
            for note in verdict_summary.get("notes") or []:
                lines.append(f"- {_safe_text(str(note), 240)}")

        if record.diagnostics:
            lines.extend(["", "## Diagnostics"])
            for diag in record.diagnostics:
                lines.append(
                    f"- [{diag.severity.value}] `{_safe_text(diag.module, 40)}`: "
                    f"`{_safe_text(diag.code, 64)}` - {_safe_text(diag.message, 300)}"
                )

        lines.extend(["", "## AI-GENERATED EXPLANATION (Non-Authoritative)"])
        if record.explanation_result is None or record.explanation_result.explanation is None:
            lines.append("No AI explanation generated for this run.")
        else:
            exp = record.explanation_result.explanation
            lines.extend(
                [
                    f"- **Summary**: {_safe_text(exp.summary, 600)}",
                    "",
                    "### Recommended Investigations",
                ]
            )
            for step in exp.recommended_investigations:
                lines.append(f"- {_safe_text(step, 300)}")

        return "\n".join(lines) + "\n"

    def export_run_markdown(
        self,
        project_root: str | Path,
        run_name: str,
        *,
        report_name: str | None = None,
        output_path: str | Path | None = None,
        overwrite: bool = False,
    ) -> tuple[Path, str]:
        """Export a sanitized Markdown summary under the project's reports directory."""
        try:
            handle = open_project(project_root)
        except ProjectNotFoundError as exc:
            raise ServiceNotFoundError(str(exc)) from exc
        except ProjectError as exc:
            raise ServiceValidationError(str(exc)) from exc

        record = self._verification_service.load_run(handle.root_path, run_name)
        markdown = self.render_run_markdown(record)

        if output_path is not None:
            out_path = self._resolve_output_path(
                handle.root_path, output_path, expected_suffix=".md"
            )
        else:
            target_name = report_name or f"{run_name}_report"
            if not _SAFE_REPORT_NAME_RE.match(target_name) or ".." in target_name:
                raise ServiceValidationError(f"Invalid report_name: {target_name!r}.")
            reports_dir = (handle.root_path / ArtifactCategory.REPORTS.value).resolve()
            out_path = (reports_dir / f"{target_name}.md").resolve()
            if out_path.parent != reports_dir:
                raise ServiceValidationError("Invalid report output path.")

        if out_path.exists() and not overwrite:
            raise ServiceValidationError(
                f"Report {out_path.name} already exists and overwrite=False."
            )
        out_path.write_text(markdown, encoding="utf-8")
        return out_path, markdown
