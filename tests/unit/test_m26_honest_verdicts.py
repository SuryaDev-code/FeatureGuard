"""M26 regression tests: honest overall verdicts, open ambiguities, and missing vs partially_implemented."""

import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest

from featureguard.cli import ExitCode, main
from featureguard.oracle.evaluator import evaluate_spec
from featureguard.oracle.models import (
    AssertionKind,
    ImplementationStatus,
    OracleAssertion,
    OracleMapping,
    OracleVerdictKind,
    RequirementBinding,
    SequenceStepScope,
)
from featureguard.project import ArtifactCategory, artifact_exists, save_artifact
from featureguard.requirements.models import (
    AmbiguityFlag,
    AtomicRequirement,
    EvaluabilityKind,
    ExpectedBehaviourSpec,
    Invariant,
    ProvenancedClaim,
    ProvenanceKind,
    RequirementStatus,
    SourceSpan,
)
from featureguard.models import ExecutionTrace, StepObservation, TestSequence, TestStep
from featureguard.services import ProjectService
from featureguard.services.serialization import (
    DOMAIN_SERIALIZATION_VERSION,
    serialize_spec,
)



def _span(text: str = "excerpt") -> SourceSpan:
    return SourceSpan(0, len(text), 1, 1, text)


def _claim(text: str = "excerpt", prov: ProvenanceKind = ProvenanceKind.EXPLICIT) -> ProvenancedClaim:
    return ProvenancedClaim(text, prov, _span(text))


def _make_seq() -> TestSequence:
    return TestSequence(
        sequence_id="seq-1",
        name="Seq 1",
        steps=(TestStep("s1", "GET", "/api/health"),),
    )


class TestM26HonestVerdicts(unittest.TestCase):
    """Focused tests for all three M26 fixes."""

    def test_pass_plus_not_evaluable_overall_is_not_evaluable(self) -> None:
        digest = hashlib.sha256(b"m26-pass-ne").hexdigest()
        r1 = AtomicRequirement(
            "REQ-001", "Health", None, (), _claim("GET /health"), (_claim("200"),),
            (), (), _span("GET /health"), RequirementStatus.CLEAR,
        )
        r2 = AtomicRequirement(
            "REQ-002", "Audit", None, (), _claim("Audit"), (_claim("logged"),),
            (), (), _span("Audit"), RequirementStatus.CLEAR,
        )
        spec = ExpectedBehaviourSpec("spec-ne", digest, digest, (r1, r2))
        seq = _make_seq()
        mapping = OracleMapping(
            spec_id="spec-ne",
            bindings=(
                RequirementBinding(
                    requirement_id="REQ-001",
                    scopes=(SequenceStepScope("seq-1", ("s1",)),),
                    target_assertions=(
                        OracleAssertion(
                            assertion_id="a1",
                            requirement_id="REQ-001",
                            claim_ref="expected_outcomes[0]",
                            sequence_id="seq-1",
                            step_id="s1",
                            kind=AssertionKind.HTTP_STATUS,
                            expected=200,
                        ),
                    ),
                ),
                RequirementBinding(
                    requirement_id="REQ-002",
                    scopes=(SequenceStepScope("seq-1", ("s1",)),),
                    target_assertions=(),
                    non_evaluable_claim_refs=("expected_outcomes[0]",),
                ),
            ),
        )
        trace = ExecutionTrace("seq-1", [StepObservation("s1", "GET /api/health", status_code=200)])
        report = evaluate_spec(spec, mapping, {"seq-1": seq}, {"seq-1": trace})
        by_req = {r.requirement_id: r.verdict for r in report.requirement_results}
        self.assertEqual(by_req["REQ-001"], OracleVerdictKind.PASS)
        self.assertEqual(by_req["REQ-002"], OracleVerdictKind.NOT_EVALUABLE)
        self.assertEqual(report.overall_verdict, OracleVerdictKind.NOT_EVALUABLE)

    def test_all_pass_overall_is_pass(self) -> None:
        digest = hashlib.sha256(b"m26-all-pass").hexdigest()
        r1 = AtomicRequirement(
            "REQ-001", "Health", None, (), _claim("GET /health"), (_claim("200"),),
            (), (), _span("GET /health"), RequirementStatus.CLEAR,
        )
        spec = ExpectedBehaviourSpec("spec-pass", digest, digest, (r1,))
        seq = _make_seq()
        mapping = OracleMapping(
            spec_id="spec-pass",
            bindings=(
                RequirementBinding(
                    requirement_id="REQ-001",
                    scopes=(SequenceStepScope("seq-1", ("s1",)),),
                    target_assertions=(
                        OracleAssertion(
                            assertion_id="a1",
                            requirement_id="REQ-001",
                            claim_ref="expected_outcomes[0]",
                            sequence_id="seq-1",
                            step_id="s1",
                            kind=AssertionKind.HTTP_STATUS,
                            expected=200,
                        ),
                    ),
                ),
            ),
        )
        trace = ExecutionTrace("seq-1", [StepObservation("s1", "GET /api/health", status_code=200)])
        report = evaluate_spec(spec, mapping, {"seq-1": seq}, {"seq-1": trace})
        self.assertEqual(report.overall_verdict, OracleVerdictKind.PASS)

    def test_global_invariant_not_evaluable_prevents_overall_pass(self) -> None:
        digest = hashlib.sha256(b"m26-ginv").hexdigest()
        r1 = AtomicRequirement(
            "REQ-001", "Health", None, (), _claim("GET /health"), (_claim("200"),),
            (), (), _span("GET /health"), RequirementStatus.CLEAR,
        )
        ginv = Invariant(
            "GINV-1", "Manual review rule", ProvenanceKind.EXPLICIT,
            EvaluabilityKind.HUMAN_READABLE_ONLY, None, _span("Manual review rule"),
        )
        spec = ExpectedBehaviourSpec("spec-ginv", digest, digest, (r1,), global_invariants=(ginv,))
        seq = _make_seq()
        mapping = OracleMapping(
            spec_id="spec-ginv",
            bindings=(
                RequirementBinding(
                    requirement_id="REQ-001",
                    scopes=(SequenceStepScope("seq-1", ("s1",)),),
                    target_assertions=(
                        OracleAssertion(
                            assertion_id="a1",
                            requirement_id="REQ-001",
                            claim_ref="expected_outcomes[0]",
                            sequence_id="seq-1",
                            step_id="s1",
                            kind=AssertionKind.HTTP_STATUS,
                            expected=200,
                        ),
                    ),
                ),
            ),
        )
        trace = ExecutionTrace("seq-1", [StepObservation("s1", "GET /api/health", status_code=200)])
        report = evaluate_spec(spec, mapping, {"seq-1": seq}, {"seq-1": trace})
        self.assertEqual(report.global_invariant_results[0].verdict, OracleVerdictKind.NOT_EVALUABLE)
        self.assertEqual(report.overall_verdict, OracleVerdictKind.NOT_EVALUABLE)

    def test_missing_vs_partially_implemented(self) -> None:
        digest = hashlib.sha256(b"m26-labels").hexdigest()
        r_miss = AtomicRequirement(
            "REQ-001", "Fail only", None, (), _claim("GET /a"), (_claim("200"),),
            (), (), _span("GET /a"), RequirementStatus.CLEAR,
        )
        r_part = AtomicRequirement(
            "REQ-002", "Pass and fail", None, (), _claim("GET /b"), (_claim("200"), _claim("body ok")),
            (), (), _span("GET /b"), RequirementStatus.CLEAR,
        )
        spec = ExpectedBehaviourSpec("spec-lbl", digest, digest, (r_miss, r_part))
        seq = _make_seq()
        mapping = OracleMapping(
            spec_id="spec-lbl",
            bindings=(
                RequirementBinding(
                    requirement_id="REQ-001",
                    scopes=(SequenceStepScope("seq-1", ("s1",)),),
                    target_assertions=(
                        OracleAssertion(
                            assertion_id="a1",
                            requirement_id="REQ-001",
                            claim_ref="expected_outcomes[0]",
                            sequence_id="seq-1",
                            step_id="s1",
                            kind=AssertionKind.HTTP_STATUS,
                            expected=200,
                        ),
                    ),
                ),
                RequirementBinding(
                    requirement_id="REQ-002",
                    scopes=(SequenceStepScope("seq-1", ("s1",)),),
                    target_assertions=(
                        OracleAssertion(
                            assertion_id="a2",
                            requirement_id="REQ-002",
                            claim_ref="expected_outcomes[0]",
                            sequence_id="seq-1",
                            step_id="s1",
                            kind=AssertionKind.HTTP_STATUS,
                            expected=200,
                        ),
                        OracleAssertion(
                            assertion_id="a3",
                            requirement_id="REQ-002",
                            claim_ref="expected_outcomes[1]",
                            sequence_id="seq-1",
                            step_id="s1",
                            kind=AssertionKind.BODY_CONTAINS,
                            expected="ok",
                        ),
                    ),
                ),
            ),
        )
        trace = ExecutionTrace("seq-1", [StepObservation("s1", "GET /api/health", status_code=500, response_body="ok")])
        report = evaluate_spec(spec, mapping, {"seq-1": seq}, {"seq-1": trace})
        by_req = {r.requirement_id: r for r in report.requirement_results}
        self.assertEqual(by_req["REQ-001"].verdict, OracleVerdictKind.FAIL)
        self.assertEqual(by_req["REQ-001"].implementation_status, ImplementationStatus.MISSING)
        self.assertEqual(by_req["REQ-002"].verdict, OracleVerdictKind.FAIL)
        self.assertEqual(by_req["REQ-002"].implementation_status, ImplementationStatus.PARTIALLY_IMPLEMENTED)

    def test_open_ambiguity_in_checks_template_and_build(self) -> None:
        text = "REQ-001: GET /api/health returns 200."
        digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
        span = SourceSpan(0, len(text), 1, 1, text)
        req = AtomicRequirement(
            "REQ-001", "Health", None, (), _claim("GET /api/health"), (_claim("returns 200"),),
            (), (), span, RequirementStatus.NEEDS_CLARIFICATION,
            ambiguities=(
                AmbiguityFlag("AUTH_UNCLEAR", "Is auth required?", "Should /api/health require auth?"),
            ),
        )
        spec = ExpectedBehaviourSpec("spec-amb", digest, digest, (req,))
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            proj = tmp / "proj"
            ProjectService().create_project(proj, "AmbProj")
            save_artifact(
                proj, ArtifactCategory.REQUIREMENTS, "spec",
                serialize_spec(spec), schema_version=DOMAIN_SERIALIZATION_VERSION, overwrite=True,
            )
            tpl = tmp / "checks.json"
            out = io.StringIO()
            err = io.StringIO()
            rc = main(
                ["--json", "--project-path", str(proj), "checks", "template", "spec", "--out", str(tpl)],
                stdout=out, stderr=err,
            )
            self.assertEqual(rc, int(ExitCode.OK), err.getvalue())
            data = json.loads(out.getvalue())
            entry = data["checks"][0]
            self.assertFalse(entry["checkable"])
            self.assertIn("open ambiguity", entry["not_checkable_reason"].lower())
            self.assertIn("requirements review spec", entry["not_checkable_reason"])

            # Trying to build with decision="check" must fail and write nothing
            entry["decision"] = "check"
            entry["outcome_claim_ref"] = "expected_outcomes[0]"
            entry["method"] = "GET"
            entry["path"] = "/api/health"
            entry["expected_status"] = 200
            filled = tmp / "filled.json"
            filled.write_text(json.dumps(data), encoding="utf-8")
            bout = tmp / "pending.json"
            err2 = io.StringIO()
            rc2 = main(
                [
                    "--project-path", str(proj), "checks", "build",
                    "--spec", "spec", "--file", str(filled), "--reviewer", "alice", "--confirm",
                    "--candidate-name", "c_amb", "--bindings-name", "b_amb", "--bindings-out", str(bout),
                ],
                stdout=io.StringIO(), stderr=err2,
            )
            self.assertNotEqual(rc2, int(ExitCode.OK))
            self.assertIn("requirements review", err2.getvalue())
            self.assertFalse(artifact_exists(proj, ArtifactCategory.MODELS, "c_amb"))
            self.assertFalse(artifact_exists(proj, ArtifactCategory.BINDINGS, "b_amb"))
            self.assertFalse(bout.exists())

    def test_needs_clarification_without_ambiguities_not_checkable_and_refused(self) -> None:
        text = "REQ-001: GET /api/health returns 200."
        digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
        span = SourceSpan(0, len(text), 1, 1, text)
        req = AtomicRequirement(
            "REQ-001", "Health", None, (), _claim("GET /api/health"), (_claim("returns 200"),),
            (), (), span, RequirementStatus.NEEDS_CLARIFICATION, ambiguities=(),
        )
        spec = ExpectedBehaviourSpec("spec-nc", digest, digest, (req,))
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            proj = tmp / "proj"
            ProjectService().create_project(proj, "NcProj")
            save_artifact(
                proj, ArtifactCategory.REQUIREMENTS, "spec",
                serialize_spec(spec), schema_version=DOMAIN_SERIALIZATION_VERSION, overwrite=True,
            )
            tpl = tmp / "checks.json"
            out = io.StringIO()
            rc = main(
                ["--json", "--project-path", str(proj), "checks", "template", "spec", "--out", str(tpl)],
                stdout=out, stderr=io.StringIO(),
            )
            self.assertEqual(rc, int(ExitCode.OK))
            data = json.loads(out.getvalue())
            entry = data["checks"][0]
            self.assertFalse(entry["checkable"])
            self.assertIn("needs_clarification", entry["not_checkable_reason"])

            entry["decision"] = "check"
            entry["outcome_claim_ref"] = "expected_outcomes[0]"
            entry["method"] = "GET"
            entry["path"] = "/api/health"
            entry["expected_status"] = 200
            filled = tmp / "filled.json"
            filled.write_text(json.dumps(data), encoding="utf-8")
            bout = tmp / "pending.json"
            err = io.StringIO()
            rc2 = main(
                [
                    "--project-path", str(proj), "checks", "build",
                    "--spec", "spec", "--file", str(filled), "--reviewer", "alice", "--confirm",
                    "--candidate-name", "c_nc", "--bindings-name", "b_nc", "--bindings-out", str(bout),
                ],
                stdout=io.StringIO(), stderr=err,
            )
            self.assertNotEqual(rc2, int(ExitCode.OK))
            self.assertIn("needs_clarification", err.getvalue())
            self.assertFalse(artifact_exists(proj, ArtifactCategory.MODELS, "c_nc"))
            self.assertFalse(artifact_exists(proj, ArtifactCategory.BINDINGS, "b_nc"))
            self.assertFalse(bout.exists())

    def test_conflicting_without_ambiguities_not_checkable_and_tells_rerun_analyze(self) -> None:
        text = "REQ-001: GET /api/health returns 200."
        digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
        span = SourceSpan(0, len(text), 1, 1, text)
        req = AtomicRequirement(
            "REQ-001", "Health", None, (), _claim("GET /api/health"), (_claim("returns 200"),),
            (), (), span, RequirementStatus.CONFLICTING, ambiguities=(),
        )
        spec = ExpectedBehaviourSpec("spec-conf", digest, digest, (req,))
        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            proj = tmp / "proj"
            ProjectService().create_project(proj, "ConfProj")
            save_artifact(
                proj, ArtifactCategory.REQUIREMENTS, "spec",
                serialize_spec(spec), schema_version=DOMAIN_SERIALIZATION_VERSION, overwrite=True,
            )
            tpl = tmp / "checks.json"
            out = io.StringIO()
            rc = main(
                ["--json", "--project-path", str(proj), "checks", "template", "spec", "--out", str(tpl)],
                stdout=out, stderr=io.StringIO(),
            )
            self.assertEqual(rc, int(ExitCode.OK))
            data = json.loads(out.getvalue())
            entry = data["checks"][0]
            self.assertFalse(entry["checkable"])
            self.assertIn("conflicting", entry["not_checkable_reason"])
            self.assertIn("requirements analyze", entry["not_checkable_reason"])

            entry["decision"] = "check"
            entry["outcome_claim_ref"] = "expected_outcomes[0]"
            entry["method"] = "GET"
            entry["path"] = "/api/health"
            entry["expected_status"] = 200
            filled = tmp / "filled.json"
            filled.write_text(json.dumps(data), encoding="utf-8")
            bout = tmp / "pending.json"
            err = io.StringIO()
            rc2 = main(
                [
                    "--project-path", str(proj), "checks", "build",
                    "--spec", "spec", "--file", str(filled), "--reviewer", "alice", "--confirm",
                    "--candidate-name", "c_conf", "--bindings-name", "b_conf", "--bindings-out", str(bout),
                ],
                stdout=io.StringIO(), stderr=err,
            )
            self.assertNotEqual(rc2, int(ExitCode.OK))
            self.assertIn("conflicting", err.getvalue())
            self.assertIn("requirements analyze", err.getvalue())
            self.assertFalse(artifact_exists(proj, ArtifactCategory.MODELS, "c_conf"))
            self.assertFalse(artifact_exists(proj, ArtifactCategory.BINDINGS, "b_conf"))
            self.assertFalse(bout.exists())

    def test_analyzer_adds_question_and_review_makes_requirement_checkable(self) -> None:
        from featureguard.llm.base import LLMResponse
        from featureguard.requirements import analyze_requirements

        text = "REQ-001: GET /api/health returns 200."
        payload = json.dumps(
            {
                "requirements": [
                    {
                        "title": "Health endpoint",
                        "excerpt": text,
                        "actor": None,
                        "preconditions": [],
                        "action": {
                            "text": "GET /api/health",
                            "provenance": "explicit",
                            "excerpt": "GET /api/health",
                        },
                        "expected_outcomes": [
                            {
                                "text": "returns 200",
                                "provenance": "explicit",
                                "excerpt": "returns 200",
                            }
                        ],
                        "constraints": [],
                        "invariants": [],
                        "status": "needs_clarification",
                        "ambiguities": [],
                    }
                ],
                "global_invariants": [],
            }
        )

        class _FakeProvider:
            def generate(self, request: object) -> LLMResponse:
                return LLMResponse(payload, "fake", "fake-model", 1.0)

        spec = analyze_requirements(text, _FakeProvider(), max_repair_attempts=0)
        req = spec.requirements[0]
        self.assertEqual(req.status, RequirementStatus.NEEDS_CLARIFICATION)
        self.assertEqual(len(req.ambiguities), 1)
        self.assertEqual(req.ambiguities[0].code, "CLARIFICATION_REQUIRED")
        self.assertTrue(req.ambiguities[0].question_for_user.strip())
        self.assertIn(req.ambiguities[0].question_for_user, spec.clarification_questions)

        with tempfile.TemporaryDirectory() as tmpdir:
            tmp = Path(tmpdir)
            proj = tmp / "proj"
            ProjectService().create_project(proj, "RevProj")
            save_artifact(
                proj, ArtifactCategory.REQUIREMENTS, "spec",
                serialize_spec(spec), schema_version=DOMAIN_SERIALIZATION_VERSION, overwrite=True,
            )

            # Before review: not checkable
            out_before = io.StringIO()
            rc_before = main(
                ["--json", "--project-path", str(proj), "checks", "template", "spec", "--out", str(tmp / "t1.json")],
                stdout=out_before, stderr=io.StringIO(),
            )
            self.assertEqual(rc_before, int(ExitCode.OK))
            self.assertFalse(json.loads(out_before.getvalue())["checks"][0]["checkable"])

            # Export clarification template, answer it, apply review
            clar_file = tmp / "clarifications.json"
            rc_exp = main(
                ["--project-path", str(proj), "requirements", "review", "spec", "--export-template", str(clar_file)],
                stdout=io.StringIO(), stderr=io.StringIO(),
            )
            self.assertEqual(rc_exp, int(ExitCode.OK))
            clar_data = json.loads(clar_file.read_text(encoding="utf-8"))
            self.assertEqual(len(clar_data), 1)
            clar_data[0]["answer"] = "Returns HTTP 200 with JSON ok=true."
            clar_data[0]["resolved"] = True
            clar_file.write_text(json.dumps(clar_data), encoding="utf-8")

            rc_rev = main(
                [
                    "--project-path", str(proj), "requirements", "review", "spec",
                    "--answer-file", str(clar_file), "--overwrite",
                ],
                stdout=io.StringIO(), stderr=io.StringIO(),
            )
            self.assertEqual(rc_rev, int(ExitCode.OK))

            # After review: status is clear and requirement is checkable
            out_after = io.StringIO()
            rc_after = main(
                ["--json", "--project-path", str(proj), "checks", "template", "spec", "--out", str(tmp / "t2.json")],
                stdout=out_after, stderr=io.StringIO(),
            )
            self.assertEqual(rc_after, int(ExitCode.OK))
            entry_after = json.loads(out_after.getvalue())["checks"][0]
            self.assertTrue(entry_after["checkable"])
            self.assertIsNone(entry_after["not_checkable_reason"])


if __name__ == "__main__":
    unittest.main()
