"""Unit tests for FeatureGuard M17.5 deterministic contradiction detection & resolution."""

from __future__ import annotations

from pathlib import Path
import tempfile
import unittest

from featureguard.knowledge import (
    VALIDATION_SCHEMA_VERSION,
    ApplicabilityContext,
    ContradictionKind,
    MemoryScope,
    ValidationEvidenceSourceKind,
    ValidationObservation,
    ValidationOutcome,
    ValidationOverlayStore,
    calibrate_confidence,
    compute_independence_key,
    compute_project_origin_hash,
    detect_contradictions,
    reopen_contradiction,
    resolve_contradiction,
)


def _obs(
    oid: str,
    *,
    project_id: str = "proj-a",
    event_id: str = "wf-1",
    outcome: ValidationOutcome = ValidationOutcome.SUPPORTS,
    framework: str = "fastapi",
    version: str | None = ">=0.100,<1.0",
    api_tag: str | None = "invalid-payload-422",
    config_tags: tuple[str, ...] = ("pydantic-v2",),
) -> ValidationObservation:
    ctx = ApplicabilityContext(
        framework=framework,
        framework_version_range=version,
        api_behavior_tag=api_tag,
        config_tags=config_tags,
    )
    ind = compute_independence_key(project_id, event_id)
    org = compute_project_origin_hash(project_id)
    base = {
        "schema_version": VALIDATION_SCHEMA_VERSION,
        "observation_id": oid,
        "knowledge_id": "ki-val",
        "knowledge_content_sha256": "a" * 64,
        "source_kind": ValidationEvidenceSourceKind.M4_RESULT.value,
        "source_id": oid,
        "source_sha256": oid.ljust(64, "0")[:64],
        "independence_key": ind,
        "project_origin_hash": org,
        "scope": MemoryScope.PROJECT_LOCAL.value,
        "outcome": outcome.value,
        "context": ctx.to_dict(),
        "summary": "Observed validation status.",
    }
    return ValidationObservation(
        observation_id=oid,
        schema_version=VALIDATION_SCHEMA_VERSION,
        knowledge_id="ki-val",
        knowledge_content_sha256="a" * 64,
        source_kind=ValidationEvidenceSourceKind.M4_RESULT,
        source_id=oid,
        source_sha256=oid.ljust(64, "0")[:64],
        independence_key=ind,
        project_origin_hash=org,
        scope=MemoryScope.PROJECT_LOCAL,
        outcome=outcome,
        context=ctx,
        summary="Observed validation status.",
        observed_at="2026-12-19T11:00:00+00:00",
        observation_sha256=ValidationObservation.compute_sha256(base),
    )


class TestContradictionDetection(unittest.TestCase):
    def test_all_classifications_and_duplicate_suppression(self) -> None:
        # Case A: Genuine contradiction
        a = _obs("o1", project_id="p1", event_id="e1", outcome=ValidationOutcome.SUPPORTS)
        b = _obs("o2", project_id="p2", event_id="e2", outcome=ValidationOutcome.CONTRADICTS)
        # Duplicate of b (same independence key) must NOT produce a second contradiction record
        b_dup = _obs("o2-dup", project_id="p2", event_id="e2", outcome=ValidationOutcome.CONTRADICTS)
        genuine = detect_contradictions("ki-val", [a, b, b_dup])
        self.assertEqual(len(genuine), 1)
        self.assertEqual(genuine[0].kind, ContradictionKind.GENUINE_CONTRADICTION)

        # Case B: Version difference
        v_diff = detect_contradictions(
            "ki-val",
            [a, _obs("o3", project_id="p2", event_id="e3", outcome=ValidationOutcome.CONTRADICTS, version=">=0.80,<0.100")],
        )
        self.assertEqual(v_diff[0].kind, ContradictionKind.VERSION_DIFFERENCE)

        # Case C: Configuration difference
        c_diff = detect_contradictions(
            "ki-val",
            [a, _obs("o4", project_id="p2", event_id="e4", outcome=ValidationOutcome.CONTRADICTS, config_tags=("custom-validator",))],
        )
        self.assertEqual(c_diff[0].kind, ContradictionKind.CONFIGURATION_DIFFERENCE)

        # Case D: Insufficient context (missing api_behavior_tag)
        insuff = detect_contradictions(
            "ki-val",
            [
                _obs("o5", project_id="p1", event_id="e5", api_tag=None),
                _obs("o6", project_id="p2", event_id="e6", outcome=ValidationOutcome.CONTRADICTS, api_tag=None),
            ],
        )
        self.assertEqual(insuff[0].kind, ContradictionKind.INSUFFICIENT_CONTEXT)

        # Adversarial: similar wording but different api_behavior_tag -> CONTEXT_DEPENDENT
        diff_api = detect_contradictions(
            "ki-val",
            [a, _obs("o7", project_id="p2", event_id="e7", outcome=ValidationOutcome.CONTRADICTS, api_tag="delete-204-get-404")],
        )
        self.assertEqual(diff_api[0].kind, ContradictionKind.CONTEXT_DEPENDENT)

        # Duplicate event never triggers contradiction
        same_ev = detect_contradictions(
            "ki-val",
            [a, _obs("o1-opp", project_id="p1", event_id="e1", outcome=ValidationOutcome.CONTRADICTS)],
        )
        self.assertEqual(same_ev, ())

        # Non-genuine contradiction record does NOT add genuine-contradiction penalty in M17.4
        cal = calibrate_confidence([a], contradictions=v_diff)
        self.assertEqual(cal.contradiction_penalty, 0)

    def test_resolve_and_reopen_preserve_audit_history(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            store = ValidationOverlayStore(Path(tmp) / "memory")
            a = _obs("o1", project_id="p1", event_id="e1", outcome=ValidationOutcome.SUPPORTS)
            b = _obs("o2", project_id="p2", event_id="e2", outcome=ValidationOutcome.CONTRADICTS)
            ctr = detect_contradictions("ki-val", [a, b])[0]
            store.save_contradiction(ctr)

            resolved = resolve_contradiction(
                ctr,
                knowledge_content_sha256="a" * 64,
                reviewer_id="alice",
                resolution_note="Confirmed version-specific behaviour.",
                store=store,
                recorded_at="2026-12-19T12:00:00+00:00",
            )
            self.assertTrue(resolved.resolved)

            reopened = reopen_contradiction(
                resolved,
                knowledge_content_sha256="a" * 64,
                reviewer_id="bob",
                reason="New conflicting runtime run observed.",
                store=store,
                recorded_at="2026-12-19T12:05:00+00:00",
            )
            self.assertFalse(reopened.resolved)
            self.assertEqual(len(store.list_reviews("ki-val")), 2)


if __name__ == "__main__":
    unittest.main()
