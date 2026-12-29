"""Unit tests for M7.3B StateFlow enrichment engine and approval fingerprints."""

from dataclasses import FrozenInstanceError, replace
from datetime import datetime, timedelta, timezone
import json
import unittest

from featureguard.llm.base import (
    LLMConnectionError,
    LLMRequest,
    LLMResponse,
    LLMTimeoutError,
)
from featureguard.requirements.models import (
    AtomicRequirement,
    ClarificationRecord,
    EvaluabilityKind,
    ExpectedBehaviourSpec,
    Invariant,
    ProvenancedClaim,
    ProvenanceKind,
    RequirementStatus,
    SourceSpan,
)
from featureguard.requirements.validator import compute_text_hashes, validate_spec
from featureguard.stateflow.config import StateFlowLimits
from featureguard.stateflow.enrichment import (
    ApprovalVerificationStatus,
    CandidateLifecycleState,
    ElementSupportAssessment,
    ProposalOrigin,
    SemanticSupportStatus,
    StateFlowEnrichmentError,
    compute_support_assessments_sha256,
    create_approval_record,
    diagnose_approval_record,
    enrich_state_model,
    modify_candidate_model,
    reconcile_element_assessments,
    verify_approval_record,
)
from featureguard.stateflow.models import (
    ClaimSourceRef,
    StateEntity,
    StateModel,
)


def _make_sample_spec() -> tuple[ExpectedBehaviourSpec, str]:
    text = (
        "A customer can create an order in draft status.\n"
        "A customer can cancel a draft order.\n"
        "Order count must never be negative.\n"
    )
    normalized, orig_hash, norm_hash = compute_text_hashes(text)

    def span_for(excerpt: str) -> SourceSpan:
        start = normalized.index(excerpt)
        end = start + len(excerpt)
        line_start = normalized[:start].count("\n") + 1
        line_end = line_start + normalized[start : end - 1].count("\n")
        return SourceSpan(
            char_start=start,
            char_end=end,
            line_start=line_start,
            line_end=line_end,
            excerpt=excerpt,
        )

    req1 = AtomicRequirement(
        requirement_id="REQ-001",
        title="Create order",
        actor=ProvenancedClaim(
            "A customer",
            ProvenanceKind.EXPLICIT,
            source_span=span_for("A customer can create"),
        ),
        preconditions=(),
        action=ProvenancedClaim(
            "create an order",
            ProvenanceKind.EXPLICIT,
            source_span=span_for("create an order"),
        ),
        expected_outcomes=(
            ProvenancedClaim(
                "order is in draft status",
                ProvenanceKind.EXPLICIT,
                source_span=span_for("in draft status"),
            ),
        ),
        constraints=(),
        invariants=(),
        source_span=span_for("A customer can create an order in draft status."),
        status=RequirementStatus.CLEAR,
    )
    req2 = AtomicRequirement(
        requirement_id="REQ-002",
        title="Cancel order",
        actor=ProvenancedClaim(
            "A customer",
            ProvenanceKind.EXPLICIT,
            source_span=span_for("A customer can cancel"),
        ),
        preconditions=(
            ProvenancedClaim(
                "order is draft",
                ProvenanceKind.CLARIFIED,
                clarification_id="CLAR-001",
            ),
        ),
        action=ProvenancedClaim(
            "cancel a draft order",
            ProvenanceKind.EXPLICIT,
            source_span=span_for("cancel a draft order"),
        ),
        expected_outcomes=(
            ProvenancedClaim(
                "order becomes cancelled",
                ProvenanceKind.INFERRED,
            ),
        ),
        constraints=(),
        invariants=(),
        source_span=span_for("A customer can cancel a draft order."),
        status=RequirementStatus.NEEDS_CLARIFICATION,
    )
    global_inv = Invariant(
        invariant_id="GINV-001",
        description="Order count must never be negative.",
        provenance=ProvenanceKind.EXPLICIT,
        evaluability=EvaluabilityKind.HUMAN_READABLE_ONLY,
        source_span=span_for("Order count must never be negative."),
    )
    clar = ClarificationRecord(
        clarification_id="CLAR-001",
        requirement_id="REQ-002",
        question="Which status can be cancelled?",
        answer="Draft orders only.",
    )
    spec = ExpectedBehaviourSpec(
        spec_id="SPEC-001",
        original_text_sha256=orig_hash,
        normalized_text_sha256=norm_hash,
        requirements=(req1, req2),
        global_invariants=(global_inv,),
        clarifications_applied=(clar,),
    )
    validate_spec(spec, text)
    return spec, text


def _valid_candidate_json() -> str:
    payload = {
        "entities": [
            {
                "entity_id": "ENT-ORDER",
                "name": "Order",
                "source_claims": [
                    {
                        "requirement_id": "REQ-001",
                        "claim_ref": "action",
                        "provenance": "explicit",
                    }
                ],
                "support_explanation": "Order entity referenced in REQ-001.",
            },
            {
                "entity_id": "ENT-ITEM",
                "name": "OrderItem",
                "source_claims": [
                    {
                        "requirement_id": "REQ-001",
                        "claim_ref": "action",
                        "provenance": "explicit",
                    }
                ],
                "support_explanation": "Secondary entity.",
            },
        ],
        "variables": [
            {
                "var_id": "order.status",
                "entity_name": "Order",
                "name": "status",
                "var_type": "enum",
                "allowed_values": ["DRAFT", "CANCELLED"],
                "source_claims": [
                    {
                        "requirement_id": "REQ-001",
                        "claim_ref": "expected_outcomes[0]",
                        "provenance": "explicit",
                    }
                ],
                "support_explanation": "Status field from REQ-001.",
            },
            {
                "var_id": "order.count",
                "entity_name": "Order",
                "name": "count",
                "var_type": "integer",
                "source_claims": [
                    {
                        "requirement_id": "GLOBAL",
                        "claim_ref": "global_invariants[0]",
                        "provenance": "explicit",
                    }
                ],
                "support_explanation": "Count variable.",
            },
        ],
        "transitions": [
            {
                "transition_id": "TR-CREATE",
                "name": "Create Order",
                "entity_name": "Order",
                "action_claim": {
                    "requirement_id": "REQ-001",
                    "claim_ref": "action",
                    "provenance": "explicit",
                },
                "mutations": [
                    {
                        "mutation_id": "M-1",
                        "var_id": "order.status",
                        "operation": "set",
                        "operand": "DRAFT",
                        "source_claim": {
                            "requirement_id": "REQ-001",
                            "claim_ref": "expected_outcomes[0]",
                            "provenance": "explicit",
                        },
                        "support_explanation": "Sets status to DRAFT.",
                    }
                ],
                "lifecycle_effect": {
                    "entity_name": "Order",
                    "operation": "create",
                    "source_claim": {
                        "requirement_id": "REQ-001",
                        "claim_ref": "action",
                        "provenance": "explicit",
                    },
                },
                "expected_statuses": [
                    {
                        "status_code": 201,
                        "source_claim": {
                            "requirement_id": "REQ-001",
                            "claim_ref": "action",
                            "provenance": "explicit",
                        },
                    }
                ],
                "expected_observations": [
                    {
                        "kind": "json_field_equals",
                        "json_path": "$.status",
                        "expected": "DRAFT",
                        "source_claim": {
                            "requirement_id": "REQ-001",
                            "claim_ref": "expected_outcomes[0]",
                            "provenance": "explicit",
                        },
                    }
                ],
                "support_explanation": "Creates draft order.",
            },
            {
                "transition_id": "TR-CANCEL",
                "name": "Cancel Order",
                "entity_name": "Order",
                "action_claim": {
                    "requirement_id": "REQ-002",
                    "claim_ref": "action",
                    "provenance": "explicit",
                },
                "preconditions": [
                    {
                        "condition_id": "C-1",
                        "var_id": "order.status",
                        "operator": "eq",
                        "expected_value": "DRAFT",
                        "source_claim": {
                            "requirement_id": "REQ-002",
                            "claim_ref": "preconditions[0]",
                            "provenance": "clarified",
                            "clarification_id": "CLAR-001",
                        },
                        "support_explanation": "Clarified draft precondition.",
                    }
                ],
                "mutations": [
                    {
                        "mutation_id": "M-2",
                        "var_id": "order.status",
                        "operation": "set",
                        "operand": "CANCELLED",
                        "source_claim": {
                            "requirement_id": "REQ-002",
                            "claim_ref": "expected_outcomes[0]",
                            "provenance": "inferred",
                        },
                        "support_explanation": "Inferred cancellation status.",
                    }
                ],
                "unspecified_details": ["HTTP status for cancel is not specified."],
                "support_explanation": "Cancels draft order.",
            },
        ],
        "invariants": [
            {
                "invariant_id": "INV-NONNEG",
                "description": "Order count must never be negative.",
                "source_claim": {
                    "requirement_id": "GLOBAL",
                    "claim_ref": "global_invariants[0]",
                    "provenance": "explicit",
                },
                "condition": {
                    "condition_id": "C-INV",
                    "var_id": "order.count",
                    "operator": "gte",
                    "expected_value": 0,
                    "source_claim": {
                        "requirement_id": "GLOBAL",
                        "claim_ref": "global_invariants[0]",
                        "provenance": "explicit",
                    },
                    "support_explanation": "Non-negative count.",
                },
                "support_explanation": "Global count invariant.",
            }
        ],
        "gaps": [
            {
                "requirement_id": "REQ-002",
                "claim_ref": "expected_outcomes[0]",
                "code": "INFERRED_OUTCOME",
                "reason": "Cancelled state is inferred rather than explicit.",
            }
        ],
    }
    return json.dumps(payload)


class _ScriptedFakeProvider:
    def __init__(self, responses: list[LLMResponse | Exception]) -> None:
        self._responses = list(responses)
        self.requests: list[LLMRequest] = []

    def generate(self, request: LLMRequest) -> LLMResponse:
        self.requests.append(request)
        item = self._responses.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


def _resp(raw_text: str, *, truncated: bool = False) -> LLMResponse:
    return LLMResponse(
        raw_text=raw_text,
        provider="fake-ollama",
        model="qwen2.5-coder:7b",
        latency_ms=12.0,
        finish_reason="length" if truncated else "stop",
        truncated=truncated,
    )


class TestEnrichmentNormalAndAssessments(unittest.TestCase):
    def test_valid_multi_entity_enrichment_and_deterministic_fingerprints(self) -> None:
        spec, _ = _make_sample_spec()
        provider1 = _ScriptedFakeProvider([_resp(_valid_candidate_json())])
        provider2 = _ScriptedFakeProvider([_resp(_valid_candidate_json())])

        res1 = enrich_state_model(spec, provider1)
        res2 = enrich_state_model(spec, provider2)

        self.assertEqual(res1.lifecycle_state, CandidateLifecycleState.AWAITING_REVIEW)
        self.assertIsNotNone(res1.model)
        self.assertIsNotNone(res1.validation)
        self.assertTrue(res1.validation.is_valid)
        self.assertFalse(res1.validation.is_fully_authoritative)
        self.assertEqual(len(res1.model.entities), 2)
        self.assertEqual(len(res1.model.variables), 2)
        self.assertEqual(len(res1.model.transitions), 2)
        self.assertEqual(len(res1.model.invariants), 1)
        self.assertEqual(len(res1.gaps), 1)

        # Deterministic candidate IDs, assessments, and approval fingerprints
        self.assertEqual(res1.candidate_id, res2.candidate_id)
        self.assertEqual(res1.approval_fingerprint, res2.approval_fingerprint)
        self.assertEqual(
            compute_support_assessments_sha256(res1.element_assessments),
            compute_support_assessments_sha256(tuple(reversed(res1.element_assessments))),
        )
        # Audit metadata excludes raw prompts/responses and matches hashes
        self.assertIsNotNone(res1.metadata)
        self.assertEqual(res1.metadata.repair_attempts_used, 0)
        self.assertEqual(res1.metadata.original_text_sha256, spec.original_text_sha256)
        self.assertEqual(res1.metadata.approval_fingerprint, res1.approval_fingerprint)

    def test_reconcile_assessments_handles_missing_duplicate_and_orphan(self) -> None:
        spec, _ = _make_sample_spec()
        provider = _ScriptedFakeProvider([_resp(_valid_candidate_json())])
        res = enrich_state_model(spec, provider)
        assert res.model is not None

        # Missing assessment is deterministically filled as unreviewed with diagnostic
        partial = res.element_assessments[1:]
        reconciled = reconcile_element_assessments(res.model, partial)
        self.assertEqual(len(reconciled), len(res.element_assessments))
        filled = [a for a in reconciled if a.unresolved_diagnostic is not None]
        self.assertEqual(len(filled), 1)
        self.assertEqual(filled[0].semantic_support, SemanticSupportStatus.AI_PROPOSED_UNREVIEWED)

        # Duplicate assessment is rejected (including NFC-equivalent duplicates)
        with self.assertRaises(StateFlowEnrichmentError):
            reconcile_element_assessments(
                res.model, res.element_assessments + (res.element_assessments[0],)
            )
        nfc_dup = ElementSupportAssessment(
            element_kind="entity",
            element_id="Cafe\u0301",
            source_claims=(),
        )
        nfc_dup_2 = ElementSupportAssessment(
            element_kind="entity",
            element_id="Caf\u00e9",
            source_claims=(),
        )
        with self.assertRaises(StateFlowEnrichmentError):
            reconcile_element_assessments(
                StateModel(
                    model_id="SM-NFC",
                    spec_id=spec.spec_id,
                    entities=(
                        StateEntity(
                            entity_id="Caf\u00e9",
                            name="Cafe",
                            source_claims=(ClaimSourceRef("REQ-001", "action", ProvenanceKind.EXPLICIT),),
                        ),
                    ),
                ),
                (nfc_dup, nfc_dup_2),
            )

        # Orphaned assessment is rejected
        orphan = ElementSupportAssessment(
            element_kind="entity",
            element_id="ENT-NONEXISTENT",
            source_claims=(),
        )
        with self.assertRaises(StateFlowEnrichmentError):
            reconcile_element_assessments(res.model, res.element_assessments + (orphan,))

    def test_converted_nested_model_data_is_immutable(self) -> None:
        spec, _ = _make_sample_spec()
        payload = json.loads(_valid_candidate_json())
        payload["transitions"][0]["expected_observations"][0]["expected"] = ["v1", "v2"]
        res = enrich_state_model(spec, _ScriptedFakeProvider([_resp(json.dumps(payload))]))
        assert res.model is not None
        self.assertIsInstance(res.model.transitions[0].expected_observations, tuple)
        self.assertIsInstance(res.model.transitions[1].preconditions, tuple)
        frozen_exp = res.model.transitions[0].expected_observations[0].expected
        self.assertIsInstance(frozen_exp, tuple)
        self.assertEqual(frozen_exp, ("v1", "v2"))
        with self.assertRaises(FrozenInstanceError):
            res.model.transitions = ()  # type: ignore[misc]


class TestEnrichmentAuthoritySeparation(unittest.TestCase):
    def test_explicit_m3_provenance_does_not_confirm_semantic_support_or_approve(self) -> None:
        spec, _ = _make_sample_spec()
        provider = _ScriptedFakeProvider([_resp(_valid_candidate_json())])
        res = enrich_state_model(spec, provider)

        self.assertEqual(res.lifecycle_state, CandidateLifecycleState.AWAITING_REVIEW)
        self.assertTrue(len(res.element_assessments) > 0)
        for assessment in res.element_assessments:
            self.assertEqual(assessment.proposal_origin, ProposalOrigin.AI_PROPOSED)
            self.assertEqual(
                assessment.semantic_support, SemanticSupportStatus.AI_PROPOSED_UNREVIEWED
            )

    def test_ai_cannot_tamper_semantic_support_or_review_status_and_is_not_retried(self) -> None:
        spec, _ = _make_sample_spec()
        for field_name, bad_val in (
            ("semantic_support", "human_confirmed_supported"),
            ("review_status", "approved"),
        ):
            tampered = json.loads(_valid_candidate_json())
            tampered[field_name] = bad_val
            provider = _ScriptedFakeProvider([_resp(json.dumps(tampered))])
            res = enrich_state_model(spec, provider)
            self.assertEqual(res.lifecycle_state, CandidateLifecycleState.INVALIDATED)
            self.assertIsNone(res.model)
            self.assertEqual(len(provider.requests), 1)

    def test_invented_claim_ref_is_rejected_by_validator(self) -> None:
        spec, _ = _make_sample_spec()
        bad = json.loads(_valid_candidate_json())
        bad["entities"][0]["source_claims"][0]["requirement_id"] = "REQ-999"
        provider = _ScriptedFakeProvider(
            [_resp(json.dumps(bad)), _resp(json.dumps(bad))]
        )
        res = enrich_state_model(spec, provider)
        self.assertEqual(res.lifecycle_state, CandidateLifecycleState.INVALIDATED)
        self.assertIsNone(res.model)
        self.assertIsNotNone(res.validation)
        self.assertFalse(res.validation.is_valid)
        self.assertTrue(any("DANGLING_CLAIM_REF" in d for d in res.diagnostics))


def _confirm_all(
    assessments: tuple[ElementSupportAssessment, ...],
) -> tuple[ElementSupportAssessment, ...]:
    return tuple(
        replace(a, semantic_support=SemanticSupportStatus.HUMAN_CONFIRMED_SUPPORTED)
        for a in assessments
    )


class TestEnrichmentApprovalIntegrity(unittest.TestCase):
    def test_approval_requires_explicit_decision_valid_state_and_confirmed_support(self) -> None:
        spec, _ = _make_sample_spec()
        provider = _ScriptedFakeProvider([_resp(_valid_candidate_json())])
        res = enrich_state_model(spec, provider)
        confirmed = _confirm_all(res.element_assessments)

        # Missing/false explicit approval decision rejected
        with self.assertRaises(StateFlowEnrichmentError):
            create_approval_record(
                res, spec, approved=False, reviewer_id="alice", reviewed_assessments=confirmed
            )

        # Unconfirmed / UNSUPPORTED / UNRESOLVED assessments rejected
        with self.assertRaises(StateFlowEnrichmentError):
            create_approval_record(res, spec, approved=True, reviewer_id="alice")
        for bad_status in (SemanticSupportStatus.UNSUPPORTED, SemanticSupportStatus.UNRESOLVED):
            bad_assessments = (replace(confirmed[0], semantic_support=bad_status),) + confirmed[1:]
            with self.assertRaises(StateFlowEnrichmentError):
                create_approval_record(
                    res,
                    spec,
                    approved=True,
                    reviewer_id="alice",
                    reviewed_assessments=bad_assessments,
                )

        # Missing, duplicate, and orphaned assessments fail closed on approval creation
        with self.assertRaises(StateFlowEnrichmentError):
            create_approval_record(
                res,
                spec,
                approved=True,
                reviewer_id="alice",
                reviewed_assessments=confirmed[1:],
            )
        with self.assertRaises(StateFlowEnrichmentError):
            create_approval_record(
                res,
                spec,
                approved=True,
                reviewer_id="alice",
                reviewed_assessments=confirmed + (confirmed[0],),
            )
        with self.assertRaises(StateFlowEnrichmentError):
            create_approval_record(
                res,
                spec,
                approved=True,
                reviewer_id="alice",
                reviewed_assessments=confirmed
                + (
                    ElementSupportAssessment(
                        element_kind="entity",
                        element_id="ENT-ORPHAN",
                        source_claims=(),
                        semantic_support=SemanticSupportStatus.HUMAN_CONFIRMED_SUPPORTED,
                    ),
                ),
            )

        # INVALIDATED, REJECTED, or MODIFIED candidate cannot be approved
        for bad_state in (
            CandidateLifecycleState.INVALIDATED,
            CandidateLifecycleState.REJECTED,
            CandidateLifecycleState.MODIFIED,
        ):
            bad_res = replace(res, lifecycle_state=bad_state)
            with self.assertRaises(StateFlowEnrichmentError):
                create_approval_record(
                    bad_res,
                    spec,
                    approved=True,
                    reviewer_id="alice",
                    reviewed_assessments=confirmed,
                )

    def test_approval_fingerprint_binding_and_invalidation(self) -> None:
        spec, _ = _make_sample_spec()
        provider = _ScriptedFakeProvider([_resp(_valid_candidate_json())])
        res = enrich_state_model(spec, provider)
        assert res.model is not None
        confirmed = _confirm_all(res.element_assessments)
        reviewed_candidate = replace(res, element_assessments=confirmed)

        t1 = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)
        t2 = t1 + timedelta(hours=5)
        rec1 = create_approval_record(
            res,
            spec,
            approved=True,
            reviewer_id="alice",
            reviewed_assessments=confirmed,
            reviewed_at=t1,
            notes="ok",
        )
        rec2 = create_approval_record(
            res,
            spec,
            approved=True,
            reviewer_id="bob",
            reviewed_assessments=confirmed,
            reviewed_at=t2,
            notes="different note",
        )
        self.assertEqual(rec1.approval_fingerprint, rec2.approval_fingerprint)
        self.assertTrue(verify_approval_record(rec1, reviewed_candidate, spec))
        self.assertTrue(
            verify_approval_record(
                rec1,
                replace(reviewed_candidate, lifecycle_state=CandidateLifecycleState.APPROVED),
                spec,
            )
        )

        # Verification without a StateModelEnrichmentResult cannot succeed
        self.assertFalse(verify_approval_record(rec1, res.model, spec))  # type: ignore[arg-type]

        # 1. Candidate A record cannot authorize Candidate B
        self.assertFalse(
            verify_approval_record(
                rec1, replace(reviewed_candidate, candidate_id="CAND-B"), spec
            )
        )
        # 2. Version 1 record cannot authorize Version 2
        self.assertFalse(
            verify_approval_record(
                rec1, replace(reviewed_candidate, candidate_version=2), spec
            )
        )
        # 3-5. MODIFIED, REJECTED, and INVALIDATED candidates cannot verify
        for bad_state in (
            CandidateLifecycleState.MODIFIED,
            CandidateLifecycleState.REJECTED,
            CandidateLifecycleState.INVALIDATED,
        ):
            self.assertFalse(
                verify_approval_record(
                    rec1, replace(reviewed_candidate, lifecycle_state=bad_state), spec
                )
            )

        # 8. Changed model invalidates approval
        changed_model = StateModel(
            model_id=res.model.model_id,
            spec_id=res.model.spec_id,
            entities=res.model.entities
            + (
                StateEntity(
                    entity_id="ENT-EXTRA",
                    name="Extra",
                    source_claims=(ClaimSourceRef("REQ-001", "action", ProvenanceKind.EXPLICIT),),
                ),
            ),
            variables=res.model.variables,
            transitions=res.model.transitions,
            invariants=res.model.invariants,
            dependencies=res.model.dependencies,
            unresolved_gaps=res.model.unresolved_gaps,
        )
        self.assertFalse(
            verify_approval_record(
                rec1, replace(reviewed_candidate, model=changed_model), spec
            )
        )

        # 7. Changed assessments invalidate approval
        changed_assessments = (
            replace(confirmed[0], support_explanation="Changed explanation"),
        ) + confirmed[1:]
        self.assertFalse(
            verify_approval_record(
                rec1, replace(reviewed_candidate, element_assessments=changed_assessments), spec
            )
        )

        # 6. Changed spec hashes or spec_id invalidate approval
        changed_spec = ExpectedBehaviourSpec(
            spec_id=spec.spec_id,
            original_text_sha256="0" * 64,
            normalized_text_sha256=spec.normalized_text_sha256,
            requirements=spec.requirements,
            global_invariants=spec.global_invariants,
            clarifications_applied=spec.clarifications_applied,
        )
        self.assertFalse(verify_approval_record(rec1, reviewed_candidate, changed_spec))
        other_spec = ExpectedBehaviourSpec(
            spec_id="SPEC-OTHER",
            original_text_sha256=spec.original_text_sha256,
            normalized_text_sha256=spec.normalized_text_sha256,
            requirements=spec.requirements,
            global_invariants=spec.global_invariants,
            clarifications_applied=spec.clarifications_applied,
        )
        self.assertFalse(verify_approval_record(rec1, reviewed_candidate, other_spec))

        # Changed limits or schema/validator version invalidate approval
        self.assertFalse(
            verify_approval_record(
                rec1,
                reviewed_candidate,
                spec,
                limits=StateFlowLimits(max_entities=16),
            )
        )
        self.assertFalse(
            verify_approval_record(
                rec1,
                reviewed_candidate,
                spec,
                state_model_schema_version="sf-model-v2.0",
            )
        )
        self.assertFalse(
            verify_approval_record(
                rec1,
                reviewed_candidate,
                spec,
                stateflow_validator_version="sf-val-v2.0",
            )
        )

    def test_modify_candidate_creates_new_identity_and_resets_modified_elements(self) -> None:
        spec, _ = _make_sample_spec()
        provider = _ScriptedFakeProvider([_resp(_valid_candidate_json())])
        res = enrich_state_model(spec, provider)
        assert res.model is not None
        confirmed = _confirm_all(res.element_assessments)
        confirmed_res = replace(res, element_assessments=confirmed)

        approval = create_approval_record(
            confirmed_res,
            spec,
            approved=True,
            reviewer_id="alice",
            reviewed_assessments=confirmed,
        )
        modified_entities = (
            StateEntity(
                entity_id=res.model.entities[0].entity_id,
                name=res.model.entities[0].name,
                source_claims=(ClaimSourceRef("REQ-002", "action", ProvenanceKind.EXPLICIT),),
            ),
        ) + res.model.entities[1:]
        modified_model = StateModel(
            model_id=res.model.model_id,
            spec_id=res.model.spec_id,
            entities=modified_entities,
            variables=res.model.variables,
            transitions=res.model.transitions,
            invariants=res.model.invariants,
            dependencies=res.model.dependencies,
            unresolved_gaps=res.model.unresolved_gaps + ("Manual review note",),
        )
        mod_res = modify_candidate_model(confirmed_res, modified_model, spec)
        self.assertEqual(mod_res.lifecycle_state, CandidateLifecycleState.AWAITING_REVIEW)
        self.assertNotEqual(mod_res.candidate_id, res.candidate_id)
        self.assertEqual(mod_res.parent_candidate_id, res.candidate_id)
        self.assertEqual(mod_res.candidate_version, 2)
        self.assertNotEqual(mod_res.approval_fingerprint, approval.approval_fingerprint)
        # Modified entity must lose HUMAN_CONFIRMED_SUPPORTED and require fresh review
        ent0_assess = next(
            a
            for a in mod_res.element_assessments
            if a.element_kind == "entity" and a.element_id == res.model.entities[0].entity_id
        )
        self.assertEqual(ent0_assess.semantic_support, SemanticSupportStatus.AI_PROPOSED_UNREVIEWED)
        self.assertFalse(verify_approval_record(approval, mod_res, spec))

    def test_diagnose_approval_record_structured_statuses(self) -> None:
        spec, _ = _make_sample_spec()
        provider = _ScriptedFakeProvider([_resp(_valid_candidate_json())])
        res = enrich_state_model(spec, provider)
        assert res.model is not None
        confirmed = _confirm_all(res.element_assessments)
        reviewed = replace(res, element_assessments=confirmed)
        rec = create_approval_record(
            res, spec, approved=True, reviewer_id="alice", reviewed_assessments=confirmed
        )

        ok = diagnose_approval_record(rec, reviewed, spec)
        self.assertTrue(ok.is_valid)
        self.assertEqual(ok.status, ApprovalVerificationStatus.VALID)

        self.assertEqual(
            diagnose_approval_record(None, reviewed, spec).status,
            ApprovalVerificationStatus.MISSING_RECORD,
        )
        self.assertEqual(
            diagnose_approval_record(
                rec, replace(reviewed, lifecycle_state=CandidateLifecycleState.REJECTED), spec
            ).status,
            ApprovalVerificationStatus.INVALID_CANDIDATE_STATE,
        )
        self.assertEqual(
            diagnose_approval_record(
                replace(rec, review_status=CandidateLifecycleState.REJECTED), reviewed, spec
            ).status,
            ApprovalVerificationStatus.REVIEW_STATUS_INVALID,
        )
        self.assertEqual(
            diagnose_approval_record(
                rec, replace(reviewed, candidate_id="CAND-OTHER"), spec
            ).status,
            ApprovalVerificationStatus.CANDIDATE_ID_MISMATCH,
        )
        self.assertEqual(
            diagnose_approval_record(
                rec, replace(reviewed, candidate_version=9), spec
            ).status,
            ApprovalVerificationStatus.CANDIDATE_VERSION_MISMATCH,
        )
        self.assertEqual(
            diagnose_approval_record(
                rec, replace(reviewed, parent_candidate_id="CAND-PARENT"), spec
            ).status,
            ApprovalVerificationStatus.PARENT_CANDIDATE_MISMATCH,
        )
        self.assertEqual(
            diagnose_approval_record(
                rec, reviewed, spec, state_model_schema_version="sf-model-v9.9"
            ).status,
            ApprovalVerificationStatus.VERSION_MISMATCH,
        )
        self.assertEqual(
            diagnose_approval_record(
                rec,
                reviewed,
                replace(spec, original_text_sha256="f" * 64),
            ).status,
            ApprovalVerificationStatus.SPEC_MISMATCH,
        )
        self.assertEqual(
            diagnose_approval_record(
                rec, reviewed, spec, limits=StateFlowLimits(max_entities=16)
            ).status,
            ApprovalVerificationStatus.LIMITS_MISMATCH,
        )
        self.assertEqual(
            diagnose_approval_record(
                replace(rec, canonical_model_sha256="a" * 64), reviewed, spec
            ).status,
            ApprovalVerificationStatus.MODEL_HASH_MISMATCH,
        )
        self.assertEqual(
            diagnose_approval_record(
                replace(rec, support_assessments_sha256="b" * 64), reviewed, spec
            ).status,
            ApprovalVerificationStatus.ASSESSMENT_HASH_MISMATCH,
        )
        self.assertEqual(
            diagnose_approval_record(
                replace(rec, approval_fingerprint="c" * 64), reviewed, spec
            ).status,
            ApprovalVerificationStatus.OTHER_INVALID,
        )

        # Invalidated candidate without a record returns INVALID_CANDIDATE_STATE (never MISSING_RECORD)
        self.assertEqual(
            diagnose_approval_record(
                None, replace(reviewed, lifecycle_state=CandidateLifecycleState.INVALIDATED), spec
            ).status,
            ApprovalVerificationStatus.INVALID_CANDIDATE_STATE,
        )

        # Unconfirmed / UNSUPPORTED / UNRESOLVED element assessments -> REVIEW_STATUS_INVALID
        for bad_sup in (
            SemanticSupportStatus.AI_PROPOSED_UNREVIEWED,
            SemanticSupportStatus.UNSUPPORTED,
            SemanticSupportStatus.UNRESOLVED,
        ):
            bad_assess = (replace(confirmed[0], semantic_support=bad_sup),) + confirmed[1:]
            d_sup = diagnose_approval_record(
                rec, replace(reviewed, element_assessments=bad_assess), spec
            )
            self.assertEqual(d_sup.status, ApprovalVerificationStatus.REVIEW_STATUS_INVALID)
            self.assertFalse(d_sup.is_valid)
            self.assertEqual(
                verify_approval_record(
                    rec, replace(reviewed, element_assessments=bad_assess), spec
                ),
                d_sup.is_valid,
            )

        # Deterministic validation failure (e.g., model.spec_id != spec.spec_id or invalid entity ref)
        bad_model = replace(
            res.model,
            entities=(
                StateEntity(
                    entity_id="E-BAD",
                    name="Bad",
                    source_claims=(ClaimSourceRef("REQ-999", "action", ProvenanceKind.EXPLICIT),),
                ),
            ),
        )
        d_val = diagnose_approval_record(
            rec, replace(reviewed, model=bad_model), spec
        )
        self.assertEqual(d_val.status, ApprovalVerificationStatus.VALIDATION_FAILED)
        self.assertFalse(d_val.is_valid)

        # Normalized spec hash change -> SPEC_MISMATCH; validator version mismatch -> VERSION_MISMATCH
        self.assertEqual(
            diagnose_approval_record(
                rec, reviewed, replace(spec, normalized_text_sha256="e" * 64)
            ).status,
            ApprovalVerificationStatus.SPEC_MISMATCH,
        )
        self.assertEqual(
            diagnose_approval_record(
                rec, reviewed, spec, stateflow_validator_version="sf-val-v9.9"
            ).status,
            ApprovalVerificationStatus.VERSION_MISMATCH,
        )


class TestEnrichmentProviderAndRepairSafety(unittest.TestCase):
    def test_invalid_inputs_fail_before_provider_invocation(self) -> None:
        spec, _ = _make_sample_spec()
        provider = _ScriptedFakeProvider([])
        with self.assertRaises(StateFlowEnrichmentError):
            enrich_state_model(spec, provider, limits=StateFlowLimits(max_enrichment_prompt_chars=50))
        with self.assertRaises(StateFlowEnrichmentError):
            enrich_state_model(spec, provider, max_response_bytes=0)
        with self.assertRaises(StateFlowEnrichmentError):
            enrich_state_model(spec, object())  # type: ignore[arg-type]
        self.assertEqual(len(provider.requests), 0)

    def test_provider_failure_truncated_and_oversized_fail_closed_without_retry(self) -> None:
        spec, _ = _make_sample_spec()

        secret_in_exc = "PROVIDER-BEARER-SECRET-777"
        for exc in (
            LLMConnectionError(f"down {secret_in_exc}"),
            LLMTimeoutError(f"timeout {secret_in_exc}"),
        ):
            p = _ScriptedFakeProvider([exc])
            res = enrich_state_model(spec, p)
            self.assertEqual(res.lifecycle_state, CandidateLifecycleState.INVALIDATED)
            self.assertIsNone(res.model)
            self.assertEqual(len(p.requests), 1)
            self.assertNotIn(secret_in_exc, " ".join(res.diagnostics))
            self.assertNotIn(secret_in_exc, repr(res.metadata))

        p_trunc = _ScriptedFakeProvider([_resp('{"entities": [', truncated=True)])
        res_trunc = enrich_state_model(spec, p_trunc)
        self.assertEqual(res_trunc.lifecycle_state, CandidateLifecycleState.INVALIDATED)
        self.assertIsNone(res_trunc.model)
        self.assertEqual(len(p_trunc.requests), 1)

        # Multi-byte UTF-8 response: 40 chars == 80 UTF-8 bytes > 64 bytes limit
        p_utf8_big = _ScriptedFakeProvider([_resp("é" * 40)])
        res_utf8_big = enrich_state_model(spec, p_utf8_big, max_response_bytes=64)
        self.assertEqual(res_utf8_big.lifecycle_state, CandidateLifecycleState.INVALIDATED)
        self.assertIsNone(res_utf8_big.model)
        self.assertEqual(len(p_utf8_big.requests), 1)

        # Invalid Unicode (unpaired surrogate) fails closed without unhandled exception
        p_bad_uni = _ScriptedFakeProvider([_resp("\ud800")])
        res_bad_uni = enrich_state_model(spec, p_bad_uni)
        self.assertEqual(res_bad_uni.lifecycle_state, CandidateLifecycleState.INVALIDATED)
        self.assertIsNone(res_bad_uni.model)
        self.assertEqual(len(p_bad_uni.requests), 1)

        secret_marker = "SECRET-TOKEN-DO-NOT-LEAK"
        p_big = _ScriptedFakeProvider([_resp(secret_marker * 100)])
        res_big = enrich_state_model(spec, p_big, max_response_bytes=64)
        self.assertEqual(res_big.lifecycle_state, CandidateLifecycleState.INVALIDATED)
        self.assertIsNone(res_big.model)
        self.assertEqual(len(p_big.requests), 1)
        self.assertNotIn(secret_marker, " ".join(res_big.diagnostics))

    def test_one_successful_repair_and_exhausted_repair_limit(self) -> None:
        spec, _ = _make_sample_spec()
        secret_in_bad_json = "RAW_SECRET_PAYLOAD_999"

        p_ok = _ScriptedFakeProvider(
            [_resp(f"not json {secret_in_bad_json}"), _resp(_valid_candidate_json())]
        )
        res_ok = enrich_state_model(spec, p_ok, limits=StateFlowLimits(max_enrichment_retries=1))
        self.assertEqual(res_ok.lifecycle_state, CandidateLifecycleState.AWAITING_REVIEW)
        self.assertIsNotNone(res_ok.model)
        self.assertEqual(res_ok.metadata.repair_attempts_used, 1)  # type: ignore[union-attr]
        self.assertEqual(len(p_ok.requests), 2)

        p_fail = _ScriptedFakeProvider([_resp(f"bad json {secret_in_bad_json}")])
        res_fail = enrich_state_model(spec, p_fail, limits=StateFlowLimits(max_enrichment_retries=0))
        self.assertEqual(res_fail.lifecycle_state, CandidateLifecycleState.INVALIDATED)
        self.assertIsNone(res_fail.model)
        self.assertEqual(len(p_fail.requests), 1)
        self.assertNotIn(secret_in_bad_json, " ".join(res_fail.diagnostics))
        self.assertNotIn(secret_in_bad_json, repr(res_fail.metadata))

    def test_enrichment_sends_schema_and_think_false_on_first_and_repair_calls(self) -> None:
        from featureguard.stateflow.enrichment_prompts import CandidateEnrichmentPayload

        spec, _ = _make_sample_spec()
        expected_schema = CandidateEnrichmentPayload.model_json_schema()
        provider = _ScriptedFakeProvider([_resp("not-json"), _resp(_valid_candidate_json())])
        res = enrich_state_model(spec, provider, limits=StateFlowLimits(max_enrichment_retries=1))
        self.assertEqual(res.lifecycle_state, CandidateLifecycleState.AWAITING_REVIEW)
        self.assertEqual(len(provider.requests), 2)
        for req in provider.requests:
            self.assertEqual(req.response_schema, expected_schema)
            self.assertIs(req.think, False)

    def test_schema_validation_errors_report_paths_and_never_echo_inputs(self) -> None:
        spec, _ = _make_sample_spec()
        secret = "SUPER-SECRET-INPUT-VALUE-12345"
        bad_payload = json.dumps(
            {
                "entities": [
                    {
                        "entity_id": secret,
                        "name": 12345,
                        "source_claims": "not-a-list",
                        "unexpected_key": secret,
                    }
                ],
                "transitions": [
                    {
                        "transition_id": secret,
                        "name": "Bad",
                        "action_claim": {
                            "requirement_id": secret,
                            "claim_ref": "action",
                            "provenance": secret,
                        },
                    }
                ],
            }
        )
        provider = _ScriptedFakeProvider([_resp(bad_payload), _resp(bad_payload)])
        res = enrich_state_model(spec, provider, limits=StateFlowLimits(max_enrichment_retries=1))
        self.assertEqual(res.lifecycle_state, CandidateLifecycleState.INVALIDATED)
        diag_text = "\n".join(res.diagnostics)
        self.assertIn("Schema validation failed", diag_text)
        self.assertIn("entities.0.name:", diag_text)
        self.assertIn("entities.0.source_claims:", diag_text)
        self.assertIn("entities.0.unexpected_key:", diag_text)
        self.assertNotIn(secret, diag_text)
        # Repair prompt also contains paths/types and no secret input value
        self.assertEqual(len(provider.requests), 2)
        repair_prompt = provider.requests[1].user_prompt
        self.assertIn("entities.0.name:", repair_prompt)
        self.assertNotIn(secret, repair_prompt)
        # Bound: header + at most 10 error lines
        self.assertLessEqual(len(res.diagnostics), 11)

    def test_valid_candidate_json_conforms_to_model_json_schema(self) -> None:
        from featureguard.stateflow.enrichment_prompts import CandidateEnrichmentPayload

        raw_valid = json.loads(_valid_candidate_json())
        validated = CandidateEnrichmentPayload.model_validate(raw_valid)
        self.assertIsNotNone(validated)
        schema = CandidateEnrichmentPayload.model_json_schema()
        self.assertIn("properties", schema)
        self.assertIn("entities", schema["properties"])
        self.assertIn("transitions", schema["properties"])
        # Confirm serialized valid dict round-trips cleanly against schema fields
        self.assertTrue(set(raw_valid.keys()).issubset(set(schema["properties"].keys())))

    def test_empty_model_cannot_be_approved(self) -> None:
        spec, _ = _make_sample_spec()
        empty_provider = _ScriptedFakeProvider(
            [_resp(json.dumps({"entities": [], "variables": [], "transitions": [], "invariants": [], "gaps": []}))]
        )
        res = enrich_state_model(spec, empty_provider)
        self.assertEqual(res.lifecycle_state, CandidateLifecycleState.AWAITING_REVIEW)
        assert res.model is not None
        self.assertEqual(res.model.transitions, ())
        with self.assertRaises(StateFlowEnrichmentError) as ctx:
            create_approval_record(res, spec, approved=True, reviewer_id="alice")
        self.assertIn("zero transitions", str(ctx.exception).lower())

    def test_enrichment_prompt_includes_valid_claim_refs(self) -> None:
        import hashlib
        from featureguard.requirements.models import EvaluabilityKind, Invariant
        from featureguard.stateflow.enrichment_prompts import (
            ENRICHMENT_PROMPT_VERSION,
            build_enrichment_prompts,
        )
        from featureguard.stateflow.validator import _validate_claim_ref_against_spec

        self.assertEqual(ENRICHMENT_PROMPT_VERSION, "sf-enrich-v1.1")
        text = "User must be logged in. A user gets 200 and rate limit applies."
        digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
        span = SourceSpan(0, len(text), 1, 1, text)
        req = AtomicRequirement(
            requirement_id="REQ-001",
            title="Test",
            actor=ProvenancedClaim("User", ProvenanceKind.EXPLICIT, span),
            preconditions=(ProvenancedClaim("logged in", ProvenanceKind.EXPLICIT, span),),
            action=ProvenancedClaim("gets 200", ProvenanceKind.EXPLICIT, span),
            expected_outcomes=(ProvenancedClaim("200", ProvenanceKind.EXPLICIT, span),),
            constraints=(ProvenancedClaim("rate limit", ProvenanceKind.EXPLICIT, span),),
            invariants=(
                Invariant("INV-1", "always 200", ProvenanceKind.EXPLICIT, EvaluabilityKind.HUMAN_READABLE_ONLY, None, span),
            ),
            source_span=span,
            status=RequirementStatus.CLEAR,
        )
        g_inv = Invariant("INV-G1", "global rule", ProvenanceKind.EXPLICIT, EvaluabilityKind.HUMAN_READABLE_ONLY, None, span)
        spec = ExpectedBehaviourSpec("spec-refs", digest, digest, (req,), global_invariants=(g_inv,))
        _, user_prompt = build_enrichment_prompts(spec)
        start_marker = "<<<UNTRUSTED_REQUIREMENT_SPEC>>>\n"
        end_marker = "\n<<<END_UNTRUSTED_REQUIREMENT_SPEC>>>"
        raw_json = user_prompt.split(start_marker, 1)[1].split(end_marker, 1)[0]
        parsed = json.loads(raw_json)

        r0 = parsed["requirements"][0]
        collected: list[tuple[str, str, ProvenanceKind]] = [
            ("REQ-001", r0["actor"]["claim_ref"], ProvenanceKind(r0["actor"]["provenance"])),
            ("REQ-001", r0["preconditions"][0]["claim_ref"], ProvenanceKind(r0["preconditions"][0]["provenance"])),
            ("REQ-001", r0["action"]["claim_ref"], ProvenanceKind(r0["action"]["provenance"])),
            ("REQ-001", r0["expected_outcomes"][0]["claim_ref"], ProvenanceKind(r0["expected_outcomes"][0]["provenance"])),
            ("REQ-001", r0["constraints"][0]["claim_ref"], ProvenanceKind(r0["constraints"][0]["provenance"])),
            ("REQ-001", r0["invariants"][0]["claim_ref"], ProvenanceKind(r0["invariants"][0]["provenance"])),
            ("REQ-001", parsed["global_invariants"][0]["claim_ref"], ProvenanceKind(parsed["global_invariants"][0]["provenance"])),
        ]
        self.assertEqual(
            [c[1] for c in collected],
            [
                "actor",
                "preconditions[0]",
                "action",
                "expected_outcomes[0]",
                "constraints[0]",
                "invariants[0]",
                "global_invariants[0]",
            ],
        )
        for req_id, claim_ref, prov in collected:
            issues: list = []
            _validate_claim_ref_against_spec(
                ClaimSourceRef(req_id, claim_ref, prov),
                "transition",
                "T-1",
                spec,
                issues,
            )
            self.assertEqual(issues, [], f"claim_ref {claim_ref!r} failed validator: {issues}")


if __name__ == "__main__":
    unittest.main()
