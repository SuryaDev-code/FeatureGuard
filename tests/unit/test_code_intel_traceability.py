"""Unit tests for deterministic, non-inflating advisory requirement traceability."""

import hashlib
import unittest

from featureguard.code_intel import (
    CodeEvidence,
    CodeLocation,
    EvidenceOrigin,
    FieldRequiredness,
    FrameworkKind,
    MatchStrength,
    RouteEvidence,
    SchemaEvidence,
    SchemaField,
    SymbolEvidence,
    SymbolKind,
    suggest_traceability,
)
from featureguard.code_intel.traceability import _tokenize
from featureguard.requirements.models import (
    AmbiguityFlag,
    AtomicRequirement,
    ExpectedBehaviourSpec,
    ProvenancedClaim,
    ProvenanceKind,
    RequirementStatus,
    SourceSpan,
)


def _sha() -> str:
    return hashlib.sha256(b"src").hexdigest()


def _loc(path: str = "app/main.py") -> CodeLocation:
    return CodeLocation(
        relative_path=path,
        file_sha256=_sha(),
        line_start=1,
        line_end=1,
        char_col_start=0,
        char_col_end=10,
        utf8_col_start=0,
        utf8_col_end=10,
        excerpt="def fn():",
    )


def _span(text: str) -> SourceSpan:
    return SourceSpan(
        char_start=0,
        char_end=len(text),
        line_start=1,
        line_end=1,
        excerpt=text,
    )


def _claim(text: str, prov: ProvenanceKind = ProvenanceKind.EXPLICIT) -> ProvenancedClaim:
    return ProvenancedClaim(
        text=text,
        provenance=prov,
        source_span=_span(text) if prov is ProvenanceKind.EXPLICIT else None,
    )


def _spec(*reqs: AtomicRequirement) -> ExpectedBehaviourSpec:
    digest = _sha()
    return ExpectedBehaviourSpec(
        spec_id="spec-t",
        original_text_sha256=digest,
        normalized_text_sha256=digest,
        requirements=reqs,
    )


class TestTraceabilityScoring(unittest.TestCase):
    """Regression tests for generic stopwords, duplicate-token inflation, and provenance."""

    def test_generic_terms_and_http_method_only_produce_no_links(self) -> None:
        ev = CodeEvidence(
            root_label="app",
            schemas=(
                SchemaEvidence(
                    schema_id="sch-1",
                    name="UserModel",
                    base_classes=("BaseModel",),
                    fields=(
                        SchemaField("data", "dict", FieldRequiredness.REQUIRED),
                        SchemaField("status", "str", FieldRequiredness.REQUIRED),
                        SchemaField("item", "str", FieldRequiredness.REQUIRED),
                    ),
                    location=_loc(),
                ),
            ),
            routes=(
                RouteEvidence(
                    route_id="rt-generic",
                    framework=FrameworkKind.FASTAPI,
                    http_method="GET",
                    path="/items",
                    handler_qualified_name="app.get_user_data",
                    location=_loc(),
                    request_schema_names=("UserModel",),
                ),
            ),
        )
        req = AtomicRequirement(
            requirement_id="REQ-001",
            title="Get user model status data",
            actor=_claim("User"),
            preconditions=(),
            action=_claim("create and get user data item status"),
            expected_outcomes=(_claim("Returns model data"),),
            constraints=(),
            invariants=(),
            source_span=_span("create and get user data item status"),
            status=RequirementStatus.CLEAR,
        )
        links = suggest_traceability(_spec(req), ev)
        self.assertEqual(links, ())

    def test_repeated_single_token_across_fields_does_not_inflate_to_strong(self) -> None:
        ev = CodeEvidence(
            root_label="app",
            schemas=(
                SchemaEvidence(
                    schema_id="sch-order",
                    name="Order",
                    base_classes=("BaseModel",),
                    fields=(SchemaField("order", "str", FieldRequiredness.REQUIRED),),
                    location=_loc(),
                ),
            ),
            routes=(
                RouteEvidence(
                    route_id="rt-order",
                    framework=FrameworkKind.FASTAPI,
                    http_method="DELETE",
                    path="/orders",
                    handler_qualified_name="app.manage_orders",
                    location=_loc(),
                    request_schema_names=("Order",),
                ),
            ),
        )
        # No DELETE method hint -> 'orders' normalizes to 'order' (1 distinct token) -> WEAK
        req = AtomicRequirement(
            requirement_id="REQ-001",
            title="Inspect orders",
            actor=None,
            preconditions=(),
            action=_claim("inspect orders"),
            expected_outcomes=(_claim("Order inspected"),),
            constraints=(),
            invariants=(),
            source_span=_span("inspect orders"),
            status=RequirementStatus.CLEAR,
        )
        links = suggest_traceability(_spec(req), ev)
        self.assertEqual(len(links), 1)
        self.assertEqual(links[0].match_strength, MatchStrength.WEAK)

    def test_camel_snake_singularization_and_strong_vs_moderate_rules(self) -> None:
        ev = CodeEvidence(
            root_label="app",
            schemas=(
                SchemaEvidence(
                    schema_id="sch-pay",
                    name="PaymentPayload",
                    base_classes=("BaseModel",),
                    fields=(SchemaField("invoiceCode", "str", FieldRequiredness.REQUIRED),),
                    location=_loc(),
                ),
            ),
            routes=(
                RouteEvidence(
                    route_id="rt-pay-post",
                    framework=FrameworkKind.FASTAPI,
                    http_method="POST",
                    path="/payments",
                    handler_qualified_name="app.submit_payment",
                    location=_loc(),
                    request_schema_names=("PaymentPayload",),
                ),
                RouteEvidence(
                    route_id="rt-pay-get",
                    framework=FrameworkKind.FASTAPI,
                    http_method="GET",
                    path="/payments",
                    handler_qualified_name="app.list_payments",
                    location=_loc(),
                ),
            ),
            symbols=(
                SymbolEvidence(
                    symbol_id="sym-helper",
                    module_name="app.billing",
                    name="reconcile_invoice_payment",
                    qualified_name="app.billing.reconcile_invoice_payment",
                    kind=SymbolKind.FUNCTION,
                    signature="(invoice_code: str) -> bool",
                    location=_loc(),
                ),
            ),
        )
        req = AtomicRequirement(
            requirement_id="REQ-001",
            title="Submit payment with invoiceCode",
            actor=None,
            preconditions=(),
            action=_claim("submit payment for invoice"),
            expected_outcomes=(_claim("Payment is recorded"),),
            constraints=(),
            invariants=(),
            source_span=_span("submit payment for invoice"),
            status=RequirementStatus.CLEAR,
        )
        links = suggest_traceability(_spec(req), ev)
        by_target = {lnk.target_id: lnk for lnk in links}
        # rt-pay-post has 2+ distinct tokens (payment, invoice) + POST hint + schema -> STRONG
        self.assertEqual(by_target["rt-pay-post"].match_strength, MatchStrength.STRONG)
        # rt-pay-get has 1 distinct token (payment) without GET hint -> WEAK
        self.assertEqual(by_target["rt-pay-get"].match_strength, MatchStrength.WEAK)
        # sym-helper has 2 distinct tokens (invoice, payment) -> MODERATE
        self.assertEqual(by_target["sym-helper"].match_strength, MatchStrength.MODERATE)

    def test_unresolved_spec_is_not_mutated_and_links_stay_inferred(self) -> None:
        ev = CodeEvidence(
            root_label="app",
            routes=(
                RouteEvidence(
                    route_id="rt-1",
                    framework=FrameworkKind.FASTAPI,
                    http_method="POST",
                    path="/widgets",
                    handler_qualified_name="app.create_widget",
                    location=_loc(),
                ),
            ),
        )
        req = AtomicRequirement(
            requirement_id="REQ-001",
            title="Create widget",
            actor=None,
            preconditions=(),
            action=_claim("create widget", ProvenanceKind.INFERRED),
            expected_outcomes=(),
            constraints=(),
            invariants=(),
            source_span=_span("create widget"),
            status=RequirementStatus.NEEDS_CLARIFICATION,
            ambiguities=(AmbiguityFlag("A1", "Missing outcome", "What status?"),),
        )
        spec = _spec(req)
        links = suggest_traceability(spec, ev)
        self.assertEqual(len(links), 1)
        self.assertEqual(links[0].origin, EvidenceOrigin.INFERRED_RELATIONSHIP)
        self.assertEqual(spec.requirements[0].status, RequirementStatus.NEEDS_CLARIFICATION)
        self.assertEqual(spec.requirements[0].action.provenance, ProvenanceKind.INFERRED)

    def test_plural_canonicalization_preserves_singulars_and_avoids_token_duplication(self) -> None:
        pairs = [
            ("order", "orders", {"order"}),
            ("status", "statuses", set()),  # stopword in both forms
            ("analysis", "analyses", {"analysis"}),
            ("news", "news", {"news"}),
            ("business", "businesses", {"business"}),
            ("class", "classes", {"class"}),
            ("address", "addresses", {"address"}),
            ("process", "processes", {"process"}),
        ]
        for singular, plural, expected in pairs:
            self.assertEqual(_tokenize(singular), expected, msg=f"singular={singular}")
            self.assertEqual(_tokenize(plural), expected, msg=f"plural={plural}")

        # Single plural word produces at most 1 canonical token
        self.assertEqual(len(_tokenize("orders")), 1)
        # CamelCase and snake_case normalization
        self.assertEqual(_tokenize("billingAddress_lineOne"), {"billing", "address", "line", "one"})


if __name__ == "__main__":
    unittest.main()
