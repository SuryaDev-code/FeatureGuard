"""Immutable domain models for FeatureGuard static Code Intelligence (M5)."""

from dataclasses import dataclass
from enum import StrEnum
import re


_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


def _require_non_empty_str(name: str, value: object) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{name} must be a non-empty string.")
    return value


def _require_int(name: str, value: object, *, minimum: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise ValueError(f"{name} must be an integer >= {minimum}.")
    return value


def _require_tuple(name: str, value: object) -> None:
    if not isinstance(value, tuple):
        raise ValueError(f"{name} must be a tuple.")


def _require_sha256(name: str, value: object) -> str:
    if not isinstance(value, str) or not _SHA256_HEX_RE.match(value):
        raise ValueError(f"{name} must be a 64-character lowercase hex SHA-256.")
    return value


class EvidenceOrigin(StrEnum):
    """Distinguishes directly observed AST/file facts from inferred relationships."""

    OBSERVED_FACT = "observed_fact"
    INFERRED_RELATIONSHIP = "inferred_relationship"


class SymbolKind(StrEnum):
    """Python symbol construct categories."""

    MODULE = "module"
    CLASS = "class"
    FUNCTION = "function"
    ASYNC_FUNCTION = "async_function"
    METHOD = "method"
    ASYNC_METHOD = "async_method"


class FrameworkKind(StrEnum):
    """Recognized REST framework identities."""

    FASTAPI = "fastapi"
    FLASK = "flask"
    UNKNOWN = "unknown"


class ScanIssueSeverity(StrEnum):
    """Severity of a per-file or scan-level issue."""

    SKIPPED = "skipped"
    WARNING = "warning"
    ERROR = "error"


class FieldRequiredness(StrEnum):
    """Conservative static requiredness classification for schema fields."""

    REQUIRED = "required"
    OPTIONAL = "optional"
    UNDETERMINED = "undetermined"


class DependencyKind(StrEnum):
    """Static dependency edge categories (imports only in M5 MVP)."""

    IMPORT = "import"


class MatchStrength(StrEnum):
    """Deterministic lexical/structural match strength for advisory traceability."""

    WEAK = "weak"
    MODERATE = "moderate"
    STRONG = "strong"


@dataclass(frozen=True)
class CodeLocation:
    """Exact file, line, Unicode character column, and UTF-8 byte column location."""

    relative_path: str
    file_sha256: str
    line_start: int
    line_end: int
    char_col_start: int
    char_col_end: int
    utf8_col_start: int
    utf8_col_end: int
    excerpt: str

    def __post_init__(self) -> None:
        _require_non_empty_str("relative_path", self.relative_path)
        _require_sha256("file_sha256", self.file_sha256)
        l_start = _require_int("line_start", self.line_start, minimum=1)
        l_end = _require_int("line_end", self.line_end, minimum=1)
        if l_end < l_start:
            raise ValueError("line_end must be >= line_start.")
        c_start = _require_int("char_col_start", self.char_col_start, minimum=0)
        c_end = _require_int("char_col_end", self.char_col_end, minimum=0)
        u_start = _require_int("utf8_col_start", self.utf8_col_start, minimum=0)
        u_end = _require_int("utf8_col_end", self.utf8_col_end, minimum=0)
        if l_start == l_end and c_end < c_start:
            raise ValueError("char_col_end must be >= char_col_start on a single line.")
        if l_start == l_end and u_end < u_start:
            raise ValueError("utf8_col_end must be >= utf8_col_start on a single line.")
        if not isinstance(self.excerpt, str):
            raise ValueError("excerpt must be a string.")


@dataclass(frozen=True)
class FileRecord:
    """Metadata for a safely scanned Python source file."""

    relative_path: str
    file_sha256: str
    size_bytes: int
    line_count: int

    def __post_init__(self) -> None:
        _require_non_empty_str("relative_path", self.relative_path)
        _require_sha256("file_sha256", self.file_sha256)
        _require_int("size_bytes", self.size_bytes, minimum=0)
        _require_int("line_count", self.line_count, minimum=0)


@dataclass(frozen=True)
class SymbolEvidence:
    """Statically extracted Python module, class, function, or method."""

    symbol_id: str
    module_name: str
    name: str
    qualified_name: str
    kind: SymbolKind
    signature: str
    location: CodeLocation
    decorators: tuple[str, ...] = ()
    origin: EvidenceOrigin = EvidenceOrigin.OBSERVED_FACT

    def __post_init__(self) -> None:
        _require_non_empty_str("symbol_id", self.symbol_id)
        _require_non_empty_str("module_name", self.module_name)
        _require_non_empty_str("name", self.name)
        _require_non_empty_str("qualified_name", self.qualified_name)
        if not isinstance(self.kind, SymbolKind):
            raise ValueError("kind must be a SymbolKind.")
        if not isinstance(self.signature, str):
            raise ValueError("signature must be a string.")
        _require_tuple("decorators", self.decorators)
        if not isinstance(self.origin, EvidenceOrigin):
            raise ValueError("origin must be an EvidenceOrigin.")


@dataclass(frozen=True)
class SchemaField:
    """A single statically extracted schema field."""

    name: str
    type_annotation: str
    requiredness: FieldRequiredness
    default_present: bool = False
    has_default_factory: bool = False

    def __post_init__(self) -> None:
        _require_non_empty_str("name", self.name)
        if not isinstance(self.type_annotation, str):
            raise ValueError("type_annotation must be a string.")
        if not isinstance(self.requiredness, FieldRequiredness):
            raise ValueError("requiredness must be a FieldRequiredness.")
        if not isinstance(self.default_present, bool) or not isinstance(
            self.has_default_factory, bool
        ):
            raise ValueError("default_present and has_default_factory must be booleans.")


@dataclass(frozen=True)
class SchemaEvidence:
    """Statically extracted Pydantic/model schema declaration."""

    schema_id: str
    name: str
    base_classes: tuple[str, ...]
    fields: tuple[SchemaField, ...]
    location: CodeLocation
    origin: EvidenceOrigin = EvidenceOrigin.OBSERVED_FACT

    def __post_init__(self) -> None:
        _require_non_empty_str("schema_id", self.schema_id)
        _require_non_empty_str("name", self.name)
        _require_tuple("base_classes", self.base_classes)
        _require_tuple("fields", self.fields)
        if not isinstance(self.origin, EvidenceOrigin):
            raise ValueError("origin must be an EvidenceOrigin.")


@dataclass(frozen=True)
class RouteEvidence:
    """Statically extracted REST route declaration."""

    route_id: str
    framework: FrameworkKind
    http_method: str
    path: str
    handler_qualified_name: str
    location: CodeLocation
    request_schema_names: tuple[str, ...] = ()
    response_schema_name: str | None = None
    status_code_hint: int | None = None
    origin: EvidenceOrigin = EvidenceOrigin.OBSERVED_FACT

    def __post_init__(self) -> None:
        _require_non_empty_str("route_id", self.route_id)
        if not isinstance(self.framework, FrameworkKind):
            raise ValueError("framework must be a FrameworkKind.")
        _require_non_empty_str("http_method", self.http_method)
        _require_non_empty_str("path", self.path)
        _require_non_empty_str("handler_qualified_name", self.handler_qualified_name)
        _require_tuple("request_schema_names", self.request_schema_names)
        if self.status_code_hint is not None:
            hint = _require_int("status_code_hint", self.status_code_hint, minimum=100)
            if hint > 599:
                raise ValueError("status_code_hint must be in [100, 599].")
        if not isinstance(self.origin, EvidenceOrigin):
            raise ValueError("origin must be an EvidenceOrigin.")


@dataclass(frozen=True)
class DependencyEdge:
    """Static module import dependency edge."""

    source_module: str
    target_module: str
    imported_names: tuple[str, ...]
    is_internal: bool
    location: CodeLocation
    kind: DependencyKind = DependencyKind.IMPORT
    origin: EvidenceOrigin = EvidenceOrigin.OBSERVED_FACT

    def __post_init__(self) -> None:
        _require_non_empty_str("source_module", self.source_module)
        _require_non_empty_str("target_module", self.target_module)
        _require_tuple("imported_names", self.imported_names)
        if not isinstance(self.is_internal, bool):
            raise ValueError("is_internal must be a boolean.")
        if not isinstance(self.kind, DependencyKind):
            raise ValueError("kind must be a DependencyKind.")
        if not isinstance(self.origin, EvidenceOrigin):
            raise ValueError("origin must be an EvidenceOrigin.")


@dataclass(frozen=True)
class ScanIssue:
    """Non-fatal issue or skip recorded during static codebase inspection."""

    relative_path: str
    code: str
    severity: ScanIssueSeverity
    message: str

    def __post_init__(self) -> None:
        _require_non_empty_str("relative_path", self.relative_path)
        _require_non_empty_str("code", self.code)
        if not isinstance(self.severity, ScanIssueSeverity):
            raise ValueError("severity must be a ScanIssueSeverity.")
        _require_non_empty_str("message", self.message)


@dataclass(frozen=True)
class CodeEvidence:
    """Supporting structural evidence extracted from a candidate Python project."""

    root_label: str
    files: tuple[FileRecord, ...] = ()
    symbols: tuple[SymbolEvidence, ...] = ()
    schemas: tuple[SchemaEvidence, ...] = ()
    routes: tuple[RouteEvidence, ...] = ()
    dependencies: tuple[DependencyEdge, ...] = ()
    issues: tuple[ScanIssue, ...] = ()
    truncated: bool = False
    snapshot_consistent: bool = True

    def __post_init__(self) -> None:
        _require_non_empty_str("root_label", self.root_label)
        _require_tuple("files", self.files)
        _require_tuple("symbols", self.symbols)
        _require_tuple("schemas", self.schemas)
        _require_tuple("routes", self.routes)
        _require_tuple("dependencies", self.dependencies)
        _require_tuple("issues", self.issues)
        if not isinstance(self.truncated, bool) or not isinstance(
            self.snapshot_consistent, bool
        ):
            raise ValueError("truncated and snapshot_consistent must be booleans.")


@dataclass(frozen=True)
class TraceabilityLink:
    """Advisory, non-authoritative hypothesis linking a requirement to code evidence."""

    requirement_id: str
    target_kind: str
    target_id: str
    match_strength: MatchStrength
    match_reasons: tuple[str, ...]
    origin: EvidenceOrigin = EvidenceOrigin.INFERRED_RELATIONSHIP

    def __post_init__(self) -> None:
        _require_non_empty_str("requirement_id", self.requirement_id)
        if self.target_kind not in {"route", "symbol"}:
            raise ValueError("target_kind must be 'route' or 'symbol'.")
        _require_non_empty_str("target_id", self.target_id)
        if not isinstance(self.match_strength, MatchStrength):
            raise ValueError("match_strength must be a MatchStrength.")
        _require_tuple("match_reasons", self.match_reasons)
        if not self.match_reasons:
            raise ValueError("match_reasons must be non-empty.")
        if self.origin is not EvidenceOrigin.INFERRED_RELATIONSHIP:
            raise ValueError("TraceabilityLink.origin must be INFERRED_RELATIONSHIP.")
