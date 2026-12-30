"""CLI command handlers (M8.3, M8.4 & M8.5)."""

from featureguard.cli.commands.bindings import (
    handle_bindings_import,
    handle_bindings_init,
    handle_bindings_show,
)
from featureguard.cli.commands.candidate import (
    handle_candidate_create,
    handle_candidate_export,
    handle_candidate_import,
    handle_candidate_link_spec,
    handle_candidate_list,
    handle_candidate_set_env,
    handle_candidate_show,
    handle_candidate_unset_env,
    handle_candidate_validate,
)
from featureguard.cli.commands.checks import handle_checks
from featureguard.cli.commands.code import (
    handle_code_analyze,
    handle_code_evidence,
    handle_code_export,
    handle_code_inspect,
    handle_code_trace,
)
from featureguard.cli.commands.contract import handle_contract
from featureguard.cli.commands.coverage import handle_coverage_analyze
from featureguard.cli.commands.dashboard import handle_dashboard
from featureguard.cli.commands.desktop import handle_desktop
from featureguard.cli.commands.mapping import handle_mapping
from featureguard.cli.commands.config import (
    handle_config_init,
    handle_config_show,
    handle_config_validate,
)
from featureguard.cli.commands.diagnose import (
    handle_diagnose_capture,
    handle_diagnose_compare,
    handle_diagnose_list,
    handle_diagnose_localize,
    handle_diagnose_prepare_reproduction,
    handle_diagnose_show,
    handle_diagnose_workflow,
)
from featureguard.cli.commands.doctor import handle_doctor
from featureguard.cli.commands.init import handle_init
from featureguard.cli.commands.knowledge import (
    handle_knowledge_candidates,
    handle_knowledge_deprecate,
    handle_knowledge_history,
    handle_knowledge_list,
    handle_knowledge_promote,
    handle_knowledge_revoke,
    handle_knowledge_search,
    handle_knowledge_show,
    handle_knowledge_validate,
)
from featureguard.cli.commands.model import (
    handle_model_approve,
    handle_model_generate,
    handle_model_inspect,
)
from featureguard.cli.commands.project import (
    handle_project_info,
    handle_project_validate,
    resolve_project_path,
)
from featureguard.cli.commands.report import handle_report_export
from featureguard.cli.commands.requirements import (
    handle_requirements_analyze,
    handle_requirements_list,
    handle_requirements_review,
    handle_requirements_show,
)
from featureguard.cli.commands.runs import (
    handle_runs_diff,
    handle_runs_list,
    handle_runs_show,
)
from featureguard.cli.commands.verify import handle_verify

__all__ = [
    "handle_bindings_import",
    "handle_bindings_init",
    "handle_bindings_show",
    "handle_candidate_create",
    "handle_candidate_export",
    "handle_candidate_import",
    "handle_candidate_link_spec",
    "handle_candidate_list",
    "handle_candidate_set_env",
    "handle_candidate_show",
    "handle_candidate_unset_env",
    "handle_candidate_validate",
    "handle_checks",
    "handle_code_analyze",
    "handle_code_evidence",
    "handle_code_export",
    "handle_code_inspect",
    "handle_code_trace",
    "handle_contract",
    "handle_coverage_analyze",
    "handle_dashboard",
    "handle_desktop",
    "handle_mapping",
    "handle_config_init",
    "handle_config_show",
    "handle_config_validate",
    "handle_diagnose_capture",
    "handle_diagnose_compare",
    "handle_diagnose_list",
    "handle_diagnose_localize",
    "handle_diagnose_prepare_reproduction",
    "handle_diagnose_show",
    "handle_diagnose_workflow",
    "handle_doctor",
    "handle_init",
    "handle_knowledge_candidates",
    "handle_knowledge_deprecate",
    "handle_knowledge_history",
    "handle_knowledge_list",
    "handle_knowledge_promote",
    "handle_knowledge_revoke",
    "handle_knowledge_search",
    "handle_knowledge_show",
    "handle_knowledge_validate",
    "handle_model_approve",
    "handle_model_generate",
    "handle_model_inspect",
    "handle_project_info",
    "handle_project_validate",
    "handle_report_export",
    "handle_requirements_analyze",
    "handle_requirements_list",
    "handle_requirements_review",
    "handle_requirements_show",
    "handle_runs_diff",
    "handle_runs_list",
    "handle_runs_show",
    "handle_verify",
    "resolve_project_path",
]
