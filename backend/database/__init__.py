"""Database package — canonical façade.

This project contains two historical DB layers:
  * backend/database.py  — the complete, battle-tested implementation used
    by every server route and the scan service (projects + scans history,
    schedules, bulk jobs/targets, fp_patterns, api_keys, webhooks, templates)
  * backend/database/     — a partially-finished refactor package
    (connection.py + queries/) whose function signatures drifted from the
    root module.

Because a regular package shadows a same-named root module on `import
database`, this façade makes the ROOT module canonical for every function
name that exists in both, and re-exports only the package-only extras
from .queries. This removes the signature drift that broke scan
persistence (save_project arity mismatch).
"""

import importlib.util
import sys
from pathlib import Path

# ── Load the root database.py under a private module name ──────────────────────
_root_db_path = Path(__file__).parent.parent / "database.py"
_spec = importlib.util.spec_from_file_location("_root_database", _root_db_path)
_root_db = importlib.util.module_from_spec(_spec)
sys.modules.setdefault("_root_database", _root_db)
_spec.loader.exec_module(_root_db)

# Connection helper stays package-local (schema creation is handled by the
# root module's init_db, which is a superset of connection.init_db).
from .connection import get_conn  # noqa: E402,F401

# Blanket re-export of the root module's complete API — including private
# helpers such as `_conn` and `_summary` that other modules (webhooks,
# database utilities) legitimately import from `database`.
for _name in dir(_root_db):
    if _name.startswith("__"):
        continue
    globals()[_name] = getattr(_root_db, _name)

# Package-only extras from the queries layer — names that do NOT collide with
# the canonical root API above.
from .queries import (  # noqa: E402,F401
    get_projects,
    update_project,
    add_scan_to_project,
    get_project_scans,
    save_bulk_job,
    get_bulk_jobs,
    get_bulk_job_scans,
    update_bulk_job_results,
    save_scheduled_job,
    get_scheduled_jobs,
)

__all__ = [
    # canonical (root module)
    "init_db", "get_conn",
    "save_project", "rename_project", "delete_project",
    "list_projects", "dashboard_stats", "get_project",
    "create_schedule", "list_schedules", "get_schedule",
    "update_schedule", "update_schedule_run", "delete_schedule",
    "create_bulk_job", "get_bulk_job", "get_bulk_job_targets",
    "update_bulk_job_status", "update_bulk_job_timing",
    "update_bulk_job_counters", "update_target_status",
    "list_bulk_jobs", "cancel_bulk_job",
    "save_fp_pattern", "get_fp_patterns",
    "update_fp_pattern_status", "delete_fp_pattern",
    # package-only extras
    "get_projects", "update_project", "add_scan_to_project", "get_project_scans",
    "save_bulk_job", "get_bulk_jobs", "get_bulk_job_scans",
    "update_bulk_job_results",
    "save_scheduled_job", "get_scheduled_jobs",
]
