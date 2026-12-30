"""Static architecture and safety boundary tests."""

from __future__ import annotations

import ast
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
SOURCE_ROOT = PROJECT_ROOT / "src" / "sftp_access_manager"

FORBIDDEN_REPOSITORY_IMPORTS = (
    "sftp_access_manager.audit",
    "sftp_access_manager.api",
    "sftp_access_manager.core",
    "sftp_access_manager.linux",
    "sftp_access_manager.worker",
)
FORBIDDEN_CORE_DIRECT_DATABASE_IMPORTS = (
    "sftp_access_manager.database.connection",
    "sftp_access_manager.database.session",
)
FORBIDDEN_WORKER_IMPORTS = ("subprocess",)
FORBIDDEN_LINUX_IMPORTS = ("sftp_access_manager.database",)
FORBIDDEN_AUDIT_IMPORTS = ("sftp_access_manager.linux",)
FORBIDDEN_API_IMPORTS = (
    "sftp_access_manager.core.policy_service",
    "sftp_access_manager.linux",
    "sftp_access_manager.worker.apply",
    "subprocess",
)
FORBIDDEN_SAFETY_CALLS = {
    ("os", "system"),
    ("shutil", "rmtree"),
    ("subprocess", "call"),
    ("subprocess", "check_call"),
    ("subprocess", "check_output"),
    ("subprocess", "run"),
    ("subprocess", "Popen"),
}
FORBIDDEN_PATH_METHODS = {"unlink", "rmdir"}


def test_repositories_do_not_import_upper_or_execution_layers() -> None:
    for path in python_files(SOURCE_ROOT / "database" / "repositories"):
        imported_modules = imports_for(path)

        assert not imports_start_with(imported_modules, FORBIDDEN_REPOSITORY_IMPORTS), path


def test_core_modules_do_not_import_database_session_or_engine_directly() -> None:
    for path in python_files(SOURCE_ROOT / "core"):
        imported_modules = imports_for(path)

        assert not imports_start_with(imported_modules, FORBIDDEN_CORE_DIRECT_DATABASE_IMPORTS), path


def test_worker_modules_do_not_import_or_call_subprocess() -> None:
    for path in python_files(SOURCE_ROOT / "worker"):
        tree = parse(path)
        imported_modules = imports_for(path)

        assert not imports_start_with(imported_modules, FORBIDDEN_WORKER_IMPORTS), path
        assert not calls_named(tree, FORBIDDEN_SAFETY_CALLS), path


def test_worker_apply_does_not_import_linux_mutation_modules_directly() -> None:
    forbidden = (
        "sftp_access_manager.linux.acl",
        "sftp_access_manager.linux.filesystem",
        "sftp_access_manager.linux.groups",
        "sftp_access_manager.linux.identity",
        "sftp_access_manager.linux.selinux",
        "sftp_access_manager.linux.sshd",
    )
    for path in python_files(SOURCE_ROOT / "worker"):
        imported_modules = imports_for(path)

        assert not imports_start_with(imported_modules, forbidden), path


def test_linux_modules_do_not_import_database_modules() -> None:
    for path in python_files(SOURCE_ROOT / "linux"):
        imported_modules = imports_for(path)

        assert not imports_start_with(imported_modules, FORBIDDEN_LINUX_IMPORTS), path


def test_rbac_persistence_does_not_import_linux_or_worker_apply() -> None:
    paths = [
        *(python_files(SOURCE_ROOT / "rbac")),
        SOURCE_ROOT / "database" / "models" / "administrative_rbac.py",
        SOURCE_ROOT / "database" / "repositories" / "administrative_rbac.py",
    ]
    forbidden = ("fastapi", "sftp_access_manager.linux", "sftp_access_manager.worker.apply", "subprocess")

    for path in paths:
        imported_modules = imports_for(path)

        assert not imports_start_with(imported_modules, forbidden), path


def test_rbac_bootstrap_does_not_access_desired_state_or_execution_layers() -> None:
    path = SOURCE_ROOT / "rbac" / "bootstrap.py"
    tree = parse(path)
    forbidden_imports = ("sftp_access_manager.linux", "sftp_access_manager.worker", "subprocess")
    forbidden_repository_names = {
        "FolderRepository",
        "PermissionGrantRepository",
        "RoleRepository",
        "UserRepository",
    }

    assert not imports_start_with(imports_for(path), forbidden_imports), path
    assert not imported_names(tree) & forbidden_repository_names, path
    assert not calls_named(tree, FORBIDDEN_SAFETY_CALLS), path


def test_rbac_bootstrap_cli_does_not_access_api_or_execution_layers() -> None:
    path = SOURCE_ROOT / "cli.py"
    tree = parse(path)
    forbidden_imports = (
        "sftp_access_manager.api",
        "sftp_access_manager.linux",
        "sftp_access_manager.worker",
        "subprocess",
    )

    assert not imports_start_with(imports_for(path), forbidden_imports), path
    assert not calls_named(tree, FORBIDDEN_SAFETY_CALLS), path
    assert calls_function_named(tree, "bootstrap_rbac"), path


def test_application_startup_does_not_invoke_rbac_bootstrap() -> None:
    for path in (SOURCE_ROOT / "main.py", SOURCE_ROOT / "api" / "app.py"):
        tree = parse(path)

        assert "sftp_access_manager.rbac.bootstrap" not in imports_for(path), path
        assert not calls_function_named(tree, "bootstrap_rbac"), path


def test_audit_modules_do_not_import_linux_modules() -> None:
    for path in python_files(SOURCE_ROOT / "audit"):
        imported_modules = imports_for(path)

        assert not imports_start_with(imported_modules, FORBIDDEN_AUDIT_IMPORTS), path


def test_api_layer_does_not_import_linux_modules_directly() -> None:
    for path in python_files(SOURCE_ROOT / "api"):
        imported_modules = imports_for(path)

        assert not imports_start_with(imported_modules, FORBIDDEN_API_IMPORTS), path


def test_api_dependencies_do_not_import_execution_or_worker_modules() -> None:
    path = SOURCE_ROOT / "api" / "dependencies.py"
    imported_modules = imports_for(path)
    forbidden = ("sftp_access_manager.linux", "sftp_access_manager.worker.apply", "subprocess")

    assert not imports_start_with(imported_modules, forbidden), path


def test_api_does_not_instantiate_linux_inventory_service_directly() -> None:
    for path in python_files(SOURCE_ROOT / "api"):
        tree = parse(path)

        assert not calls_class_named(tree, "LinuxInventoryService"), path


def test_api_plan_and_preview_apply_operations_go_through_job_service() -> None:
    path = SOURCE_ROOT / "api" / "app.py"
    tree = parse(path)
    imported_modules = imports_for(path)

    assert "sftp_access_manager.worker.jobs" in imported_modules
    assert not imports_start_with(imported_modules, ("sftp_access_manager.linux",))
    assert calls_class_named(tree, "JobService")
    assert not calls_function_named(tree, "dry_run_plan")
    assert not calls_class_named(tree, "PolicyService")


def test_backend_has_no_shell_or_direct_command_execution() -> None:
    for path in python_files(SOURCE_ROOT):
        tree = parse(path)
        forbidden_calls = FORBIDDEN_SAFETY_CALLS
        if path == SOURCE_ROOT / "linux" / "executor.py":
            forbidden_calls = FORBIDDEN_SAFETY_CALLS - {("subprocess", "run")}

        assert not calls_named(tree, forbidden_calls), path
        assert not has_shell_true(tree), path


def test_backend_limits_file_removal_to_reviewed_executor_operations() -> None:
    allowed = {
        "atomic_write_text_file": ["os.remove(temp_path)"],
        "request_manager": ["os.unlink(reply)"],
        "answer_manager": ["os.unlink(path)"],
        "withdraw_new_proxy": ["os.remove(path)"],
        "withdraw_deployment_file": ["os.unlink(path)"],
        "remove_account_keys": ["os.unlink(key)", "os.rmdir(ssh)", "os.rmdir(home)"],
    }
    for path in python_files(SOURCE_ROOT):
        tree = parse(path)
        reviewed: set[ast.Call] = set()
        if path == SOURCE_ROOT / "linux" / "executor.py":
            for function in tree.body:
                if isinstance(function, ast.FunctionDef) and function.name in allowed:
                    calls = [node for node in ast.walk(function) if isinstance(node, ast.Call)
                             and isinstance(node.func, ast.Attribute)
                             and node.func.attr in FORBIDDEN_PATH_METHODS | {"remove"}]
                    assert sorted(ast.unparse(call) for call in calls) == sorted(allowed[function.name])
                    reviewed.update(calls)
        for node in ast.walk(tree):
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
                if node.func.attr in FORBIDDEN_PATH_METHODS or ast.unparse(node.func) == "os.remove":
                    assert node in reviewed, path


def test_executor_is_only_subprocess_run_location_and_disables_shell() -> None:
    path = SOURCE_ROOT / "linux" / "executor.py"
    tree = parse(path)
    imported_modules = imports_for(path)

    assert "subprocess" in imported_modules
    assert calls_named(tree, {("subprocess", "run")})
    assert not calls_named(tree, FORBIDDEN_SAFETY_CALLS - {("subprocess", "run")})
    assert not has_shell_true(tree)
    assert all_subprocess_run_calls_set_shell_false(tree)


def test_api_does_not_instantiate_real_command_executor_directly() -> None:
    for path in python_files(SOURCE_ROOT / "api"):
        tree = parse(path)

        assert not calls_class_named(tree, "RealCommandExecutor"), path


def test_api_does_not_call_worker_apply_service_directly() -> None:
    for path in python_files(SOURCE_ROOT / "api"):
        tree = parse(path)
        imported_modules = imports_for(path)

        assert "sftp_access_manager.worker.apply" not in imported_modules, path
        assert not calls_class_named(tree, "WorkerApplyService"), path


def test_approval_api_functions_do_not_execute_actions() -> None:
    path = SOURCE_ROOT / "api" / "app.py"
    tree = parse(path)
    forbidden_methods = {"execute_action", "execute_job", "run"}
    forbidden_classes = {"RealCommandExecutor", "WorkerApplyService"}

    for function_name in ("approve_job_action", "reapprove_job_action", "approve_job_action_metadata"):
        function = function_named(tree, function_name)

        assert not calls_methods(function, forbidden_methods), function_name
        for class_name in forbidden_classes:
            assert not calls_class_named(function, class_name), function_name


def test_api_job_routes_call_centralized_authorization_gates() -> None:
    path = SOURCE_ROOT / "api" / "app.py"
    tree = parse(path)
    required_gates = {
        "create_plan_job": "create_and_execute_policy_job",
        "create_preview_apply_job": "create_and_execute_policy_job",
        "get_job": "require_job_read",
        "list_job_actions": "authorization_service",
        "get_job_action": "require_job_action_read",
        "approve_job_action": "require_job_action_approval",
        "reapprove_job_action": "require_job_action_approval",
        "create_and_execute_policy_job": "require_permission_scope",
    }

    for function_name, gate_name in required_gates.items():
        function = function_named(tree, function_name)

        assert calls_function_named(function, gate_name), function_name


def test_api_does_not_expose_real_apply_endpoint() -> None:
    path = SOURCE_ROOT / "api" / "app.py"
    source = path.read_text(encoding="utf-8")

    forbidden_route_fragments = (
        '"/jobs/apply"',
        '"/jobs/apply-approved"',
        '"/jobs/{job_id}/apply"',
        '"/apply"',
    )

    for fragment in forbidden_route_fragments:
        assert fragment not in source


def test_controlled_apply_supported_kinds_exclude_out_of_scope_actions() -> None:
    from sftp_access_manager.core.apply import SUPPORTED_APPLY_ACTION_KINDS
    from sftp_access_manager.core.models import ActionKind

    forbidden = {
        ActionKind.SET_MODE,
        ActionKind.SET_OWNERSHIP,
        ActionKind.SET_SELINUX_CONTEXT,
        ActionKind.VALIDATE_SSHD_CONFIG,
        ActionKind.RELOAD_SSHD,
    }

    assert forbidden.isdisjoint(SUPPORTED_APPLY_ACTION_KINDS)
    from sftp_access_manager.core.execution_policy import ExecutionCapability, ExecutionPolicy

    for capability in (
        ExecutionCapability.GROUP_DELETE, ExecutionCapability.USER_DISABLE, ExecutionCapability.USER_DELETE,
        ExecutionCapability.ACL_REMOVE_ACCESS, ExecutionCapability.ACL_REMOVE_DEFAULT,
    ):
        assert not ExecutionPolicy().decide(capability).allowed


def test_no_production_password_management_action_kinds() -> None:
    from sftp_access_manager.core.models import ActionKind

    forbidden_terms = ("password", "passwd", "chpasswd")

    for action_kind in ActionKind:
        assert not any(term in action_kind.value for term in forbidden_terms), action_kind


def test_executor_allowlists_do_not_include_password_management_commands() -> None:
    from sftp_access_manager.linux import executor

    forbidden_commands = {"passwd", "chpasswd"}
    allowlists = [
        value
        for name, value in vars(executor).items()
        if name.endswith("_COMMAND_ALLOWLIST") and isinstance(value, frozenset)
    ]

    assert allowlists
    for allowlist in allowlists:
        assert forbidden_commands.isdisjoint(allowlist), allowlist


def test_cat_is_scoped_to_authorized_keys_inventory_allowlist() -> None:
    from sftp_access_manager.linux import executor

    assert "cat" not in executor.READ_ONLY_COMMAND_ALLOWLIST
    assert "cat" in executor.AUTHORIZED_KEYS_READ_COMMAND_ALLOWLIST


def test_create_user_action_does_not_render_password_arguments() -> None:
    from sftp_access_manager.core.models import ActionKind, PlannedAction
    from sftp_access_manager.linux.executor import command_for_action

    command = command_for_action(
        PlannedAction(
            kind=ActionKind.CREATE_USER,
            description="Create Linux user",
            parameters={"username": "alice"},
        )
    )

    assert command == ("useradd", "alice")
    assert "-p" not in command
    assert "passwd" not in command
    assert "chpasswd" not in command


def python_files(root: Path) -> list[Path]:
    """Return Python files below a root in deterministic order."""
    return sorted(path for path in root.rglob("*.py") if "__pycache__" not in path.parts)


def parse(path: Path) -> ast.Module:
    """Parse a Python source file."""
    return ast.parse(path.read_text(encoding="utf-8"), filename=str(path))


def imports_for(path: Path) -> set[str]:
    """Return imported module names for a Python source file."""
    tree = parse(path)
    imports: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imports.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module is not None:
            imports.add(node.module)
    return imports


def imports_start_with(imported_modules: set[str], prefixes: tuple[str, ...]) -> bool:
    """Return whether any imported module starts with a forbidden prefix."""
    return any(
        imported == prefix or imported.startswith(f"{prefix}.")
        for imported in imported_modules
        for prefix in prefixes
    )


def imported_names(tree: ast.AST) -> set[str]:
    """Return locally imported names from one parsed Python module."""
    names: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names.update(alias.asname or alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom):
            names.update(alias.asname or alias.name for alias in node.names)
    return names


def calls_named(tree: ast.AST, forbidden_calls: set[tuple[str, str]]) -> bool:
    """Return whether the AST calls a forbidden module function."""
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        function = node.func
        if (
            isinstance(function, ast.Attribute)
            and isinstance(function.value, ast.Name)
            and (function.value.id, function.attr) in forbidden_calls
        ):
            return True
    return False


def calls_methods(tree: ast.AST, forbidden_methods: set[str]) -> bool:
    """Return whether the AST calls forbidden methods by name."""
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
            if node.func.attr in forbidden_methods:
                return True
    return False


def calls_class_named(tree: ast.AST, class_name: str) -> bool:
    """Return whether the AST instantiates a class by name."""
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            if node.func.id == class_name:
                return True
    return False


def calls_function_named(tree: ast.AST, function_name: str) -> bool:
    """Return whether the AST calls a function by name."""
    for node in ast.walk(tree):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
            if node.func.id == function_name:
                return True
    return False


def function_named(tree: ast.AST, function_name: str) -> ast.FunctionDef | ast.AsyncFunctionDef:
    """Return one named function definition from a module AST."""
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name == function_name:
            return node
    raise AssertionError(f"function not found: {function_name}")


def has_shell_true(tree: ast.AST) -> bool:
    """Return whether any call passes shell=True."""
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        for keyword in node.keywords:
            if keyword.arg == "shell" and isinstance(keyword.value, ast.Constant):
                if keyword.value.value is True:
                    return True
    return False


def all_subprocess_run_calls_set_shell_false(tree: ast.AST) -> bool:
    """Return whether every subprocess.run call explicitly passes shell=False."""
    found = False
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        function = node.func
        if not (
            isinstance(function, ast.Attribute)
            and isinstance(function.value, ast.Name)
            and function.value.id == "subprocess"
            and function.attr == "run"
        ):
            continue
        found = True
        shell_keywords = [keyword for keyword in node.keywords if keyword.arg == "shell"]
        if len(shell_keywords) != 1:
            return False
        value = shell_keywords[0].value
        if not isinstance(value, ast.Constant) or value.value is not False:
            return False
    return found
