"""Evidence-backed read-only universal product discovery, AST analysis, and candidate binding validation."""

from __future__ import annotations

import ast
import json
import os
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

from pydantic import BaseModel, Field

_IGNORED_DIRS = frozenset(
    {
        ".git",
        ".venv",
        "venv",
        "__pycache__",
        "node_modules",
        ".pytest_cache",
        ".mypy_cache",
        ".ruff_cache",
        "dist",
        "build",
        "target",
        ".ulvo",
        ".utavo",
        "vault",
        "datasets",
        "data",
        ".cargo",
        ".next",
        "out",
        "worktrees",
        "benchmarks",
        "upstream",
        "bin",
        "obj",
        "logs",
        "outputs",
        "scratch",
        "docs",
        "examples",
        "fixtures",
        "vendor",
        "third_party",
        ".vs",
        ".idea",
    }
)
_MAX_FILES_SCANNED = 1000
_MAX_FILE_BYTES = 65_536

_SHELL_UNSAFE_RE = re.compile(r"[;&|`$<>]|\$\(|\r|\n")
_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_DOTTED_IDENT_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*(\.[A-Za-z_][A-Za-z0-9_]*)*$")
_URL_RE = re.compile(r"^https?://[A-Za-z0-9._:-]+(?:/[^\s]*)?$")

VALID_BINDING_STATUSES = frozenset(
    {"valid", "ambiguous", "missing", "unsupported", "incompatible", "unsafe"}
)


class OnboardingEvidence(BaseModel):
    signal: str
    file_path: str
    detail: str


class CandidateBinding(BaseModel):
    category: str
    binding_kind: str
    status: str  # valid | ambiguous | missing | unsupported | incompatible | unsafe
    candidate: Dict[str, Any] = Field(default_factory=dict)
    source_file: Optional[str] = None
    validation_reason: str = ""


class ClassificationSuggestion(BaseModel):
    domain: str
    category: str
    confidence: str  # "high" | "medium" | "low"
    evidence: List[OnboardingEvidence] = Field(default_factory=list)
    suggested_capabilities: List[str] = Field(default_factory=list)
    capability_evidence: Dict[str, List[str]] = Field(default_factory=dict)
    suggested_binding_template: Dict[str, Any] = Field(default_factory=dict)
    candidate_bindings: List[CandidateBinding] = Field(default_factory=list)


class OnboardingReport(BaseModel):
    project_root: str
    auto_applied: bool = False
    requires_explicit_classification: bool = True
    ulvo_manifest_present: bool = False
    l4_tests_detected: bool = False
    files_scanned: int = 0
    scan_limit: int = _MAX_FILES_SCANNED
    total_candidate_files_seen: int = 0
    scan_truncated: bool = False
    ambiguous_or_insufficient: bool = False
    suggestions: List[ClassificationSuggestion] = Field(default_factory=list)
    candidate_bindings: List[CandidateBinding] = Field(default_factory=list)
    internal_components: List[str] = Field(default_factory=list)
    unsupported_detected_categories: List[str] = Field(default_factory=list)
    ignored_weak_signals: List[str] = Field(default_factory=list)
    warnings: List[str] = Field(default_factory=list)


def _iter_source_files(root: Path) -> Tuple[List[Path], int, bool]:
    found: List[Path] = []
    total_seen = 0
    truncated = False
    exts = {
        ".py", ".toml", ".json", ".sql", ".js", ".ts", ".tsx", ".rs", ".go",
        ".cs", ".csproj", ".sln", ".slnx", ".c", ".cc", ".cpp", ".h", ".hpp",
        ".java", ".xml", ".gradle",
    }
    special_names = {"requirements.txt", "requirements.lock", "CMakeLists.txt", "Makefile"}
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in _IGNORED_DIRS)
        for fname in sorted(filenames):
            p = Path(dirpath) / fname
            if p.suffix.lower() in exts or fname in special_names:
                total_seen += 1
                if len(found) < _MAX_FILES_SCANNED:
                    found.append(p)
                else:
                    truncated = True
                    return found, total_seen, truncated
    return found, total_seen, truncated


def _read_bounded_text(p: Path) -> str:
    try:
        raw = p.read_bytes()[:_MAX_FILE_BYTES]
        return raw.decode("utf-8", errors="ignore")
    except OSError:
        return ""


def _is_test_or_verify_file(rel: str, name: str) -> bool:
    parts = rel.split("/")
    if "tests" in parts or "test" in parts or "__tests__" in parts:
        return True
    if name.startswith("test_") or name.endswith("_test.py") or name.endswith(".test.ts") or name.endswith(".test.tsx"):
        return True
    if name in ("verify.py", "verify_ulvo.py") or name.startswith("verify_") or name.startswith("validate_"):
        return True
    return False


class _PythonAstFacts:
    """AST-extracted facts ignoring comments, docstrings, and unused imports."""

    def __init__(self, tree: ast.AST) -> None:
        self.imported_modules: Dict[str, str] = {}  # local_name -> top_module
        self.imported_symbols: Dict[str, str] = {}  # local_name -> "module.symbol"
        self.used_names: Set[str] = set()
        self.called_names: Set[str] = set()  # e.g. "FastAPI", "typer.Typer", "sqlite3.connect", "backward"
        self.class_defs: List[Tuple[str, List[str], List[str]]] = []  # (name, bases, init_args)
        self.func_defs: Set[str] = set()
        self.attr_accesses: Set[str] = set()
        self._extract(tree)

    def _dotted_name(self, node: ast.AST) -> str:
        if isinstance(node, ast.Name):
            return node.id
        if isinstance(node, ast.Attribute):
            parent = self._dotted_name(node.value)
            return f"{parent}.{node.attr}" if parent else node.attr
        return ""

    def _extract(self, tree: ast.AST) -> None:
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    local = alias.asname or alias.name.split(".")[0]
                    self.imported_modules[local] = alias.name
            elif isinstance(node, ast.ImportFrom):
                mod = node.module or ""
                for alias in node.names:
                    local = alias.asname or alias.name
                    self.imported_modules[local] = mod.split(".")[0] if mod else alias.name
                    self.imported_symbols[local] = f"{mod}.{alias.name}" if mod else alias.name
            elif isinstance(node, ast.Name) and isinstance(node.ctx, ast.Load):
                self.used_names.add(node.id)
            elif isinstance(node, ast.Attribute):
                self.attr_accesses.add(node.attr)
                dn = self._dotted_name(node)
                if dn:
                    self.attr_accesses.add(dn)
            elif isinstance(node, ast.Call):
                dn = self._dotted_name(node.func)
                if dn:
                    self.called_names.add(dn)
                    if "." in dn:
                        self.called_names.add(dn.split(".")[-1])
            elif isinstance(node, ast.FunctionDef) or isinstance(node, ast.AsyncFunctionDef):
                self.func_defs.add(node.name)
            elif isinstance(node, ast.ClassDef):
                bases = [self._dotted_name(b) for b in node.bases if self._dotted_name(b)]
                init_args: List[str] = []
                for item in node.body:
                    if isinstance(item, ast.FunctionDef) and item.name == "__init__":
                        init_args = [a.arg for a in item.args.args if a.arg != "self"]
                self.class_defs.append((node.name, bases, init_args))

    def active_imported_modules(self) -> Set[str]:
        """Return only top-level modules whose local binding is actually referenced in code."""
        active: Set[str] = set()
        for local, mod in self.imported_modules.items():
            if local in self.used_names:
                active.add(mod.split(".")[0])
        return active

    def unused_imported_modules(self) -> Set[str]:
        unused: Set[str] = set()
        for local, mod in self.imported_modules.items():
            if local not in self.used_names:
                unused.add(mod.split(".")[0])
        return unused

    def has_call(self, *names: str) -> bool:
        return any(n in self.called_names for n in names)

    def has_attr(self, *names: str) -> bool:
        return any(n in self.attr_accesses for n in names)


def validate_candidate_binding(category: str, binding: Any, project_root: Optional[Path] = None) -> CandidateBinding:
    """Validate a candidate binding read-only and classify its readiness status."""
    if not isinstance(binding, dict) or not binding:
        return CandidateBinding(
            category=category,
            binding_kind="unknown",
            status="missing",
            candidate={},
            validation_reason="No binding configuration provided.",
        )

    # 1. CLI entrypoint binding (supports canonical 'entrypoint' and legacy 'cli_entrypoint')
    if "entrypoint" in binding or "cli_entrypoint" in binding:
        entry = binding.get("entrypoint") if "entrypoint" in binding else binding["cli_entrypoint"]
        if not isinstance(entry, list) or not entry or not all(isinstance(x, str) and x.strip() for x in entry):
            return CandidateBinding(
                category=category,
                binding_kind="cli_entrypoint",
                status="incompatible",
                candidate=binding,
                validation_reason="cli_entrypoint must be a non-empty list of command tokens.",
            )
        if any("<" in tok and ">" in tok for tok in entry):
            return CandidateBinding(
                category=category,
                binding_kind="cli_entrypoint",
                status="missing",
                candidate=binding,
                validation_reason="cli_entrypoint still contains placeholder tokens.",
            )
        for tok in entry:
            if _SHELL_UNSAFE_RE.search(tok) or ".." in Path(tok).parts:
                return CandidateBinding(
                    category=category,
                    binding_kind="cli_entrypoint",
                    status="unsafe",
                    candidate=binding,
                    validation_reason=f"Unsafe token in cli_entrypoint: {tok!r}",
                )
        return CandidateBinding(
            category=category,
            binding_kind="cli_entrypoint",
            status="valid",
            candidate=binding,
            validation_reason="Validated safe argv-based CLI entrypoint.",
        )

    # 2. HTTP binding
    if "http_binding" in binding:
        hb = binding["http_binding"]
        if not isinstance(hb, dict):
            return CandidateBinding(
                category=category,
                binding_kind="http_binding",
                status="incompatible",
                candidate=binding,
                validation_reason="http_binding must be a JSON object.",
            )
        base_url = str(hb.get("base_url", ""))
        if "<" in base_url or ">" in base_url or not base_url:
            return CandidateBinding(
                category=category,
                binding_kind="http_binding",
                status="missing",
                candidate=binding,
                validation_reason="http_binding.base_url is missing or uses a placeholder.",
            )
        if not _URL_RE.match(base_url):
            return CandidateBinding(
                category=category,
                binding_kind="http_binding",
                status="unsafe",
                candidate=binding,
                validation_reason=f"Invalid or unsafe http_binding.base_url: {base_url!r}",
            )
        return CandidateBinding(
            category=category,
            binding_kind="http_binding",
            status="valid",
            candidate=binding,
            validation_reason="Validated HTTP API binding URL and paths.",
        )

    # 3. DB binding
    if "db_binding" in binding:
        db = binding["db_binding"]
        if not isinstance(db, dict):
            return CandidateBinding(
                category=category,
                binding_kind="db_binding",
                status="incompatible",
                candidate=binding,
                validation_reason="db_binding must be a JSON object.",
            )
        engine = str(db.get("engine", "")).lower()
        dsn = str(db.get("dsn", ""))
        if engine not in {"sqlite", "sqlite3", "postgres", "postgresql"}:
            return CandidateBinding(
                category=category,
                binding_kind="db_binding",
                status="unsupported",
                candidate=binding,
                validation_reason=f"Unsupported db_binding engine: {engine!r}",
            )
        if _SHELL_UNSAFE_RE.search(dsn) or ".." in Path(dsn).parts:
            return CandidateBinding(
                category=category,
                binding_kind="db_binding",
                status="unsafe",
                candidate=binding,
                validation_reason=f"Unsafe db_binding dsn: {dsn!r}",
            )
        return CandidateBinding(
            category=category,
            binding_kind="db_binding",
            status="valid",
            candidate=binding,
            validation_reason="Validated relational database binding.",
        )

    # 4. DL model binding
    if "dl_model_binding" in binding:
        dlb = binding["dl_model_binding"]
        if not isinstance(dlb, dict):
            return CandidateBinding(
                category=category,
                binding_kind="dl_model_binding",
                status="incompatible",
                candidate=binding,
                validation_reason="dl_model_binding must be a JSON object.",
            )
        mod = str(dlb.get("module_path", ""))
        cls_name = str(dlb.get("factory_callable") or dlb.get("model_class") or "")
        if "<" in mod or ">" in mod or "<" in cls_name or ">" in cls_name:
            return CandidateBinding(
                category=category,
                binding_kind="dl_model_binding",
                status="missing",
                candidate=binding,
                validation_reason="dl_model_binding contains placeholder values.",
            )
        if not _DOTTED_IDENT_RE.match(mod) or not _IDENT_RE.match(cls_name):
            return CandidateBinding(
                category=category,
                binding_kind="dl_model_binding",
                status="unsafe",
                candidate=binding,
                validation_reason=f"Unsafe module_path ({mod!r}) or model_class ({cls_name!r}).",
            )
        if project_root is not None:
            rel_py = project_root / (mod.replace(".", "/") + ".py")
            rel_pkg = project_root / mod.replace(".", "/") / "__init__.py"
            if not rel_py.is_file() and not rel_pkg.is_file():
                return CandidateBinding(
                    category=category,
                    binding_kind="dl_model_binding",
                    status="missing",
                    candidate=binding,
                    validation_reason=f"Target module '{mod}' not found under project root.",
                )
        return CandidateBinding(
            category=category,
            binding_kind="dl_model_binding",
            status="valid",
            candidate=binding,
            validation_reason=f"Validated declarative dl_model_binding ({mod}:{cls_name}).",
        )

    return CandidateBinding(
        category=category,
        binding_kind="custom",
        status="unsupported",
        candidate=binding,
        validation_reason="Unrecognized binding schema; verify against target profile contract.",
    )


def _binding_template(category: str) -> Dict[str, Any]:
    if category == "software.cli_application":
        return {"entrypoint": ["<executable_or_python_cmd>"]}
    if category == "networking.http_api":
        return {
            "http_binding": {
                "base_url": "http://127.0.0.1:<port>",
                "health_path": "/health",
                "items_path": "/items",
            }
        }
    if category == "database.relational":
        return {"db_binding": {"engine": "sqlite", "dsn": ":memory:"}}
    if category == "software.background_service":
        return {
            "lifecycle_binding": {
                "start_command": ["python", "<service_script.py>"],
                "readiness_file": ".utavo_ready",
                "readiness_marker": "READY",
                "health_marker": "HEALTHY",
            }
        }
    if category == "software.desktop_application":
        return {
            "lifecycle_binding": {
                "start_command": ["python", "<app_script.py>"],
                "invalid_config_command": ["python", "<app_script.py>", "--bad-config"],
                "readiness_file": ".utavo_ready",
                "readiness_marker": "READY",
            }
        }
    if category == "systems.utility":
        return {
            "utility_binding": {
                "command": ["python", "<utility.py>"],
                "invalid_command": ["python", "<utility.py>", "--bad-arg"],
                "expected_output": "output.txt",
            }
        }
    if category == "systems.runtime_orchestrator":
        return {"cli_entrypoint": ["<orchestrator_binary>"]}
    if category == "ai.agent_execution":
        return {"agent_binding": {"entrypoint": ["<agent_cmd>"], "protocol": "json_gateway"}}
    if category == "networking.protocol_bridge":
        return {"bridge_binding": {"transport": "stdio_jsonrpc", "command": ["<bridge_cmd>"]}}
    if category == "software.observability_tracing":
        return {"observability_binding": {"trace_export_format": "jsonl"}}
    if category in {
        "deep_learning.model_experiment",
        "deep_learning.image_classifier",
        "deep_learning.sequence_model",
        "deep_learning.generative_model",
        "deep_learning.vision_multimodal",
        "deep_learning.object_detector",
    }:
        return {
            "dl_model_binding": {
                "module_path": "<relative_module.py>",
                "model_class": "<NnModuleClassName>",
                "input_shape": [2, 3, 32, 32],
                "expected_output_shape": [2, 10],
                "device": "cpu",
            }
        }
    if category.startswith("deep_learning."):
        return {"binding_type": "python_callable", "module": "<module>", "callable": "<fn>"}
    return {}


def inspect_project_for_onboarding(project_root: Path) -> OnboardingReport:
    """Inspect a project directory read-only using AST & manifest analysis and emit evidence-backed suggestions."""
    root = project_root.resolve()
    if not root.exists() or not root.is_dir():
        raise ValueError(f"Project directory does not exist: {root}")

    ulvo_present = (root / ".ulvo" / "manifest.toml").is_file()
    files, total_seen, scan_truncated = _iter_source_files(root)
    l4_tests = any(
        _is_test_or_verify_file(str(f.relative_to(root)).replace("\\", "/"), f.name)
        and f.suffix.lower() in {".py", ".ts", ".tsx", ".rs", ".cs", ".go", ".java"}
        for f in files
    )

    ev_by_cat: Dict[str, List[OnboardingEvidence]] = {}
    candidate_bindings: List[CandidateBinding] = []
    internal_components: List[str] = []
    unsupported_detected_categories: List[str] = []
    ignored_weak_signals: List[str] = []
    has_sql_ddl_file = any(f.suffix.lower() == ".sql" for f in files)
    sqlite_internal_files: List[str] = []
    dl_files_scanned: List[Tuple[str, str, _PythonAstFacts]] = []
    dl_cap_ev: Dict[str, List[str]] = {}
    dl_candidate_models: List[Tuple[str, str, List[str]]] = []  # (dotted_module, class_name, init_args)

    domain_by_cat: Dict[str, str] = {
        "software.cli_application": "software",
        "networking.http_api": "networking",
        "database.relational": "database",
        "software.background_service": "software",
        "software.desktop_application": "software",
        "software.observability_tracing": "software",
        "systems.utility": "systems",
        "systems.runtime_orchestrator": "systems",
        "ai.agent_execution": "ai",
        "networking.protocol_bridge": "networking",
        "deep_learning.model_experiment": "deep_learning",
        "deep_learning.image_classifier": "deep_learning",
        "deep_learning.sequence_model": "deep_learning",
        "deep_learning.generative_model": "deep_learning",
        "deep_learning.vision_multimodal": "deep_learning",
        "deep_learning.object_detector": "deep_learning",
        "deep_learning.automatic_differentiation_engine": "deep_learning",
    }

    def _add(cat: str, signal: str, rel: str, detail: str) -> None:
        ev_by_cat.setdefault(cat, []).append(
            OnboardingEvidence(signal=signal, file_path=rel, detail=detail)
        )

    for f in files:
        rel = str(f.relative_to(root)).replace("\\", "/")
        if _is_test_or_verify_file(rel, f.name):
            continue
        text = _read_bounded_text(f)
        if not text.strip():
            continue

        # Structured manifest analysis
        if f.name == "pyproject.toml":
            scripts_match = re.search(r"\[project\.scripts\](.*?)(?:\n\[|\Z)", text, re.S)
            if scripts_match:
                _add("software.cli_application", "pyproject_scripts", rel, "Declares [project.scripts] console entrypoints")
                for line in scripts_match.group(1).splitlines():
                    m = re.match(r"^\s*([A-Za-z0-9_-]+)\s*=\s*['\"]([^'\"]+)['\"]", line)
                    if m:
                        cmd_name = m.group(1)
                        cb = validate_candidate_binding(
                            "software.cli_application",
                            {"cli_entrypoint": [cmd_name]},
                            root,
                        )
                        cb.source_file = rel
                        candidate_bindings.append(cb)

        if f.name == "Cargo.toml":
            if "[[bin]]" in text or (root / "src" / "main.rs").is_file():
                _add("software.cli_application", "cargo_binary", rel, "Rust Cargo package declares executable binary target")
            if "tauri" in text.lower():
                _add("software.desktop_application", "tauri_desktop_manifest", rel, "Rust Cargo manifest depends on Tauri desktop framework")
            if any(k in text.lower() for k in ("ulvo-core", "runtime-orchestrator", "session-manager", "vault")):
                _add("systems.runtime_orchestrator", "orchestrator_crate_manifest", rel, "Cargo workspace defines runtime/environment orchestration crates")

        if f.name == "tauri.conf.json":
            _add("software.desktop_application", "tauri_config", rel, "Contains Tauri desktop application configuration")

        if f.name == "package.json":
            try:
                pkg = json.loads(text)
                deps = {**(pkg.get("dependencies") or {}), **(pkg.get("devDependencies") or {})}
                if "@tauri-apps/api" in deps or "electron" in deps:
                    _add("software.desktop_application", "desktop_js_framework", rel, "Declares Tauri or Electron desktop UI dependencies")
                if "@modelcontextprotocol/sdk" in deps:
                    _add("networking.protocol_bridge", "mcp_sdk_dependency", rel, "Declares Model Context Protocol bridge SDK")
            except Exception:
                pass

        if f.suffix == ".sql" and "CREATE TABLE" in text.upper():
            _add("database.relational", "sql_schema_file", rel, "Contains SQL DDL CREATE TABLE statements")

        # Rust / TS / JS structural signals
        if f.suffix == ".rs":
            if "clap::" in text or "structopt::" in text:
                _add("software.cli_application", "rust_cli_framework", rel, "Uses Rust CLI argument parser (clap/structopt)")
            if "tauri::Builder" in text or "#[tauri::command]" in text:
                _add("software.desktop_application", "rust_tauri_commands", rel, "Implements Tauri desktop backend commands")
            if "jsonrpc" in text.lower() or "mcp" in text.lower() and "stdio" in text.lower():
                _add("networking.protocol_bridge", "rust_protocol_bridge", rel, "Implements JSON-RPC/stdio protocol bridge")
            low_rs = text.lower()
            if ("vault" in low_rs and "session" in low_rs) and any(k in low_rs for k in ("materialize", "reclaim", "gatewayresolver", "toolchain")):
                _add("systems.runtime_orchestrator", "rust_runtime_orchestrator_impl", rel, "Implements vault-backed runtime/session orchestration in Rust")

        if f.suffix in {".ts", ".js"}:
            low_ts = text.lower()
            if ("process.argv" in text and ("usage:" in low_ts or "process.exit(" in text)):
                _add("software.cli_application", "node_ts_cli_entrypoint", rel, "Node/TypeScript entrypoint parses process.argv and sets exit codes")
            if ("jsonrpc" in low_ts and ("stdin" in low_ts or "websocket" in low_ts or "mcp" in low_ts)) or (
                "/protocol/" in f"/{rel}" and ("parsecontrolcommand" in low_ts or "proposal" in low_ts or "state" in low_ts)
            ):
                _add("networking.protocol_bridge", "ts_protocol_bridge", rel, "Implements JSON-RPC/MCP/control-protocol bridge")
            if "/interpreter/" in f"/{rel}" and ("ollama" in low_ts or "openai" in low_ts or "anthropic" in low_ts or "interpret(" in low_ts):
                _add("ai.agent_execution", "ts_ai_interpreter", rel, "Implements AI model interpreter/agent action proposal stage")
            if "vscode." in text and ("registerCommand" in text or "createTerminal" in text):
                _add("networking.protocol_bridge", "vscode_bridge_extension", rel, "Implements VS Code workspace bridge extension")
            if any(k in text for k in ("express()", "fastify(", "new Hono(", "app.get(", "app.post(")):
                _add("networking.http_api", "node_ts_http_api", rel, "Declares Node/TypeScript HTTP API routes or server")
            if ("daemon" in rel.lower() or "attach" in rel.lower() or "relay" in rel.lower() or "tunnel" in rel.lower()) and any(
                k in low_ts for k in ("net.createserver", "net.connect", "websocket", "socket", "ipc", "spawn(")
            ):
                _add("networking.protocol_bridge", "ts_daemon_socket_bridge", rel, "Implements Node/TypeScript daemon/socket/IPC relay bridge")

        if f.suffix == ".csproj":
            if "<OutputType>Exe</OutputType>" in text:
                _add("software.cli_application", "dotnet_exe_manifest", rel, ".NET project declares executable (<OutputType>Exe</OutputType>)")
                asm_m = re.search(r"<AssemblyName>([^<]+)</AssemblyName>", text)
                if asm_m:
                    cb = validate_candidate_binding("software.cli_application", {"entrypoint": [asm_m.group(1).strip()]}, root)
                    cb.source_file = rel
                    candidate_bindings.append(cb)
            if any(k in text for k in ("<UseWPF>true</UseWPF>", "<UseWindowsForms>true</UseWindowsForms>", "Avalonia", "UseMaui")):
                _add("software.desktop_application", "dotnet_desktop_manifest", rel, ".NET project declares desktop GUI framework")
            if "Microsoft.NET.Sdk.Web" in text:
                _add("networking.http_api", "dotnet_web_sdk", rel, ".NET project uses Microsoft.NET.Sdk.Web")

        if f.suffix == ".cs":
            if ("Program.cs" == f.name or "/Cli/" in f"/{rel}") and ("args" in text or "Command" in text):
                _add("software.cli_application", "dotnet_cli_source", rel, "C#/.NET CLI entrypoint or command handler implementation")
            if "ProcessStartInfo" in text or "System.Diagnostics.Process" in text or "/Terminal/" in f"/{rel}":
                _add("systems.utility", "dotnet_process_terminal_utility", rel, "C#/.NET process/terminal control utility")
            if any(k in text for k in ("WebApplication.CreateBuilder", ".MapGet(", ".MapPost(", "[ApiController]")):
                _add("networking.http_api", "dotnet_http_api", rel, "ASP.NET Core HTTP API endpoints")

        if f.name == "CMakeLists.txt" and "add_executable" in text:
            _add("software.cli_application", "cmake_executable", rel, "CMakeLists.txt declares C/C++ executable target")
        if f.suffix in {".c", ".cc", ".cpp"} and re.search(r"\bint\s+main\s*\(\s*int\s+argc", text):
            _add("software.cli_application", "cpp_cli_main", rel, "C/C++ CLI main(int argc, ...) entrypoint")
        if f.suffix == ".go":
            if "cobra.Command" in text or "flag.Parse()" in text:
                _add("software.cli_application", "go_cli_source", rel, "Go CLI entrypoint using cobra or flag.Parse()")
            if "http.HandleFunc(" in text or "gin.Default()" in text:
                _add("networking.http_api", "go_http_api", rel, "Go HTTP API server/router")
        if f.suffix == ".java":
            if "@SpringBootApplication" in text or "@RestController" in text:
                _add("networking.http_api", "java_spring_http_api", rel, "Java Spring Boot HTTP API controller")
            if "public static void main(String" in text and ("picocli" in text or "args" in text):
                _add("software.cli_application", "java_cli_main", rel, "Java CLI main entrypoint")

        # Python AST-based analysis (ignores comments, docstrings, and unused imports!)
        if f.suffix == ".py":
            try:
                tree = ast.parse(text, filename=rel)
            except SyntaxError:
                ignored_weak_signals.append(f"{rel}: syntax error prevented AST inspection")
                continue

            facts = _PythonAstFacts(tree)
            active_mods = facts.active_imported_modules()
            unused_mods = facts.unused_imported_modules()
            for um in sorted(unused_mods):
                if um in {"torch", "torchvision", "tensorflow", "keras", "ultralytics", "fastapi", "flask", "typer", "click", "sqlite3"}:
                    ignored_weak_signals.append(f"{rel}: ignored unused import '{um}'")

            if facts.has_call("Typer", "typer.Typer", "click.command", "click.group", "ArgumentParser", "argparse.ArgumentParser"):
                _add("software.cli_application", "cli_framework_ast", rel, "Constructs Python CLI parser/app in executable AST")

            is_internal_adapter = f.name.endswith("_adapter.py") or f.name.endswith("_probe.py")

            if (not is_internal_adapter) and (
                facts.has_call("FastAPI", "Flask", "Starlette", "APIRouter", "HTTPServer", "ThreadingHTTPServer")
                or any("BaseHTTPRequestHandler" in bases for _, bases, _ in facts.class_defs)
            ):
                _add("networking.http_api", "http_server_ast", rel, "Instantiates HTTP server or web API framework in AST")
                cb = validate_candidate_binding(
                    "networking.http_api",
                    {"http_binding": {"base_url": "http://127.0.0.1:<port>", "health_path": "/health"}},
                    root,
                )
                cb.source_file = rel
                candidate_bindings.append(cb)

            if facts.has_call("sqlite3.connect", "connect", "create_engine") and (
                "sqlite3" in active_mods or "psycopg" in active_mods or "psycopg2" in active_mods or "sqlalchemy" in active_mods
            ):
                if has_sql_ddl_file or any(m in active_mods for m in ("psycopg", "psycopg2", "sqlalchemy")):
                    _add("database.relational", "sql_database_ast", rel, "Executes relational SQL database connection in AST")
                    cb = validate_candidate_binding(
                        "database.relational",
                        {"db_binding": {"engine": "sqlite", "dsn": ":memory:"}},
                        root,
                    )
                    cb.source_file = rel
                    candidate_bindings.append(cb)
                else:
                    sqlite_internal_files.append(rel)

            if facts.has_call("serve_forever") and ("SIGTERM" in facts.attr_accesses or "signal" in active_mods):
                _add("software.background_service", "service_signal_loop_ast", rel, "Implements long-running service loop with signal handling")

            if any(m in active_mods for m in ("tkinter", "PyQt5", "PyQt6", "PySide6", "PySide2")):
                _add("software.desktop_application", "gui_toolkit_ast", rel, "Actively uses desktop GUI toolkit in AST")

            if (not is_internal_adapter) and ("subprocess" in active_mods and "argparse" in active_mods and facts.has_call("Popen", "subprocess.Popen", "run", "subprocess.run")):
                _add("systems.utility", "system_process_utility_ast", rel, "Implements subprocess/filesystem system utility")

            if any(n in facts.func_defs for n in ("discover_capabilities", "handle_jsonrpc", "serve_mcp")) or any(
                "AgentGateway" in name for name, _, _ in facts.class_defs
            ):
                _add("ai.agent_execution", "agent_gateway_ast", rel, "Implements structured AI agent execution gateway or tool dispatcher")
            if rel.startswith("src/") and any(
                seg in rel.lower() for seg in ("/agent", "/planner", "/executor", "/perception", "/orchestrat")
            ) and any(
                any(tok in cname for tok in ("Agent", "Planner", "Executor", "Orchestrator", "Grounder"))
                for cname, _, _ in facts.class_defs
            ):
                _add("ai.agent_execution", "python_agent_architecture_ast", rel, "Implements AI agent planner/executor/perception architecture in src/")

            if any(k in facts.func_defs for k in ("record_span", "emit_trace", "export_traces")) or "opentelemetry" in active_mods:
                _add("software.observability_tracing", "observability_tracing_ast", rel, "Implements structured tracing/observability instrumentation")

            if any(m in active_mods for m in ("torch", "torchvision", "tensorflow", "keras", "ultralytics", "timm", "transformers")):
                _add("deep_learning.model_experiment", "dl_framework_ast", rel, "Actively imports and references a deep learning framework in AST")
                dl_files_scanned.append((rel, text, facts))
                # Discover candidate nn.Module subclasses
                dotted_mod = rel[:-3].replace("/", ".")
                if dotted_mod.startswith("src."):
                    dotted_mod = dotted_mod[4:]
                for cls_name, bases, init_args in facts.class_defs:
                    if any(b.endswith("Module") or b == "nn.Module" for b in bases):
                        dl_candidate_models.append((dotted_mod, cls_name, init_args))

            if "backward" in facts.func_defs and any(name == "Tensor" for name, _, _ in facts.class_defs):
                _add("deep_learning.automatic_differentiation_engine", "tensor_autodiff_ast", rel, "Defines custom Tensor class and backward() autodiff method in AST")

        if f.name in ("requirements.lock", "requirements.txt"):
            low_req = text.lower()
            if any(k in low_req for k in ("torch==", "torchvision==", "tensorflow==", "ultralytics==")):
                if "deep_learning.model_experiment" not in ev_by_cat:
                    _add("deep_learning.model_experiment", "dl_dependency_manifest", rel, "Declares deep learning framework dependencies in manifest/lockfile")

    # Evidence-based deep learning category refinement and capability discovery (AST-grounded)
    if dl_files_scanned:
        ckpt_files: List[str] = []
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = sorted(d for d in dirnames if d not in _IGNORED_DIRS)
            for fname in sorted(filenames):
                cp = Path(dirpath) / fname
                if cp.suffix.lower() in {".pt", ".pth", ".ckpt", ".safetensors"}:
                    ckpt_files.append(str(cp.relative_to(root)).replace("\\", "/"))
                    if len(ckpt_files) >= 10:
                        break
            if len(ckpt_files) >= 10:
                break
        if ckpt_files:
            dl_cap_ev["dl.checkpoint_artifact"] = ckpt_files[:5]
        if (root / "verify.py").is_file():
            dl_cap_ev["dl.verification_entrypoint"] = ["verify.py"]

        vision_ev: List[OnboardingEvidence] = []
        cls_head_ev: List[OnboardingEvidence] = []
        seq_ev: List[OnboardingEvidence] = []
        gen_ev: List[OnboardingEvidence] = []
        text_modal_ev: List[OnboardingEvidence] = []
        detect_ev: List[OnboardingEvidence] = []

        for rel, _text, facts in dl_files_scanned:
            active_mods = facts.active_imported_modules()
            has_nn_module = any(
                any(b.endswith("Module") or b == "nn.Module" for b in bases)
                for _, bases, _ in facts.class_defs
            )
            if has_nn_module:
                dl_cap_ev.setdefault("dl.behavioral_model_binding", []).append(rel)
                dl_cap_ev.setdefault("dl.behavioral_training_binding", []).append(rel)
                dl_cap_ev.setdefault("dl.behavioral_checkpoint_binding", []).append(rel)
            if facts.has_call("backward") and facts.has_call("step"):
                dl_cap_ev.setdefault("dl.training_pipeline", []).append(rel)
            if facts.has_call("train_test_split", "random_split") or any(
                n in facts.used_names for n in ("val_loader", "test_loader")
            ):
                dl_cap_ev.setdefault("dl.data_leakage_guard", []).append(rel)
            if facts.has_attr("cuda", "is_available", "mps") or facts.has_call("to", "device"):
                dl_cap_ev.setdefault("dl.gpu_acceleration", []).append(rel)

            if "torchvision" in active_mods or facts.has_call("Conv2d", "nn.Conv2d", "ImageFolder", "MNIST", "CIFAR10", "resnet18", "resnet50", "vgg16"):
                vision_ev.append(OnboardingEvidence(signal="dl_vision_architecture_ast", file_path=rel, detail="Uses convolutional/vision layers or image backbones in AST"))
            if facts.has_call("CrossEntropyLoss", "nn.CrossEntropyLoss") or "num_classes" in facts.used_names:
                cls_head_ev.append(OnboardingEvidence(signal="dl_classification_head_ast", file_path=rel, detail="Uses CrossEntropyLoss or multi-class classification head in AST"))
            if facts.has_call("LSTM", "nn.LSTM", "GRU", "nn.GRU", "RNN", "nn.RNN", "pack_padded_sequence", "TransformerEncoder", "TransformerDecoder", "MultiheadAttention"):
                seq_ev.append(OnboardingEvidence(signal="dl_sequence_architecture_ast", file_path=rel, detail="Uses recurrent, attention, or sequence modeling layers in AST"))
            if facts.has_call("Embedding", "nn.Embedding") or any(n in facts.used_names for n in ("vocab_size", "captions", "tokenizer", "vocab")):
                text_modal_ev.append(OnboardingEvidence(signal="dl_text_token_modality_ast", file_path=rel, detail="Processes discrete token/vocabulary or caption sequences in AST"))
            if facts.has_call("ConvTranspose2d", "nn.ConvTranspose2d") or any(
                n in facts.func_defs for n in ("reparameterize", "kl_divergence")
            ) or any(name in {"Discriminator", "Generator", "VAE"} or "VAE" in name or "GAN" in name for name, _, _ in facts.class_defs):
                gen_ev.append(OnboardingEvidence(signal="dl_generative_architecture_ast", file_path=rel, detail="Implements generative latent sampling, VAE, or GAN architecture in AST"))
            if (
                "ultralytics" in active_mods
                or facts.has_call("YOLO", "nms", "batched_nms", "box_iou", "fasterrcnn_resnet50_fpn", "ssd300_vgg16")
                or any("Detector" in name or "YOLO" in name for name, _, _ in facts.class_defs)
            ):
                detect_ev.append(OnboardingEvidence(signal="dl_object_detection_ast", file_path=rel, detail="Implements object detection model, YOLO, or bounding-box NMS pipeline in AST"))

        base_dl_ev = ev_by_cat.get("deep_learning.model_experiment", [])
        if detect_ev:
            ev_by_cat["deep_learning.object_detector"] = base_dl_ev[:2] + detect_ev[:4]
        elif vision_ev and text_modal_ev and seq_ev:
            ev_by_cat["deep_learning.vision_multimodal"] = base_dl_ev[:2] + vision_ev[:2] + text_modal_ev[:2] + seq_ev[:2]
        elif gen_ev:
            ev_by_cat["deep_learning.generative_model"] = base_dl_ev[:2] + gen_ev[:4]
        elif seq_ev and not vision_ev:
            ev_by_cat["deep_learning.sequence_model"] = base_dl_ev[:2] + seq_ev[:3] + text_modal_ev[:2]
        elif vision_ev and cls_head_ev and not seq_ev and not gen_ev:
            ev_by_cat["deep_learning.image_classifier"] = base_dl_ev[:2] + vision_ev[:2] + cls_head_ev[:2]

        # Build candidate bindings for discovered nn.Module classes
        primary_dl_cat = (
            "deep_learning.object_detector" if detect_ev else
            "deep_learning.vision_multimodal" if (vision_ev and text_modal_ev and seq_ev) else
            "deep_learning.generative_model" if gen_ev else
            "deep_learning.sequence_model" if (seq_ev and not vision_ev) else
            "deep_learning.image_classifier" if (vision_ev and cls_head_ev and not seq_ev and not gen_ev) else
            "deep_learning.model_experiment"
        )
        for mod, cls_name, init_args in dl_candidate_models[:5]:
            cand = {
                "dl_model_binding": {
                    "module_path": mod,
                    "model_class": cls_name,
                    "input_shape": [2, 3, 32, 32],
                    "device": "cpu",
                }
            }
            cb = validate_candidate_binding(primary_dl_cat, cand, root)
            cb.source_file = mod.replace(".", "/") + ".py"
            if len(dl_candidate_models) > 1 and cb.status == "valid":
                cb.status = "ambiguous"
                cb.validation_reason = f"Multiple nn.Module candidates found ({len(dl_candidate_models)}); confirm target class '{cls_name}' (init_args={init_args})."
            candidate_bindings.append(cb)

    # Product-boundary reasoning: separate primary product surface from embedded internal subsystems
    # (general architectural rules, zero hardcoded project names)
    has_agent_primary = "ai.agent_execution" in ev_by_cat
    has_orchestrator_primary = "systems.runtime_orchestrator" in ev_by_cat
    has_desktop_primary = "software.desktop_application" in ev_by_cat
    dl_cats_present = [
        c for c in ev_by_cat
        if c.startswith("deep_learning.") and c != "deep_learning.automatic_differentiation_engine"
    ]

    if has_agent_primary and dl_cats_present:
        # An AI agent with embedded vision/ML models (e.g. perception/grounding/OCR) is primarily an AI agent;
        # record the embedded model as an internal component and demote secondary DL suggestions.
        internal_components.append(f"embedded_ml_subsystem:{', '.join(sorted(dl_cats_present))}")
        for dc in dl_cats_present:
            ev_by_cat[dc] = ev_by_cat[dc][:1]  # demote to single-signal secondary

    if has_orchestrator_primary and has_desktop_primary:
        internal_components.append("companion_desktop_gui:software.desktop_application")

    suggestions: List[ClassificationSuggestion] = []
    for cat, evs in ev_by_cat.items():
        distinct_signals = {e.signal for e in evs}
        confidence = "high" if len(distinct_signals) >= 2 else "medium"
        if has_agent_primary and cat in dl_cats_present:
            confidence = "low"
        if has_agent_primary and cat == "ai.agent_execution":
            confidence = "high"
        if has_orchestrator_primary and cat == "software.desktop_application":
            confidence = "low"
        if has_desktop_primary and cat == "database.relational" and sqlite_internal_files:
            confidence = "low"
        is_dl_model_cat = cat in {
            "deep_learning.model_experiment",
            "deep_learning.image_classifier",
            "deep_learning.sequence_model",
            "deep_learning.generative_model",
            "deep_learning.vision_multimodal",
            "deep_learning.object_detector",
        }
        cat_bindings = [cb for cb in candidate_bindings if cb.category == cat]
        suggestions.append(
            ClassificationSuggestion(
                domain=domain_by_cat[cat],
                category=cat,
                confidence=confidence,
                evidence=evs[:10],
                suggested_capabilities=sorted(dl_cap_ev.keys()) if is_dl_model_cat else [],
                capability_evidence={k: sorted(set(v))[:5] for k, v in dl_cap_ev.items()} if is_dl_model_cat else {},
                suggested_binding_template=_binding_template(cat),
                candidate_bindings=cat_bindings,
            )
        )

    _CONF_RANK = {"high": 0, "medium": 1, "low": 2}
    _SPECIFICITY_RANK = {
        "systems.runtime_orchestrator": 0,
        "ai.agent_execution": 0,
        "networking.protocol_bridge": 0,
        "deep_learning.image_classifier": 0,
        "deep_learning.object_detector": 0,
        "deep_learning.sequence_model": 0,
        "deep_learning.generative_model": 0,
        "deep_learning.vision_multimodal": 0,
        "networking.http_api": 1,
        "database.relational": 1,
        "deep_learning.model_experiment": 2,
        "software.cli_application": 3,
        "software.desktop_application": 3,
        "systems.utility": 4,
    }
    suggestions.sort(
        key=lambda s: (
            _CONF_RANK.get(s.confidence, 2),
            _SPECIFICITY_RANK.get(s.category, 5),
            -len(s.evidence),
            s.category,
        )
    )

    if sqlite_internal_files:
        internal_components.append(f"internal_storage:sqlite ({', '.join(sqlite_internal_files[:3])})")

    warnings: List[str] = []
    if scan_truncated:
        warnings.append(
            f"Bounded scan limit reached ({len(files)}/{total_seen} candidate files scanned); coverage is incomplete."
        )
    if not ulvo_present:
        warnings.append("Missing .ulvo/manifest.toml; run 'ulvo migrate apply' before ULVO-managed verification.")
    ambiguous = len(suggestions) == 0
    if ambiguous:
        warnings.append(
            "No concrete executable/code signals matched a known UTAVO profile; inspect manually and classify explicitly."
        )

    return OnboardingReport(
        project_root=str(root),
        auto_applied=False,
        requires_explicit_classification=True,
        ulvo_manifest_present=ulvo_present,
        l4_tests_detected=l4_tests,
        files_scanned=len(files),
        scan_limit=_MAX_FILES_SCANNED,
        total_candidate_files_seen=total_seen,
        scan_truncated=scan_truncated,
        ambiguous_or_insufficient=ambiguous,
        suggestions=suggestions,
        candidate_bindings=candidate_bindings,
        internal_components=internal_components,
        unsupported_detected_categories=unsupported_detected_categories,
        ignored_weak_signals=ignored_weak_signals[:25],
        warnings=warnings,
    )
