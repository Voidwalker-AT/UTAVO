# 002: Discovery Engine

## Purpose

This document describes the design and operation of ProofStack's static discovery engine, which analyzes local software projects to detect languages, frameworks, and testing infrastructure.

## Overview

The discovery engine is a **read-only** static analysis system that:

- Scans project directories
- Identifies source files by extension
- Detects language usage
- Recognizes frameworks from manifests and conventions
- Identifies testing tools and configurations
- Collects evidence for all findings
- Handles edge cases gracefully

## Engine Architecture

```
Discovery Service
    ↓
Discovery Config (depth, file count, size limits)
    ↓
File System Scanner (read-only, bounded)
    ↓
File Inventory (filtered, normalized paths)
    ↓
Detector Pipeline
    │
    ├── Language Detectors
    │
    ├── Framework Detectors
    │
    └── Test Tool Detectors
    ↓
Detection Findings (with Evidence)
    ↓
Discovery Snapshot
```

## Scanner Component

### Responsibilities

- Recursively traverse project directory
- Collect file metadata (path, size, modification time)
- Apply exclusion filters
- Enforce traversal limits
- Prevent symlink/junction traversal
- Handle filesystem errors gracefully

### Exclusion Rules

The scanner **always** excludes:

- `.git/`
- `.venv/` (and other virtual environment directories)
- `node_modules/`
- `dist/`
- `build/`
- `__pycache__/`
- `*.pyc`, `*.pyo`, `*.pyd`
- `.cache/` directories
- IDE-specific directories (`.vscode/`, `.idea/`, `.pytest_cache/`, etc.)
- OS-specific directories (`Thumbs.db`, `.DS_Store`, etc.)

### Configurable Limits

All limits are configurable and have sensible defaults:

| Limit | Default | Purpose |
|-------|---------|---------|
| Max depth | 20 | Prevent infinite recursion |
| Max files | 10,000 | Prevent memory exhaustion |
| Max file size | 10 MB | Prevent large file reads |
| Max total bytes | 100 MB | Prevent excessive I/O |

## Detector Pipeline

Detectors are organized into three categories, executed sequentially:

1. **Language Detectors** - Identify programming languages
2. **Framework Detectors** - Identify frameworks and web frameworks
3. **Test Tool Detectors** - Identify testing infrastructure

### Language Detectors

Language detection is primarily based on file extensions, with additional checks for project-level indicators.

#### Supported Languages (Phase 0)

| Language | Primary Extensions | Additional Indicators |
|----------|-------------------|----------------------|
| Python | `.py`, `.pyw`, `.pyx` | `pyproject.toml`, `setup.py`, `requirements.txt` |
| JavaScript | `.js`, `.jsx`, `.mjs`, `.cjs` | `package.json` (type: module/commonjs) |
| TypeScript | `.ts`, `.tsx` | `tsconfig.json`, `package.json` (typescript dependency) |
| Java | `.java` | `pom.xml`, `build.gradle`, `settings.gradle` |
| C | `.c`, `.h` | `Makefile`, `CMakeLists.txt` |
| C++ | `.cpp`, `.cc`, `.cxx`, `.hpp`, `.hh` | `Makefile`, `CMakeLists.txt` |
| Rust | `.rs` | `Cargo.toml` |

#### Language Detection Algorithm

1. Scan all source files and categorize by extension
2. Check for project-level manifests that confirm language usage
3. For each detected language, collect supporting evidence
4. Report all languages found (multi-language projects are supported)

### Framework Detectors

Framework detection requires **explicit evidence** from manifests or configuration files. Language presence alone does not imply framework usage.

#### Supported Frameworks (Phase 0)

**Python Web Frameworks:**

| Framework | Detection Criteria | Evidence |
|-----------|-------------------|----------|
| FastAPI | `fastapi` in `pyproject.toml` or `requirements.txt` | Dependency declaration |
| Django | `django` in manifests OR `manage.py` + `settings.py` pattern | Dependency or file pattern |
| Flask | `flask` in manifests | Dependency declaration |

**JavaScript/TypeScript Frameworks:**

| Framework | Detection Criteria | Evidence |
|-----------|-------------------|----------|
| React | `react` in `package.json` dependencies | Dependency declaration |
| Vue | `vue` in `package.json` dependencies | Dependency declaration |
| Express | `express` in `package.json` dependencies | Dependency declaration |

#### Framework Detection Algorithm

1. Parse relevant manifest files
2. Check for framework-specific dependencies
3. Verify through additional file patterns if applicable
4. Collect all evidence paths
5. Only report frameworks with concrete evidence

### Test Tool Detectors

Test tool detection identifies existing testing infrastructure in the project.

#### Supported Test Tools (Phase 0)

**Python:**

| Tool | Detection Criteria | Evidence |
|------|-------------------|----------|
| pytest | `pytest` in manifests OR `pytest.ini`, `conftest.py` | Dependency or config file |
| unittest | `test_*.py` files OR `tests/` directory with unittest patterns | File patterns |

**JavaScript/TypeScript:**

| Tool | Detection Criteria | Evidence |
|------|-------------------|----------|
| Vitest | `vitest` in `package.json` | Dependency declaration |
| Jest | `jest` in `package.json` OR `jest.config.js` | Dependency or config file |
| Playwright | `playwright` in `package.json` OR `@playwright/test` | Dependency declaration |

**Java:**

| Tool | Detection Criteria | Evidence |
|------|-------------------|----------|
| JUnit | `junit` in `pom.xml` or `build.gradle` | Dependency declaration |

#### Test Tool Detection Algorithm

1. Check manifest files for test tool dependencies
2. Scan for test configuration files
3. Identify test directory patterns (e.g., `tests/`, `test/`, `__tests__/`)
4. Detect test file naming conventions
5. Collect all evidence
6. Report all tools with concrete evidence

## Evidence Model

Every detection finding **must** include evidence. The `EvidenceReference` model captures:

- `type`: Category of evidence (file, directory, manifest_entry, dependency)
- `path`: File path or manifest identifier
- `description`: Human-readable explanation of what the evidence proves
- `content_snippet`: Optional short excerpt from the file (never full content)

Example:
```json
{
  "type": "dependency",
  "path": "pyproject.toml",
  "description": "FastAPI declared as a dependency",
  "content_snippet": "fastapi==0.109.0"
}
```

## Result Structure

Discovery results are structured as a `DiscoverySnapshot`:

```
DiscoverySnapshot:
├── project_id: UUID
├── created_at: datetime
├── scanner_config: ScannerConfig
├── findings: List[DetectionFinding]
│   ├── category: language|framework|test_tool
│   ├── name: string
│   ├── confidence: high|medium|low
│   └── evidence: List[EvidenceReference]
├── warnings: List[DiscoveryWarning]
└── stats: DiscoveryStats
    ├── files_scanned: int
    ├── files_analyzed: int
    ├── bytes_read: int
    └── duration_ms: int
```

## Error Handling

The discovery engine handles errors gracefully:

- **Unreadable files**: Skipped with a warning, discovery continues
- **Invalid manifests**: Parsed with error handling, valid sections still processed
- **Symlinks**: Not followed, warning issued if encountered
- **Permission errors**: Skipped with a warning
- **Path errors**: Reported as warnings, do not crash

All warnings are collected and returned in the `DiscoverySnapshot.warnings` field.

## Performance Considerations

- File content is read **only when necessary** (e.g., for manifest parsing)
- Large files are skipped (configurable limit)
- Parallel processing is **not** used in Phase 0 (future optimization)
- File hashes are **not** computed (not needed for static detection)
- Path normalization prevents duplicate scanning

## Monorepo Support

The discovery engine handles monorepos by:

1. Treating the entire directory as a single project (Phase 0)
2. Detecting all languages present
3. Detecting all frameworks present
4. Detecting all test tools present
5. Reporting the complete picture

Future phases may add:
- Sub-project detection within monorepos
- Per-subproject analysis
- Workspace-level configuration

## Security Considerations

Per ADR-002 (Read-Only Discovery):

- No files are modified during discovery
- No code is executed
- No dependencies are installed
- No network requests are made
- No symlinks are followed
- File system access is bounded

## Testing Strategy

The discovery engine is tested with:

- Unit tests for individual detectors
- Integration tests with fixture projects
- Tests for edge cases (empty projects, malformed manifests, excluded directories)
- Tests for symlink protection
- Tests for limit enforcement
