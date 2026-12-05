# 001: System Overview

## Purpose

This document provides a high-level architectural overview of ProofStack, a local-first, extensible universal software testing and independent verification platform.

## System Context

ProofStack is designed to:

- Discover and analyze local software projects in a read-only manner
- Detect languages, frameworks, and testing infrastructure
- Store project metadata and discovery snapshots
- Provide a CLI interface for project management and analysis
- Serve as the foundation for future testing and verification capabilities

## Architecture Style

ProofStack uses a **Modular Monolith** architecture pattern (see ADR-001). This approach provides:

- A single deployable unit (the CLI application)
- Clear internal module boundaries
- Shared infrastructure (persistence, configuration, logging)
- Pluggable components for discovery and analysis

## Core Components

### 1. CLI Layer (`cli/`)

- Entry point for user interaction
- Delegates to service layer
- Handles argument parsing, help text, and exit codes
- Built with Typer

### 2. Service Layer (`services/`)

- Project registration service
- Discovery service
- Reporting service
- Coordinates between domain logic and persistence

### 3. Domain Models (`models/`)

- Pydantic v2 models for structured data
- Project, DiscoverySnapshot, DetectionFinding, EvidenceReference, DiscoveryWarning
- Shared data structures across the application

### 4. Discovery Engine (`discovery/`)

- File system scanner
- Language detectors
- Framework detectors
- Test tool detectors
- Evidence collection and validation

### 5. Persistence Layer (`persistence/`)

- SQLite database access
- Repository pattern for data access
- Connection management
- Database schema initialization

## Data Flow

```
CLI Commands
    ↓
Service Layer (project_service, discovery_service)
    ↓
Domain Models (request/response objects)
    ↓
Persistence Layer (SQLite database)
    ↑
Discovery Engine (scanners, detectors)
```

## Module Structure

```
src/proofstack/
├── __init__.py
├── cli/
│   ├── __init__.py
│   ├── main.py
│   └── commands/
│       ├── __init__.py
│       ├── project.py
│       └── ...
├── models/
│   ├── __init__.py
│   ├── project.py
│   ├── discovery.py
│   └── ...
├── services/
│   ├── __init__.py
│   ├── project_service.py
│   ├── discovery_service.py
│   └── ...
├── discovery/
│   ├── __init__.py
│   ├── scanner.py
│   ├── detectors/
│   │   ├── __init__.py
│   │   ├── language.py
│   │   ├── framework.py
│   │   └── test_tool.py
│   └── evidence.py
└── persistence/
    ├── __init__.py
    ├── database.py
    └── repositories/
        ├── __init__.py
        ├── project_repository.py
        └── discovery_repository.py
```

## Extension Points

The following components are designed for future extension:

1. **Detectors**: New language/framework/test-tool detectors can be added to the `discovery/detectors/` module
2. **Scanners**: Alternative file system scanning strategies
3. **Persistence**: Database backends (though SQLite is the primary choice per ADR-003)
4. **Services**: Additional business logic layers
5. **CLI**: New command groups and subcommands

## Security Assumptions

- All discovery operations are **read-only** (ADR-002)
- No project code is executed during discovery
- No dependencies are installed from analyzed projects
- Symlinks and junctions are not followed
- File system access is bounded by configurable limits
- Sensitive data is not stored in discovery reports

## Known Limitations

### Phase 0 Limitations

- Only static discovery is implemented
- No test execution capabilities
- No AI-agent verification
- No performance testing
- No security scanning
- No remote capabilities
- No dashboard/UI

### Technical Limitations

- SQLite has limitations on concurrent writes (single-writer lock)
- Discovery is file-system based, not AST-based
- Framework detection relies on manifest files and conventions
- Mixed-language projects require careful detector implementation
- Monorepos may have complex discovery requirements

## Future Architecture

Future phases will add:

- Test execution engine
- AI-agent verification module
- MCP integration
- FastAPI server for REST API
- React dashboard
- Security testing module
- Performance testing module
- Remote worker support
- Cloud infrastructure integration

These are explicitly **NOT** part of Phase 0 and will be implemented after independent review.

## UTAVO Phase 1 Addendum — Centralized Domain & Product Qualification

Following the in-place rename from ProofStack to **UTAVO** (`src/utavo/`) and baseline ULVO integration, Phase 1 adds the centralized domain/product qualification subsystem (`src/utavo/catalog/`, `src/utavo/execution/ulvo_cli_adapter.py`, `src/utavo/services/qualification_service.py`, `utavo qualify`). See [004: Centralized Domain and Product Qualification](004-centralized-qualification.md) for the L0–L4 taxonomy, versioned JSON catalog design, deterministic applicability resolution, verdict semantics, and SRS.

