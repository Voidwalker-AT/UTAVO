# ADR-001: Modular Monolith Architecture

## Status

✅ Accepted

## Context

ProofStack needs an architecture that:

- Provides a solid foundation for a complex software testing platform
- Allows for clear separation of concerns
- Supports future extensibility
- Is easy to develop, test, and deploy in Phase 0
- Can scale to include multiple testing modalities

We considered several architectural options:

1. **Microservices**: Multiple independent services communicating via APIs
2. **Modular Monolith**: Single deployable unit with clear internal module boundaries
3. **Plugin Architecture**: Core application with pluggable components
4. **Serverless**: Event-driven functions for each capability

## Decision

We choose **Modular Monolith** as the architecture for ProofStack.

## Consequences

### Positive

1. **Simplicity**: Single codebase, single deployment, single database
2. **Development Velocity**: No distributed system complexity in Phase 0
3. **Testing**: Easy to write integration tests without mocking services
4. **Deployment**: Simple installation via pip/pipx
5. **Coherence**: Shared infrastructure (logging, config, persistence)
6. **Clear Boundaries**: Modules have well-defined interfaces

### Negative

1. **Scalability**: Monolith may become harder to scale in the future
2. **Deployment Flexibility**: Cannot deploy individual components independently
3. **Technology Uniformity**: All modules use the same technology stack
4. **Team Scaling**: Larger teams may need to coordinate more

### Mitigations

The negative consequences are mitigated by:

1. **Clear Module Boundaries**: Each module has a well-defined API
2. **Loose Coupling**: Modules communicate through interfaces, not direct calls
3. **Separation of Concerns**: Each module has a single responsibility
4. **Extensibility**: New modules can be added without modifying existing ones
5. **Future Migration Path**: Can extract modules to services if needed

## Architecture Structure

```
src/proofstack/
├── __init__.py
├── cli/
│   └── ...          # User interface
├── models/
│   └── ...          # Domain models
├── services/
│   └── ...          # Business logic
├── discovery/
│   └── ...          # Discovery engine
└── persistence/
    └── ...          # Data storage
```

## Module Interfaces

Each module exposes:

1. **Public API**: Functions and classes intended for external use
2. **Internal API**: Functions and classes for internal module use (prefixed with `_`)
3. **Models**: Data structures used by the module
4. **Exceptions**: Module-specific error types

## Communication Rules

- Modules **may** import from `models/` for shared data structures
- Modules **should not** import from each other directly
- Modules **should** communicate through the service layer
- Modules **must** define their public interface in `__init__.py`
- Modules **must** document their public API

## Future Evolution

If the monolith becomes unwieldy:

1. Extract domains to separate packages (still deployed together)
2. Use a plugin system for truly independent components
3. Split into services with well-defined APIs (if distributed deployment is needed)

This ADR does not preclude future architectural changes; it provides a solid foundation for Phase 0.

## References

- [System Overview](001-system-overview.md)
- [Martin Fowler - ModularMonolith](https://martinfowler.com/articles/modular-monolith.html)
