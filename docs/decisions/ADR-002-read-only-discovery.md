# ADR-002: Read-Only Discovery

## Status

✅ Accepted

## Context

ProofStack's discovery engine analyzes local software projects to identify languages, frameworks, and testing infrastructure. This analysis must be **completely safe** and not modify, execute, or otherwise affect the projects being analyzed.

We considered several approaches to discovery:

1. **Static Analysis Only**: Read files, parse manifests, inspect directory structure
2. **Lightweight Execution**: Run simple commands like `python --version` or `node --version`
3. **Dependency Installation**: Install project dependencies to verify compatibility
4. **Build Execution**: Run build commands to verify the build system
5. **Test Execution**: Run existing tests to verify they work

## Decision

We choose **Static Analysis Only** with **strict read-only behavior** for Phase 0 discovery.

The discovery engine **must not**:

- Execute any project code
- Execute any package manager scripts (install, build, test, etc.)
- Execute any build scripts or Makefiles
- Execute any test commands
- Install any dependencies
- Modify any files in the project directory
- Create any files in the project directory
- Follow symlinks or junctions
- Make any network requests
- Access external services

The discovery engine **may**:

- Read file metadata (name, size, modification time)
- Read file contents (subject to size limits)
- Parse manifest files (JSON, TOML, XML, etc.)
- Inspect directory structure
- Access files within the project directory

## Consequences

### Positive

1. **Safety**: No risk of executing malicious code from analyzed projects
2. **Predictability**: Discovery behavior is deterministic and side-effect free
3. **Isolation**: No dependency on project build tools or runtime environments
4. **Performance**: No overhead from executing external commands
5. **Reliability**: No failures due to missing dependencies or build issues
6. **Auditability**: Every operation is a simple file read

### Negative

1. **Limited Detection**: Cannot verify that detected frameworks are actually working
2. **False Positives**: May detect frameworks that are declared but not actually used
3. **False Negatives**: May miss frameworks that are used but not declared in manifests
4. **No Version Verification**: Cannot verify that declared dependencies are compatible
5. **No Runtime Information**: Cannot detect runtime-specific configurations

### Mitigations

The negative consequences are mitigated by:

1. **Evidence Collection**: Every detection includes concrete evidence from files
2. **Confidence Levels**: Findings are tagged with confidence (high/medium/low)
3. **Multi-Signal Detection**: Use multiple indicators for each detection
4. **Framework-Specific Patterns**: Detect framework-specific file patterns in addition to manifests
5. **Clear Limitations**: Document what can and cannot be detected
6. **Future Enhancement**: Later phases can add optional execution-based verification

## Implementation Rules

### Scanner

```python
class ReadOnlyScanner:
    def __init__(self, config: ScannerConfig):
        self.config = config
        self._file_cache: Dict[Path, bytes] = {}
        
    def scan(self, path: Path) -> FileInventory:
        # Only read operations allowed
        # No writes, no execution
        # Respect all limits
        pass
    
    def read_file(self, path: Path) -> Optional[bytes]:
        # Read-only file access
        # Check size limits
        # Handle errors gracefully
        pass
```

### Detectors

```python
class LanguageDetector:
    def detect(self, inventory: FileInventory) -> List[DetectionFinding]:
        # Only inspect file paths and contents
        # No code execution
        # No external commands
        pass
```

### Evidence

Every finding must include evidence:

```python
@dataclass
class EvidenceReference:
    type: EvidenceType  # file, directory, manifest_entry, dependency
    path: str  # Source of the evidence
    description: str  # What this proves
    content_snippet: Optional[str]  # Relevant excerpt (max 200 chars)
```

### File System Access

```python
class SafeFileSystem:
    @staticmethod
    def is_safe_path(path: Path, root: Path) -> bool:
        # Ensure path is within root
        # Prevent directory traversal attacks
        pass
    
    @staticmethod
    def is_symlink(path: Path) -> bool:
        # Detect symlinks and junctions
        pass
    
    @staticmethod
    def read_text(path: Path, max_size: int) -> Optional[str]:
        # Read-only with size limit
        pass
    
    @staticmethod
    def list_directory(path: Path) -> List[Path]:
        # List only, no write operations
        pass
```

## Security Considerations

### Path Traversal

- All paths are normalized and validated
- Symlinks and junctions are detected and not followed
- Path resolution ensures paths stay within the project root

### File Access

- File reads are bounded by size limits
- Total bytes read is bounded
- File count is bounded
- Recursion depth is bounded

### Content Handling

- No file content is executed as code
- No file content is evaluated as expressions
- Content is treated as text/bytes only
- Sensitive data (secrets, credentials) is not extracted or stored

### Error Handling

- All file system errors are caught and handled
- Errors do not terminate the entire discovery
- Errors are reported as warnings in the results

## Verification

The read-only behavior is verified by:

1. **Unit Tests**: Verify that no write operations are attempted
2. **Integration Tests**: Verify that analyzed directories are unchanged
3. **File System Monitoring**: Tests can use watchers to detect any file modifications
4. **Process Monitoring**: Tests can verify no subprocesses are spawned
5. **Manual Verification**: Smoke tests against real projects

## Future Considerations

Future phases **may** add optional execution-based verification:

- **Opt-in**: User must explicitly enable execution mode
- **Isolated**: Execution happens in isolated environments (containers)
- **Safe**: Only pre-approved commands are executed
- **Controlled**: Timeouts and resource limits are enforced
- **Explicit**: User must acknowledge risks

However, Phase 0 implements **only** static, read-only discovery.

## References

- [Discovery Engine](002-discovery-engine.md)
- [System Overview](001-system-overview.md)
- OWASP Path Traversal guidelines
