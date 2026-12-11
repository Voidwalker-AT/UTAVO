"""Read-only, bounded file system scanner for discovery."""

import fnmatch
import os
import stat
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import List, Optional, Set

from ..models.discovery import ScannerConfig as ModelsScannerConfig

ScannerConfig = ModelsScannerConfig


def _is_reparse_or_junction(path: Path) -> bool:
    """Detect Windows NTFS junctions / reparse points in addition to symlinks."""
    if hasattr(os.path, "isjunction"):
        try:
            if os.path.isjunction(path):
                return True
        except OSError:
            pass
    try:
        st = os.lstat(path)
        file_attrs = getattr(st, "st_file_attributes", 0)
        reparse_flag = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x0400)
        if file_attrs & reparse_flag:
            return True
    except OSError:
        pass
    return False


@dataclass
class FileItem:
    """Represents a file or directory in the scanned tree."""

    path: Path
    root: Optional[Path] = None
    is_dir: bool = False
    is_file: bool = False
    size: int = 0
    mtime: float = 0.0
    is_symlink: bool = False

    @property
    def relative_path(self) -> Path:
        """Get the path relative to the scan root when available."""
        if self.root is not None:
            try:
                return self.path.relative_to(self.root)
            except ValueError:
                return self.path
        return self.path


@dataclass
class FileInventory:
    """Inventory of files collected during read-only scanning."""

    root: Path
    files: List[FileItem] = field(default_factory=list)
    directories: Set[Path] = field(default_factory=set)
    total_size: int = 0
    file_count: int = 0
    dir_count: int = 0
    directories_skipped: int = 0
    files_skipped: int = 0
    symlinks_encountered: int = 0
    junctions_encountered: int = 0
    truncated: bool = False
    truncation_reasons: List[str] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)

    def add_file(self, item: FileItem) -> None:
        self.files.append(item)
        self.total_size += item.size
        self.file_count += 1

    def add_directory(self, path: Path) -> None:
        self.directories.add(path)
        self.dir_count += 1

    def add_error(self, error: str) -> None:
        self.errors.append(error)

    def add_symlink(self) -> None:
        self.symlinks_encountered += 1

    def add_junction(self) -> None:
        self.junctions_encountered += 1

    def mark_truncated(self, reason: str) -> None:
        self.truncated = True
        if reason not in self.truncation_reasons:
            self.truncation_reasons.append(reason)

    @property
    def all_paths(self) -> List[Path]:
        return [f.path for f in self.files]

    @property
    def all_dirs(self) -> List[Path]:
        return list(self.directories)


class Scanner:
    """Read-only, bounded file system scanner for discovery."""

    def __init__(self, config: Optional[ModelsScannerConfig] = None):
        self.config = config or ModelsScannerConfig()
        self._bytes_read = 0
        self._files_scanned = 0
        self._start_time: Optional[float] = None

    def scan(self, root: Path) -> FileInventory:
        """Scan a directory read-only within configured bounds."""
        if not root.exists():
            raise ValueError(f"Root path does not exist: {root}")
        if not root.is_dir():
            raise ValueError(f"Root path is not a directory: {root}")

        self._bytes_read = 0
        self._files_scanned = 0
        self._start_time = time.time()

        resolved_root = root.resolve()
        inventory = FileInventory(root=resolved_root)
        inventory.add_directory(resolved_root)

        self._scan_directory(resolved_root, inventory, depth=0)
        return inventory

    def _is_within_root(self, candidate: Path, root: Path) -> bool:
        try:
            resolved = candidate.resolve()
            return resolved.is_relative_to(root)
        except OSError:
            return False

    def _scan_directory(
        self,
        dir_path: Path,
        inventory: FileInventory,
        depth: int,
    ) -> None:
        if depth > self.config.max_depth:
            inventory.mark_truncated(f"max_depth ({self.config.max_depth}) exceeded")
            return

        if self._files_scanned >= self.config.max_files:
            inventory.mark_truncated(f"max_files ({self.config.max_files}) reached")
            return

        if self._bytes_read >= self.config.max_total_bytes:
            inventory.mark_truncated(
                f"max_total_bytes ({self.config.max_total_bytes}) reached"
            )
            return

        try:
            try:
                raw_entries = sorted(dir_path.iterdir(), key=lambda p: p.name.lower())
                # Scan files before recursing into subdirectories so root manifests
                # (pyproject.toml, Cargo.toml, package.json, *.slnx) are never starved
                # by deep or large subdirectories hitting max_files / max_total_bytes.
                entries = sorted(raw_entries, key=lambda p: (1 if p.is_dir() else 0, p.name.lower()))
            except PermissionError as e:
                inventory.add_error(f"Permission denied: {dir_path} ({e})")
                return
            except OSError as e:
                inventory.add_error(f"Error reading directory: {dir_path} ({e})")
                return

            for entry in entries:
                if self._files_scanned >= self.config.max_files:
                    inventory.mark_truncated(
                        f"max_files ({self.config.max_files}) reached"
                    )
                    return

                if self._bytes_read >= self.config.max_total_bytes:
                    inventory.mark_truncated(
                        f"max_total_bytes ({self.config.max_total_bytes}) reached"
                    )
                    return

                try:
                    is_symlink = entry.is_symlink()
                    is_junction = (not is_symlink) and _is_reparse_or_junction(entry)

                    if is_junction:
                        inventory.add_junction()
                        inventory.directories_skipped += 1
                        inventory.add_error(
                            f"Junction/reparse point encountered (not followed): {entry}"
                        )
                        continue

                    if is_symlink:
                        inventory.add_symlink()
                        if not self.config.follow_symlinks:
                            inventory.files_skipped += 1
                            inventory.add_error(
                                f"Symlink encountered (not followed): {entry}"
                            )
                            continue
                        if not self._is_within_root(entry, inventory.root):
                            inventory.files_skipped += 1
                            inventory.add_error(
                                f"Symlink target outside authorized root (blocked): {entry}"
                            )
                            continue

                    # Verify resolved path stays within authorized root
                    if not self._is_within_root(entry, inventory.root):
                        inventory.files_skipped += 1
                        inventory.add_error(
                            f"Path escapes authorized root (blocked): {entry}"
                        )
                        continue

                    is_dir = entry.is_dir()
                    is_file = entry.is_file()

                    if self._should_exclude(entry, inventory.root, is_dir=is_dir):
                        if is_dir:
                            inventory.directories_skipped += 1
                        else:
                            inventory.files_skipped += 1
                        continue

                    if is_dir:
                        if depth + 1 > self.config.max_depth:
                            inventory.mark_truncated(
                                f"max_depth ({self.config.max_depth}) exceeded"
                            )
                            inventory.directories_skipped += 1
                            continue
                        inventory.add_directory(entry)
                        self._scan_directory(entry, inventory, depth + 1)
                    elif is_file:
                        st = entry.stat()
                        size = st.st_size
                        self._files_scanned += 1
                        if size > self.config.max_file_size:
                            inventory.files_skipped += 1
                            inventory.add_error(
                                f"File too large (skipped): {entry} ({size} bytes)"
                            )
                            continue
                        if self._bytes_read + size > self.config.max_total_bytes:
                            inventory.mark_truncated(
                                f"max_total_bytes ({self.config.max_total_bytes}) reached"
                            )
                            inventory.files_skipped += 1
                            return
                        item = FileItem(
                            path=entry,
                            root=inventory.root,
                            is_dir=False,
                            is_file=True,
                            size=size,
                            mtime=st.st_mtime,
                            is_symlink=is_symlink,
                        )
                        self._bytes_read += size
                        inventory.add_file(item)

                except PermissionError as e:
                    inventory.files_skipped += 1
                    inventory.add_error(f"Permission denied accessing: {entry} ({e})")
                except OSError as e:
                    inventory.files_skipped += 1
                    inventory.add_error(f"Error accessing: {entry} ({e})")

        except Exception as e:
            inventory.add_error(f"Unexpected error scanning {dir_path}: {e}")

    def _should_exclude(self, path: Path, root: Path, is_dir: bool = False) -> bool:
        try:
            rel = path.relative_to(root)
        except ValueError:
            rel = path

        if path.name == ".git" and is_dir:
            return True

        rel_str = str(rel)
        parts = rel.parts

        for pattern in self.config.excluded_patterns:
            if self._matches_pattern(rel_str, parts, pattern):
                return True

        return False

    @staticmethod
    def _matches_pattern(rel_str: str, parts: tuple[str, ...], pattern: str) -> bool:
        if pattern.endswith("/"):
            dir_pattern = pattern.rstrip("/")
            return any(fnmatch.fnmatch(p, dir_pattern) for p in parts)

        if fnmatch.fnmatch(rel_str, pattern):
            return True

        for component in parts:
            if fnmatch.fnmatch(component, pattern):
                return True

        return False

    @property
    def duration_ms(self) -> float:
        if self._start_time is None:
            return 0.0
        return (time.time() - self._start_time) * 1000

    @property
    def bytes_read(self) -> int:
        return self._bytes_read

    @property
    def files_scanned(self) -> int:
        return self._files_scanned
