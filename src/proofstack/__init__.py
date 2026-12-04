"""Backward-compatible import shim for the renamed UTAVO package.

ProofStack has been renamed in place to UTAVO (`utavo`). Importing `proofstack`
or `proofstack.*` redirects to `utavo.*` so existing consumers keep working
without breaking.
"""

import importlib
import importlib.abc
import importlib.machinery
import sys
import warnings

from utavo import __version__  # noqa: F401


class _ProofStackAliasLoader(importlib.abc.Loader):
    def __init__(self, target_name: str):
        self.target_name = target_name

    def create_module(self, spec):  # type: ignore[override]
        return importlib.import_module(self.target_name)

    def exec_module(self, module):  # type: ignore[override]
        return None


class _ProofStackAliasFinder(importlib.abc.MetaPathFinder):
    def find_spec(self, fullname, path, target=None):  # type: ignore[override]
        if fullname.startswith("proofstack."):
            target_name = "utavo." + fullname[len("proofstack.") :]
            return importlib.machinery.ModuleSpec(
                fullname,
                _ProofStackAliasLoader(target_name),
            )
        return None


if not any(isinstance(f, _ProofStackAliasFinder) for f in sys.meta_path):
    sys.meta_path.insert(0, _ProofStackAliasFinder())

warnings.warn(
    "The 'proofstack' package has been renamed to 'utavo'. "
    "Please update imports to 'utavo'.",
    DeprecationWarning,
    stacklevel=2,
)


def __getattr__(name: str):
    target = importlib.import_module("utavo")
    return getattr(target, name)
