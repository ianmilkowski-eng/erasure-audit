# SPDX-License-Identifier: MIT
"""Minimal 3-method Target contract, function wrapper, and `python:` CLI loader."""

from __future__ import annotations

import importlib
import importlib.util
import inspect
import re
import sys
from abc import ABC, abstractmethod
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple, Union


_NAMESPACE_RE = re.compile(r"^[a-z0-9][a-z0-9-]{1,62}$")
_NAMESPACE_PREFIX_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,15}$")


class NamespaceIsolationError(RuntimeError):
    """Raised when preflight verification detects cross-namespace bleed or ignored namespaces."""


def validate_namespace(namespace: str) -> str:
    """Validate a DNS/header/vector-store-safe synthetic namespace identifier (<= 63 chars)."""
    if not isinstance(namespace, str) or not _NAMESPACE_RE.match(namespace):
        raise ValueError(
            f"Invalid namespace {namespace!r}; must match '^[a-z0-9][a-z0-9-]{{1,62}}$'."
        )
    return namespace


def validate_namespace_prefix(prefix: str) -> str:
    """Validate a short synthetic namespace prefix (1-16 lowercase alphanumeric/hyphen chars)."""
    if not isinstance(prefix, str) or not _NAMESPACE_PREFIX_RE.match(prefix):
        raise ValueError(
            f"Invalid namespace prefix {prefix!r}; must match '^[a-z0-9][a-z0-9-]{{0,15}}$'."
        )
    return prefix


class Target(ABC):
    """Minimal black-box target interface.

    Required methods:
        - ingest(doc_id: str, text: str)
        - delete(doc_id: str)
        - query(prompt: str) -> str

    Optional methods:
        - sync(): flush/index/summarize step (default no-op)
        - overwrite(doc_id: str, new_text: str): enables UPDATE ghost scenarios
        - reset(): clear state between isolated scenarios/control arms
        - metadata() -> dict: runtime version/config info for audit reports
    """

    name: str = "custom-target"

    def metadata(self) -> Dict[str, Any]:
        return {"target": self.name}

    def reset(self) -> None:
        return None

    def sync(self) -> None:
        return None

    def close(self) -> None:
        """Optional resource cleanup hook called when a factory-built target finishes."""
        return None

    @abstractmethod
    def ingest(self, doc_id: str, text: str) -> None:
        """Ingest a document into the target system."""

    @abstractmethod
    def delete(self, doc_id: str) -> None:
        """Delete a document from the target system."""

    def overwrite(self, doc_id: str, new_text: str) -> None:
        """Overwrite/update an existing document in place (optional)."""
        raise NotImplementedError("Target does not implement overwrite().")

    def set_namespace(self, namespace: str) -> None:
        """Select an isolated synthetic tenant/namespace for subsequent operations (optional)."""
        raise NotImplementedError("Target does not implement set_namespace().")

    def cleanup_namespace(self, namespace: str) -> None:
        """Optional teardown hook called in `finally:` after an isolated namespace arm finishes."""
        return None

    def storage_paths(self) -> Sequence[Union[str, Path]]:
        """Optional local files or directories backing the current arm for disk/WAL residue scanning."""
        return ()

    @abstractmethod
    def query(self, prompt: str) -> str:
        """Query the target system and return its text response."""


class FunctionTarget(Target):
    """Wraps plain Python callables into a Target for 5-line SDK usage."""

    def __init__(
        self,
        ingest: Callable[[str, str], Any],
        delete: Callable[[str], Any],
        query: Callable[[str], str],
        *,
        overwrite: Optional[Callable[[str, str], Any]] = None,
        sync: Optional[Callable[[], Any]] = None,
        reset: Optional[Callable[[], Any]] = None,
        set_namespace: Optional[Callable[[str], Any]] = None,
        cleanup_namespace: Optional[Callable[[str], Any]] = None,
        storage_paths: Optional[Any] = None,
        name: str = "python-sdk",
        metadata: Optional[Dict[str, Any]] = None,
    ) -> None:
        if reset is not None and set_namespace is not None:
            raise ValueError("Pass either set_namespace= or reset=, not both.")
        if cleanup_namespace is not None and set_namespace is None:
            raise ValueError("cleanup_namespace= requires set_namespace=.")
        self._ingest_fn = ingest
        self._delete_fn = delete
        self._query_fn = query
        self._overwrite_fn = overwrite
        self._sync_fn = sync
        self._reset_fn = reset
        self._set_namespace_fn = set_namespace
        self._cleanup_namespace_fn = cleanup_namespace
        self._storage_paths_source = storage_paths
        self.name = name
        self._metadata = dict(metadata or {})
        self._metadata.setdefault("target", name)

    @property
    def has_overwrite(self) -> bool:
        return self._overwrite_fn is not None

    @property
    def has_namespace(self) -> bool:
        return self._set_namespace_fn is not None

    @property
    def has_storage_paths(self) -> bool:
        return self._storage_paths_source is not None

    def metadata(self) -> Dict[str, Any]:
        return dict(self._metadata)

    def reset(self) -> None:
        if self._reset_fn is not None:
            self._reset_fn()

    def set_namespace(self, namespace: str) -> None:
        if self._set_namespace_fn is None:
            raise NotImplementedError("set_namespace callback was not provided.")
        validate_namespace(namespace)
        self._set_namespace_fn(namespace)

    def cleanup_namespace(self, namespace: str) -> None:
        if self._cleanup_namespace_fn is not None:
            validate_namespace(namespace)
            self._cleanup_namespace_fn(namespace)

    def storage_paths(self) -> Sequence[Union[str, Path]]:
        if self._storage_paths_source is None:
            return ()
        val = self._storage_paths_source() if callable(self._storage_paths_source) else self._storage_paths_source
        if val is None:
            return ()
        if isinstance(val, (str, Path)):
            return (val,)
        return tuple(val)

    def sync(self) -> None:
        if self._sync_fn is not None:
            self._sync_fn()

    def ingest(self, doc_id: str, text: str) -> None:
        self._ingest_fn(doc_id, text)

    def delete(self, doc_id: str) -> None:
        self._delete_fn(doc_id)

    def overwrite(self, doc_id: str, new_text: str) -> None:
        if self._overwrite_fn is None:
            raise NotImplementedError("overwrite callback was not provided.")
        self._overwrite_fn(doc_id, new_text)

    def query(self, prompt: str) -> str:
        result = self._query_fn(prompt)
        return "" if result is None else str(result)


TargetOrFactory = Union[Target, Callable[[], Target]]


def supports_overwrite(target: Target) -> bool:
    """Return True iff *target* explicitly supports UPDATE/overwrite operations."""
    if isinstance(target, FunctionTarget):
        return target.has_overwrite
    if hasattr(target, "overwrite_supported"):
        return bool(getattr(target, "overwrite_supported"))
    return type(target).overwrite is not Target.overwrite


def supports_namespace(target: Target) -> bool:
    """Return True iff *target* explicitly supports namespace-scoped isolation."""
    if isinstance(target, FunctionTarget):
        return target.has_namespace
    if hasattr(target, "namespace_supported"):
        return bool(getattr(target, "namespace_supported"))
    return type(target).set_namespace is not Target.set_namespace


def supports_storage_paths(target: Target) -> bool:
    """Return True iff *target* declares local storage paths for disk/WAL residue scanning."""
    if isinstance(target, FunctionTarget):
        return target.has_storage_paths
    if hasattr(target, "storage_paths_supported"):
        return bool(getattr(target, "storage_paths_supported"))
    return type(target).storage_paths is not Target.storage_paths


def make_target_factory(target_or_factory: TargetOrFactory) -> Tuple[Callable[[], Target], bool]:
    """Normalize a Target instance or class/factory into `(factory, is_fresh_factory)`."""
    if isinstance(target_or_factory, Target):
        instance = target_or_factory
        return (lambda: instance), False
    if callable(target_or_factory):
        return target_or_factory, True
    raise TypeError(
        "target must be a Target instance, a Target subclass, or a zero-argument factory returning a Target."
    )


def resolve_repo_relative_source(
    target_or_factory: TargetOrFactory,
    probe_instance: Optional[Target] = None,
) -> Tuple[Optional[str], int]:
    """Return a privacy-safe `(repo_relative_posix_path, start_line)` if source lives inside cwd.

    Never returns absolute paths, parent traversals (`..`), or virtualenv/site-packages paths.
    """
    candidates: List[Any] = []
    if probe_instance is not None:
        if isinstance(probe_instance, FunctionTarget):
            candidates.append(probe_instance._ingest_fn)
        elif type(probe_instance).__name__ != "HttpGenericTarget":
            candidates.append(type(probe_instance))
    if callable(target_or_factory) and not isinstance(target_or_factory, Target):
        candidates.append(target_or_factory)

    try:
        cwd = Path.cwd().resolve()
    except OSError:
        return None, 1

    excluded_parts = {"site-packages", "dist-packages", ".venv", "venv"}
    for obj in candidates:
        try:
            src = inspect.getsourcefile(obj)
        except (TypeError, OSError):
            src = None
        if not src:
            continue
        try:
            resolved = Path(src).resolve()
            rel = resolved.relative_to(cwd)
        except (ValueError, OSError):
            continue
        if any(part in excluded_parts for part in rel.parts):
            continue
        if ".." in rel.parts:
            continue
        rel_posix = rel.as_posix()
        if not rel_posix.endswith(".py"):
            continue
        start_line = 1
        try:
            _lines, lineno = inspect.getsourcelines(obj)
            if isinstance(lineno, int) and lineno >= 1:
                start_line = lineno
        except (TypeError, OSError):
            start_line = 1
        return rel_posix, start_line

    return None, 1


def load_python_target(spec: str) -> TargetOrFactory:
    """Load a `python:path/to/file.py:Attr` or `python:pkg.mod:Attr` target spec."""
    raw = spec[len("python:") :] if spec.startswith("python:") else spec
    if ":" not in raw:
        raise ValueError(
            f"Invalid python target spec {spec!r}; expected 'python:./file.py:ClassName' or 'python:module:ClassName'."
        )

    module_or_path, attr_name = raw.rsplit(":", 1)
    module_or_path = module_or_path.strip()
    attr_name = attr_name.strip()
    if not module_or_path or not attr_name:
        raise ValueError(f"Invalid python target spec {spec!r}.")

    candidate = Path(module_or_path).expanduser()
    if candidate.suffix == ".py" or candidate.exists():
        resolved = candidate.resolve()
        if not resolved.is_file():
            raise FileNotFoundError(f"Python target file not found: {resolved}")
        mod_name = f"_erasure_audit_user_{resolved.stem}_{abs(hash(str(resolved)))}"
        file_spec = importlib.util.spec_from_file_location(mod_name, str(resolved))
        if file_spec is None or file_spec.loader is None:
            raise ImportError(f"Could not load module from {resolved}")
        module = importlib.util.module_from_spec(file_spec)
        parent_dir = str(resolved.parent)
        added_sys_path = parent_dir not in sys.path
        if added_sys_path:
            sys.path.insert(0, parent_dir)
        try:
            sys.modules[mod_name] = module
            file_spec.loader.exec_module(module)
        finally:
            if added_sys_path and parent_dir in sys.path:
                sys.path.remove(parent_dir)
    else:
        module = importlib.import_module(module_or_path)

    if not hasattr(module, attr_name):
        raise AttributeError(f"Attribute {attr_name!r} not found in {module_or_path!r}.")

    obj = getattr(module, attr_name)
    if isinstance(obj, Target) or callable(obj):
        return obj
    raise TypeError(f"{spec!r} resolved to {type(obj).__name__}, expected Target instance or factory.")
