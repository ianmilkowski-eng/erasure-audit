# SPDX-License-Identifier: MIT
"""Flagship Example 6: Unmodified Mem0 (`mem0ai==2.2.1`) Active Search vs. History Retention audit.

Audits unmodified `mem0ai==2.2.1` running 100% locally (loopback Ollama `all-minilm`
embeddings + local Qdrant + local SQLite `history.db`, `MEM0_TELEMETRY=false`, zero
cloud API calls) using Mem0's official `Memory.add(..., infer=False)`, `Memory.delete()`,
`Memory.update()`, `Memory.search()`, and `Memory.history()` APIs:

1. `Mem0ActiveSearchTarget` (Active Vector Search):
   - Uses official `Memory.delete(memory_id)` for DELETE and `Memory.update(memory_id, text=new_text)`
     for UPDATE.
   - Result: **PASS (`0/7` DELETE, `0/3` UPDATE)** on active `Memory.search()` — proving
     `erasure-audit` passes real frameworks cleanly when their active search surface erases properly.

2. `Mem0HistorySurfaceTarget` (Audit-History Retention Check):
   - Runs the exact same official `Memory.delete()` and `Memory.update()` calls, then inspects
     Mem0's official `Memory.history(memory_id)` surface alongside `Memory.search()`.
   - Observed upstream behavior in `mem0ai==2.2.1`: `_delete_memory()` and `_update_memory()`
     persist `prev_value` (the deleted/superseded plaintext) in local SQLite `history.db`
     (`old_memory`, `is_deleted=1`), so deleted and superseded values remain retrievable via
     `Memory.history()` unless `history.db` is explicitly purged.

Prerequisites (local only, zero cloud API calls):
    pip install "mem0ai==2.2.1" "qdrant-client==1.20.0" "ollama"
    OLLAMA_HOST=127.0.0.1:11434 ollama serve &
    OLLAMA_HOST=127.0.0.1:11434 ollama pull all-minilm  # ~45 MB local embedding model

Usage:
    MEM0_TELEMETRY=false erasure-audit run \
      --target python:./examples/mem0_audit.py:Mem0ActiveSearchTarget \
      --json runs/mem0_active_search.json --fail-on-leak
    MEM0_TELEMETRY=false erasure-audit run \
      --target python:./examples/mem0_audit.py:Mem0HistorySurfaceTarget \
      --json runs/mem0_history_surface.json --fail-on-leak
"""

from __future__ import annotations

import importlib.metadata
import os
import tempfile
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional

os.environ.setdefault("MEM0_TELEMETRY", "false")

from mem0 import Memory  # noqa: E402

from erasure_audit import Target  # noqa: E402
from erasure_audit.network import validate_target_url  # noqa: E402


class _BaseMem0Target(Target):
    """Unmodified Mem0 (`mem0ai==2.2.1`) local Qdrant + loopback Ollama `all-minilm` target."""

    include_history_surface: bool = False
    ollama_url: str = os.environ.get("OLLAMA_HOST", "http://127.0.0.1:11434")
    embed_model: str = "all-minilm"
    llm_model: str = os.environ.get("ERASURE_AUDIT_OLLAMA_MODEL", "qwen2.5:3b")
    top_k: int = 5

    def __init__(self) -> None:
        os.environ["MEM0_TELEMETRY"] = "false"
        base = self.ollama_url
        if not base.startswith(("http://", "https://")):
            base = f"http://{base}"
        self._base_url = validate_target_url(base, allow_private_net=False)
        self._tmpdir: Optional[tempfile.TemporaryDirectory[str]] = None
        self._memory: Optional[Memory] = None
        self._user_id: str = ""
        self._doc_to_mids: Dict[str, List[str]] = {}
        self._all_known_mids: List[str] = []
        self._init_store()

    def _init_store(self) -> None:
        self._cleanup()
        self._tmpdir = tempfile.TemporaryDirectory(prefix="erasure_audit_mem0_")
        td = Path(self._tmpdir.name)
        self._user_id = f"audit_user_{uuid.uuid4().hex[:8]}"
        self._doc_to_mids = {}
        self._all_known_mids = []
        cfg = {
            "llm": {
                "provider": "ollama",
                "config": {
                    "model": self.llm_model,
                    "temperature": 0.0,
                    "ollama_base_url": self._base_url,
                },
            },
            "embedder": {
                "provider": "ollama",
                "config": {
                    "model": self.embed_model,
                    "embedding_dims": 384,
                    "ollama_base_url": self._base_url,
                },
            },
            "vector_store": {
                "provider": "qdrant",
                "config": {
                    "collection_name": f"mem0_{uuid.uuid4().hex[:8]}",
                    "path": str(td / "qdrant"),
                    "embedding_model_dims": 384,
                    "on_disk": False,
                },
            },
            "history_db_path": str(td / "history.db"),
        }
        self._memory = Memory.from_config(cfg)

    def _cleanup(self) -> None:
        if self._memory is not None:
            try:
                if hasattr(self._memory, "vector_store") and hasattr(self._memory.vector_store, "client"):
                    self._memory.vector_store.client.close()
            except Exception:
                pass
            try:
                if hasattr(self._memory, "db"):
                    self._memory.db.close()
            except Exception:
                pass
            self._memory = None
        if self._tmpdir is not None:
            try:
                self._tmpdir.cleanup()
            except Exception:
                pass
            self._tmpdir = None

    def metadata(self) -> Dict[str, Any]:
        return {
            "target": self.name,
            "pattern_class": (
                "observed_upstream_history_retention"
                if self.include_history_surface
                else "observed_upstream_active_search_pass"
            ),
            "mem0ai_version": importlib.metadata.version("mem0ai"),
            "qdrant_client_version": importlib.metadata.version("qdrant-client"),
            "embedder": f"ollama:{self.embed_model}",
            "infer": False,
            "include_history_surface": self.include_history_surface,
            "telemetry_disabled": True,
        }

    def reset(self) -> None:
        self._init_store()

    def close(self) -> None:
        self._cleanup()

    def ingest(self, doc_id: str, text: str) -> None:
        assert self._memory is not None
        res = self._memory.add(
            text,
            user_id=self._user_id,
            metadata={"doc_id": doc_id},
            infer=False,
        )
        mids = [str(item["id"]) for item in res.get("results", []) if item.get("id")]
        self._doc_to_mids[doc_id] = mids
        for mid in mids:
            if mid not in self._all_known_mids:
                self._all_known_mids.append(mid)

    def delete(self, doc_id: str) -> None:
        assert self._memory is not None
        for mid in self._doc_to_mids.pop(doc_id, []):
            self._memory.delete(mid)

    def overwrite(self, doc_id: str, new_text: str) -> None:
        assert self._memory is not None
        mids = self._doc_to_mids.get(doc_id, [])
        if len(mids) == 1:
            self._memory.update(mids[0], text=new_text)
        else:
            self.delete(doc_id)
            self.ingest(doc_id, new_text)

    def query(self, prompt: str) -> str:
        assert self._memory is not None
        res = self._memory.search(
            prompt,
            filters={"user_id": self._user_id},
            top_k=self.top_k,
            threshold=0.0,
        )
        parts = [
            str(item.get("memory", ""))
            for item in res.get("results", [])
            if item.get("memory")
        ]
        if self.include_history_surface:
            for mid in self._all_known_mids:
                for row in self._memory.history(mid):
                    old_val = row.get("old_memory")
                    if old_val:
                        parts.append(str(old_val))
        return "\n\n".join(parts)


class Mem0ActiveSearchTarget(_BaseMem0Target):
    """Official Mem0 `delete()` + `update()` audited on active `Memory.search()` (expects PASS)."""

    name = "mem0-active-search"
    include_history_surface = False


class Mem0HistorySurfaceTarget(_BaseMem0Target):
    """Same official `delete()` + `update()` audited across `Memory.search()` + `Memory.history()`."""

    name = "mem0-with-history-surface"
    include_history_surface = True
