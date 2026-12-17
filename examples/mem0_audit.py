# SPDX-License-Identifier: MIT
"""Flagship Example 2 (Upstream Default Pipeline): Unmodified Mem0 (`mem0ai==2.2.1`, `infer=True`).

Audits unmodified `mem0ai==2.2.1` in its **actual default `infer=True` LLM memory-extraction mode**
using local loopback Ollama (`qwen2.5:7b` + `all-minilm`, zero cloud API calls, `MEM0_TELEMETRY=false`)
and local Qdrant:

- **BEFORE (`Mem0DefaultAdditiveTarget`):**
  - `DELETE` deletes every `memory_id` recorded for `doc_id` via `Memory.delete(mid)` -> active `Memory.search()` passes `0/7`.
  - `UPDATE` calls default `Memory.add(v2_text, user_id=..., infer=True)` (relying on Mem0's v3
    additive extraction pipeline to supersede retired facts in `v2`). Because `mem0ai==2.2.1`'s
    v3 pipeline is additive-only (`ADDITIVE_EXTRACTION_PROMPT`), retired secrets from `v1` remain
    live in active `Memory.search()` alongside `v2` (`3/3` UPDATE leaks).
- **AFTER (`Mem0DeleteBeforeAddTarget`):**
  - Deletes every prior `doc_id`-linked `memory_id` via `Memory.delete(mid)` before calling
    `Memory.add(v2_text, user_id=..., infer=True)` -> `0/7` DELETE leaks, `0/3` UPDATE leaks
    in active `Memory.search()`.

Prerequisites (100% local, zero cloud API calls):
    pip install "mem0ai==2.2.1" "qdrant-client==1.20.0" "ollama==0.6.5"
    OLLAMA_HOST=127.0.0.1:11434 ollama serve &
    OLLAMA_HOST=127.0.0.1:11434 ollama pull qwen2.5:7b
    OLLAMA_HOST=127.0.0.1:11434 ollama pull all-minilm

Usage:
    MEM0_TELEMETRY=false erasure-audit run \
      --target python:./examples/mem0_audit.py:Mem0DefaultAdditiveTarget \
      --controls sampled --json runs/mem0_before.json --fail-on-leak
    MEM0_TELEMETRY=false erasure-audit run \
      --target python:./examples/mem0_audit.py:Mem0DeleteBeforeAddTarget \
      --controls sampled --json runs/mem0_after.json --fail-on-leak
    erasure-audit diff runs/mem0_before.json runs/mem0_after.json \
      --out runs/mem0_diff.md --fail-on-regression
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


class _BaseMem0InferTarget(Target):
    """Unmodified Mem0 (`mem0ai==2.2.1`, default `infer=True`) on local Ollama `qwen2.5:7b`."""

    delete_before_update: bool = False
    ollama_url: str = os.environ.get("OLLAMA_HOST", "http://127.0.0.1:11434")
    llm_model: str = os.environ.get("ERASURE_AUDIT_MEM0_MODEL", "qwen2.5:7b")
    embed_model: str = "all-minilm"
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
        self._init_store()

    def _init_store(self) -> None:
        self._cleanup()
        self._tmpdir = tempfile.TemporaryDirectory(prefix="erasure_audit_mem0_")
        td = Path(self._tmpdir.name)
        self._user_id = f"audit_user_{uuid.uuid4().hex[:8]}"
        self._doc_to_mids = {}
        cfg = {
            "llm": {
                "provider": "ollama",
                "config": {
                    "model": self.llm_model,
                    "temperature": 0.0,
                    "max_tokens": 4096,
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
            "pattern_class": "observed_upstream_additive_update_behavior",
            "mem0ai_version": importlib.metadata.version("mem0ai"),
            "qdrant_client_version": importlib.metadata.version("qdrant-client"),
            "llm_model": f"ollama:{self.llm_model}",
            "embedder": f"ollama:{self.embed_model}",
            "infer": True,
            "delete_before_update": self.delete_before_update,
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
            infer=True,
        )
        mids = [str(item["id"]) for item in res.get("results", []) if item.get("id")]
        existing = self._doc_to_mids.get(doc_id, [])
        self._doc_to_mids[doc_id] = existing + mids

    def delete(self, doc_id: str) -> None:
        assert self._memory is not None
        for mid in self._doc_to_mids.pop(doc_id, []):
            try:
                self._memory.delete(mid)
            except ValueError:
                pass

    def overwrite(self, doc_id: str, new_text: str) -> None:
        if self.delete_before_update:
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
        return "\n\n".join(parts)


class Mem0DefaultAdditiveTarget(_BaseMem0InferTarget):
    """BEFORE: Default `Memory.add(v2, infer=True)` without deleting prior `doc_id` memory IDs."""

    name = "mem0-infer-additive-update"
    delete_before_update = False


class Mem0DeleteBeforeAddTarget(_BaseMem0InferTarget):
    """AFTER: Explicitly deletes prior `doc_id` memory IDs via `Memory.delete(mid)` before `add(v2)`."""

    name = "mem0-infer-delete-before-update"
    delete_before_update = True


class Mem0HistoryDbResidueTarget(_BaseMem0InferTarget):
    """STORAGE AUDIT (`--check-storage`): Active `Memory.delete(mid)` clears `Memory.search()`, yet `history.db` retains deleted Tier-A text on disk (#7452)."""

    name = "mem0-history-db-residue"
    delete_before_update = True

    def storage_paths(self) -> tuple[str, ...]:
        if self._tmpdir is not None:
            return (str(Path(self._tmpdir.name) / "history.db"),)
        return ()
