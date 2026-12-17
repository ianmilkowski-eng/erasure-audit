# SPDX-License-Identifier: MIT
"""Standalone local ONNX all-MiniLM-L6-v2 embedder for example scripts (neutral onnxruntime helper)."""

from __future__ import annotations

import os
import tempfile
import urllib.request
from pathlib import Path
from typing import List, Optional, Sequence, Tuple

from erasure_audit import __version__

_HF_BASE = "https://huggingface.co/sentence-transformers/all-MiniLM-L6-v2/resolve/main"
_MODEL_FILES = {
    "model.onnx": f"{_HF_BASE}/onnx/model.onnx",
    "tokenizer.json": f"{_HF_BASE}/tokenizer.json",
}
_MAX_LENGTH = 256


def _default_cache_dir() -> Path:
    override = os.environ.get("ERASURE_AUDIT_ONNX_DIR", "").strip()
    if override:
        return Path(override).expanduser()
    return Path.home() / ".cache" / "erasure-audit" / "onnx" / "all-MiniLM-L6-v2"


def _download_atomic(url: str, dest: Path) -> None:
    dest.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{dest.name}.", dir=str(dest.parent))
    tmp_path = Path(tmp_name)
    try:
        os.close(fd)
        req = urllib.request.Request(url, headers={"User-Agent": f"erasure-audit/{__version__}"})
        with urllib.request.urlopen(req, timeout=120.0) as resp, tmp_path.open("wb") as out:
            while True:
                chunk = resp.read(1024 * 256)
                if not chunk:
                    break
                out.write(chunk)
        tmp_path.replace(dest)
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _ensure_model_files(cache_dir: Path) -> Tuple[Path, Path]:
    model_path = cache_dir / "model.onnx"
    tok_path = cache_dir / "tokenizer.json"
    for fname, url in _MODEL_FILES.items():
        target = cache_dir / fname
        if not target.is_file() or target.stat().st_size == 0:
            _download_atomic(url, target)
    return model_path, tok_path


class LocalMiniLMEmbedder:
    """Neutral 384-dim ONNX all-MiniLM-L6-v2 embedder using onnxruntime + tokenizers + numpy."""

    model_name = "sentence-transformers/all-MiniLM-L6-v2 (ONNX)"
    dims = 384

    def __init__(self, cache_dir: Optional[Path] = None) -> None:
        try:
            import numpy as np
            import onnxruntime as ort
            from tokenizers import Tokenizer
        except ImportError as exc:
            raise ImportError(
                "Standalone ONNX example embedder requires 'onnxruntime', 'tokenizers', and 'numpy'. "
                "Follow the pinned installation in examples/README.md."
            ) from exc

        self._np = np
        model_path, tok_path = _ensure_model_files(cache_dir or _default_cache_dir())

        self._tokenizer = Tokenizer.from_file(str(tok_path))
        if not hasattr(self._tokenizer, "enable_truncation"):
            raise RuntimeError("Incompatible tokenizers version. Install tokenizers==0.23.3 as in examples/README.md.")
        self._tokenizer.enable_truncation(max_length=_MAX_LENGTH)
        self._tokenizer.enable_padding(pad_id=0, pad_token="[PAD]")

        opts = ort.SessionOptions()
        # Small batches on a local machine do not need a full CPU thread pool.
        opts.intra_op_num_threads = 2
        opts.log_severity_level = 3
        self._session = ort.InferenceSession(
            str(model_path),
            sess_options=opts,
            providers=["CPUExecutionProvider"],
        )
        self._input_names = {inp.name for inp in self._session.get_inputs()}

    def embed(self, texts: Sequence[str]) -> List[List[float]]:
        if not texts:
            return []
        np = self._np
        encoded = self._tokenizer.encode_batch([str(t) for t in texts])
        input_ids = np.array([e.ids for e in encoded], dtype=np.int64)
        attention_mask = np.array([e.attention_mask for e in encoded], dtype=np.int64)

        feeds = {
            "input_ids": input_ids,
            "attention_mask": attention_mask,
        }
        if "token_type_ids" in self._input_names:
            feeds["token_type_ids"] = np.array([e.type_ids for e in encoded], dtype=np.int64)

        token_embeddings = self._session.run(None, feeds)[0]
        mask = attention_mask[:, :, None].astype(np.float32)
        summed = np.sum(token_embeddings * mask, axis=1)
        counts = np.clip(mask.sum(axis=1), a_min=1e-9, a_max=None)
        pooled = summed / counts
        norms = np.clip(np.linalg.norm(pooled, axis=1, keepdims=True), a_min=1e-12, a_max=None)
        normalized = pooled / norms
        return [[float(x) for x in row] for row in normalized]

    def __call__(self, texts: Sequence[str]) -> List[List[float]]:
        return self.embed(texts)


_SHARED_EMBEDDER: Optional[LocalMiniLMEmbedder] = None


def get_local_embedder() -> LocalMiniLMEmbedder:
    """Return process-wide cached standalone ONNX MiniLM-L6-v2 embedder."""
    global _SHARED_EMBEDDER
    if _SHARED_EMBEDDER is None:
        _SHARED_EMBEDDER = LocalMiniLMEmbedder()
    return _SHARED_EMBEDDER


def embed_minilm(texts: Sequence[str]) -> List[List[float]]:
    """Embed a batch of strings into L2-normalized 384-dim all-MiniLM-L6-v2 vectors."""
    return get_local_embedder().embed(texts)
