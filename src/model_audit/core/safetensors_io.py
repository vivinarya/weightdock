from __future__ import annotations

import hashlib
import json
import mmap
import struct
from pathlib import Path
from typing import Iterator

import numpy as np
import torch

_DTYPE_MAP: dict[str, tuple[np.dtype, torch.dtype | None, int]] = {
    "BOOL": (np.dtype("?"), torch.bool, 1),
    "F32": (np.dtype("<f4"), torch.float32, 4),
    "F16": (np.dtype("<f2"), torch.float16, 2),
    "BF16": (np.dtype("<i2"), torch.bfloat16, 2),
    "F64": (np.dtype("<f8"), torch.float64, 8),
    "I64": (np.dtype("<i8"), torch.int64, 8),
    "I32": (np.dtype("<i4"), torch.int32, 4),
    "I16": (np.dtype("<i2"), torch.int16, 2),
    "I8": (np.dtype("<i1"), torch.int8, 1),
    "U8": (np.dtype("<u1"), torch.uint8, 1),
    "F8_E4M3": (np.dtype("<u1"), getattr(torch, "float8_e4m3fn", None), 1),
    "F8_E5M2": (np.dtype("<u1"), getattr(torch, "float8_e5m2", None), 1),
}

_TORCH_TO_ST: dict[torch.dtype, str] = {
    torch.bool: "BOOL",
    torch.float32: "F32",
    torch.float16: "F16",
    torch.bfloat16: "BF16",
    torch.float64: "F64",
    torch.int64: "I64",
    torch.int32: "I32",
    torch.int16: "I16",
    torch.int8: "I8",
    torch.uint8: "U8",
}
if hasattr(torch, "float8_e4m3fn"):
    _TORCH_TO_ST[torch.float8_e4m3fn] = "F8_E4M3"
if hasattr(torch, "float8_e5m2"):
    _TORCH_TO_ST[torch.float8_e5m2] = "F8_E5M2"

IGNORED_DIRS = {".cache", ".git"}


def is_ignored_repo_path(path: Path, root: Path) -> bool:
    """Returns True for cache/VCS metadata files that should not affect model scans or Merkle roots."""
    try:
        rel = path.relative_to(root)
    except ValueError:
        return False
    return any(part in IGNORED_DIRS for part in rel.parts)


class SafetensorsMmapReader:
    """Zero-copy memory-mapped reader for .safetensors files."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self._file = self.path.open("rb")
        self._mm = None
        try:
            self._mm = mmap.mmap(self._file.fileno(), 0, access=mmap.ACCESS_READ)
            if len(self._mm) < 8:
                raise ValueError(f"Invalid safetensors file (too small): {self.path}")
            header_len = struct.unpack("<Q", self._mm[:8])[0]
            if 8 + header_len > len(self._mm):
                raise ValueError(f"Corrupt safetensors header length in {self.path}")
            self._data_offset = 8 + header_len
            raw_header = json.loads(self._mm[8 : self._data_offset].decode("utf-8"))
            if not isinstance(raw_header, dict):
                raise ValueError(f"Safetensors header must be a JSON object: {self.path}")
            self.metadata: dict[str, str] = raw_header.pop("__metadata__", {})
            self.tensors: dict[str, dict] = raw_header
        except Exception:
            self.close()
            raise

    def keys(self) -> list[str]:
        return list(self.tensors.keys())

    def tensor_info(self, name: str) -> dict:
        return self.tensors[name]

    def get_tensor(self, name: str, as_float32: bool = False) -> torch.Tensor:
        info = self.tensors[name]
        dtype_key = info["dtype"]
        if dtype_key not in _DTYPE_MAP:
            raise ValueError(f"Unsupported safetensors dtype: {dtype_key}")
        np_dtype, torch_dtype, _ = _DTYPE_MAP[dtype_key]
        start, end = info["data_offsets"]
        buf = memoryview(self._mm)[self._data_offset + start : self._data_offset + end]
        arr = np.frombuffer(buf, dtype=np_dtype).copy()
        shape = tuple(info["shape"])
        if dtype_key == "BF16":
            t = torch.from_numpy(arr).view(torch.bfloat16).reshape(shape)
        elif dtype_key in ("F8_E4M3", "F8_E5M2") and torch_dtype is not None:
            t = torch.from_numpy(arr).view(torch_dtype).reshape(shape)
        else:
            t = torch.from_numpy(arr).reshape(shape)
            if torch_dtype is not None:
                t = t.to(torch_dtype)
        return t.float() if as_float32 else t

    def close(self) -> None:
        if hasattr(self, "_mm") and self._mm:
            self._mm.close()
            self._mm = None
        if hasattr(self, "_file") and self._file:
            self._file.close()
            self._file = None

    def __enter__(self) -> SafetensorsMmapReader:
        return self

    def __exit__(self, *args) -> None:
        self.close()


def save_safetensors(
    tensors: dict[str, torch.Tensor],
    path: str | Path,
    metadata: dict[str, str] | None = None,
) -> None:
    """Writes a dict of CPU tensors to a valid .safetensors file."""
    header: dict[str, object] = {}
    if metadata:
        header["__metadata__"] = metadata
    chunks: list[bytes] = []
    offset = 0
    for name, tensor in tensors.items():
        t = tensor.detach().cpu().contiguous()
        if t.dtype not in _TORCH_TO_ST:
            raise ValueError(f"Unsupported tensor dtype for safetensors: {t.dtype}")
        st_dtype = _TORCH_TO_ST[t.dtype]
        if t.dtype == torch.bfloat16:
            raw = t.view(torch.int16).numpy().tobytes()
        elif st_dtype in ("F8_E4M3", "F8_E5M2"):
            raw = t.view(torch.uint8).numpy().tobytes()
        else:
            raw = t.numpy().tobytes()
        end = offset + len(raw)
        header[name] = {
            "dtype": st_dtype,
            "shape": list(t.shape),
            "data_offsets": [offset, end],
        }
        chunks.append(raw)
        offset = end
    header_bytes = json.dumps(header, separators=(",", ":")).encode("utf-8")
    with Path(path).open("wb") as f:
        f.write(struct.pack("<Q", len(header_bytes)))
        f.write(header_bytes)
        for chunk in chunks:
            f.write(chunk)


def inspect_gguf_header(path: str | Path) -> dict[str, int | str]:
    """Reads GGUF magic, format version, tensor count, and metadata KV count."""
    p = Path(path)
    with p.open("rb") as f:
        magic = f.read(4)
        if magic != b"GGUF":
            raise ValueError(f"Not a valid GGUF file: {p}")
        header = f.read(20)
        if len(header) != 20:
            raise ValueError(f"Truncated GGUF header in {p}")
        version, tensor_count, kv_count = struct.unpack("<IQQ", header)
    return {
        "magic": "GGUF",
        "version": version,
        "tensor_count": tensor_count,
        "kv_count": kv_count,
    }


def iter_safetensors_files(model_dir: str | Path) -> Iterator[Path]:
    p = Path(model_dir)
    if p.is_file() and p.suffix == ".safetensors":
        yield p
        return
    for st_file in sorted(p.rglob("*.safetensors")):
        if not is_ignored_repo_path(st_file, p):
            yield st_file


def sha256_file(path: Path, chunk_size: int = 1 << 20) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        while chunk := f.read(chunk_size):
            h.update(chunk)
    return h.hexdigest()


def compute_merkle_root(model_dir: str | Path) -> str:
    """Computes a deterministic SHA-256 Merkle root over all non-cache files in a model directory."""
    root = Path(model_dir)
    if root.is_file():
        return sha256_file(root)
    files = sorted(
        p for p in root.rglob("*") if p.is_file() and not is_ignored_repo_path(p, root)
    )
    if not files:
        return hashlib.sha256(b"").hexdigest()
    leaves = [
        hashlib.sha256(
            f"{p.relative_to(root).as_posix()}:{sha256_file(p)}".encode("utf-8")
        ).digest()
        for p in files
    ]
    level = leaves
    while len(level) > 1:
        if len(level) % 2 == 1:
            level.append(level[-1])
        level = [
            hashlib.sha256(level[i] + level[i + 1]).digest()
            for i in range(0, len(level), 2)
        ]
    return level[0].hex()
