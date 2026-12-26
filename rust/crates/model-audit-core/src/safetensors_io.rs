//! Zero-copy memory-mapped `.safetensors` reader, GGUF header inspection, and Merkle hashing.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::str::FromStr;

use memmap2::{Mmap, MmapOptions};
use serde_json::Value;
use sha2::{Digest, Sha256};
use walkdir::WalkDir;

use crate::error::AuditError;

/// Directory names excluded from scans, size calculations, and Merkle roots.
pub const IGNORED_DIRS: &[&str] = &[".cache", ".git"];

/// Supported `.safetensors` element data types.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DType {
    /// Boolean (1 byte).
    Bool,
    /// IEEE 754 float32 (4 bytes).
    F32,
    /// IEEE 754 float16 (2 bytes).
    F16,
    /// Brain float16 (2 bytes).
    Bf16,
    /// IEEE 754 float64 (8 bytes).
    F64,
    /// Signed 64-bit integer (8 bytes).
    I64,
    /// Signed 32-bit integer (4 bytes).
    I32,
    /// Signed 16-bit integer (2 bytes).
    I16,
    /// Signed 8-bit integer (1 byte).
    I8,
    /// Unsigned 8-bit integer (1 byte).
    U8,
    /// FP8 E4M3 (1 byte).
    F8E4m3,
    /// FP8 E5M2 (1 byte).
    F8E5m2,
}

impl DType {
    /// Canonical `.safetensors` dtype string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Bool => "BOOL",
            Self::F32 => "F32",
            Self::F16 => "F16",
            Self::Bf16 => "BF16",
            Self::F64 => "F64",
            Self::I64 => "I64",
            Self::I32 => "I32",
            Self::I16 => "I16",
            Self::I8 => "I8",
            Self::U8 => "U8",
            Self::F8E4m3 => "F8_E4M3",
            Self::F8E5m2 => "F8_E5M2",
        }
    }

    /// Size of a single element in bytes.
    #[must_use]
    pub const fn byte_size(self) -> usize {
        match self {
            Self::Bool | Self::I8 | Self::U8 | Self::F8E4m3 | Self::F8E5m2 => 1,
            Self::F16 | Self::Bf16 | Self::I16 => 2,
            Self::F32 | Self::I32 => 4,
            Self::F64 | Self::I64 => 8,
        }
    }

    /// Returns `true` if [`SafetensorsReader::read_tensor_f32`] can convert this dtype to `f32`.
    #[must_use]
    pub const fn supports_f32_decode(self) -> bool {
        matches!(self, Self::F32 | Self::F16 | Self::Bf16)
    }
}

impl FromStr for DType {
    type Err = AuditError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "BOOL" => Ok(Self::Bool),
            "F32" => Ok(Self::F32),
            "F16" => Ok(Self::F16),
            "BF16" => Ok(Self::Bf16),
            "F64" => Ok(Self::F64),
            "I64" => Ok(Self::I64),
            "I32" => Ok(Self::I32),
            "I16" => Ok(Self::I16),
            "I8" => Ok(Self::I8),
            "U8" => Ok(Self::U8),
            "F8_E4M3" => Ok(Self::F8E4m3),
            "F8_E5M2" => Ok(Self::F8E5m2),
            other => Err(AuditError::Safetensors(format!(
                "unsupported safetensors dtype: {other}"
            ))),
        }
    }
}

/// Parsed tensor metadata from a `.safetensors` header.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TensorInfo {
    /// Element data type.
    pub dtype: DType,
    /// Tensor dimensions.
    pub shape: Vec<usize>,
    /// Start and end byte offsets relative to the tensor data section.
    pub data_offsets: [usize; 2],
}

/// Zero-copy memory-mapped reader for `.safetensors` files.
pub struct SafetensorsReader {
    path: PathBuf,
    mmap: Mmap,
    data_offset: usize,
    metadata: BTreeMap<String, String>,
    tensors: BTreeMap<String, TensorInfo>,
}

impl SafetensorsReader {
    /// Opens and validates a `.safetensors` file using a read-only memory map.
    ///
    /// # Errors
    ///
    /// Returns [`AuditError::Io`] if opening or mapping fails, or
    /// [`AuditError::Safetensors`] if the header or tensor bounds are corrupt.
    pub fn open(path: &Path) -> Result<Self, AuditError> {
        let file = File::open(path).map_err(|e| AuditError::io(path, e))?;
        let file_len = file
            .metadata()
            .map_err(|e| AuditError::io(path, e))?
            .len();
        if file_len < 8 {
            return Err(AuditError::Safetensors(format!(
                "file too small ({file_len} bytes): {}",
                path.display()
            )));
        }

        // SAFETY: We open the file read-only and never mutate it through this mapping.
        // Callers reading tensor bytes handle arbitrary bit patterns cleanly (no transmuting
        // unvalidated bytes into types with validity invariants).
        let mmap = unsafe { MmapOptions::new().map(&file) }.map_err(|e| AuditError::io(path, e))?;

        let header_len_u64 = u64::from_le_bytes([
            mmap[0], mmap[1], mmap[2], mmap[3], mmap[4], mmap[5], mmap[6], mmap[7],
        ]);
        let header_len = usize::try_from(header_len_u64).map_err(|_| {
            AuditError::Safetensors(format!("header length overflows usize: {}", path.display()))
        })?;
        let data_offset = 8usize.checked_add(header_len).ok_or_else(|| {
            AuditError::Safetensors(format!("header length overflow: {}", path.display()))
        })?;
        if data_offset > mmap.len() {
            return Err(AuditError::Safetensors(format!(
                "corrupt header length ({header_len}) exceeds file size ({}): {}",
                mmap.len(),
                path.display()
            )));
        }

        let header_str = std::str::from_utf8(&mmap[8..data_offset]).map_err(|e| {
            AuditError::Safetensors(format!("header is not valid UTF-8 in {}: {e}", path.display()))
        })?;
        let raw_header: Value = serde_json::from_str(header_str).map_err(|e| {
            AuditError::Safetensors(format!("header JSON parse error in {}: {e}", path.display()))
        })?;
        let Value::Object(map) = raw_header else {
            return Err(AuditError::Safetensors(format!(
                "header must be a JSON object: {}",
                path.display()
            )));
        };

        let data_len = mmap.len() - data_offset;
        let mut metadata = BTreeMap::new();
        let mut tensors = BTreeMap::new();

        for (key, value) in map {
            if key == "__metadata__" {
                if let Value::Object(meta_obj) = value {
                    for (mk, mv) in meta_obj {
                        if let Value::String(ms) = mv {
                            metadata.insert(mk, ms);
                        }
                    }
                }
                continue;
            }
            let info = parse_tensor_entry(&key, &value, data_len, path)?;
            tensors.insert(key, info);
        }

        Ok(Self {
            path: path.to_path_buf(),
            mmap,
            data_offset,
            metadata,
            tensors,
        })
    }

    /// Path of the opened `.safetensors` file.
    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Optional `__metadata__` string map from the header.
    #[must_use]
    pub fn metadata(&self) -> &BTreeMap<String, String> {
        &self.metadata
    }

    /// Sorted iterator over tensor names in the file.
    pub fn keys(&self) -> impl Iterator<Item = &str> {
        self.tensors.keys().map(String::as_str)
    }

    /// Looks up parsed metadata for a tensor by name.
    #[must_use]
    pub fn tensor_info(&self, name: &str) -> Option<&TensorInfo> {
        self.tensors.get(name)
    }

    /// Returns the raw zero-copy byte slice for a tensor.
    ///
    /// # Errors
    ///
    /// Returns [`AuditError::Safetensors`] if the tensor does not exist or its slice is out of bounds.
    pub fn raw_slice(&self, name: &str) -> Result<&[u8], AuditError> {
        let info = self.tensors.get(name).ok_or_else(|| {
            AuditError::Safetensors(format!("tensor '{name}' not found in {}", self.path.display()))
        })?;
        let start = self
            .data_offset
            .checked_add(info.data_offsets[0])
            .ok_or_else(|| AuditError::Safetensors("tensor start offset overflow".to_owned()))?;
        let end = self
            .data_offset
            .checked_add(info.data_offsets[1])
            .ok_or_else(|| AuditError::Safetensors("tensor end offset overflow".to_owned()))?;
        self.mmap.get(start..end).ok_or_else(|| {
            AuditError::Safetensors(format!(
                "tensor '{name}' slice out of bounds in {}",
                self.path.display()
            ))
        })
    }

    /// Decodes a tensor slice (`F32`, `F16`, or `BF16`) into a contiguous `Vec<f32>`.
    ///
    /// # Errors
    ///
    /// Returns [`AuditError::Safetensors`] if the tensor is missing, truncated, or uses an
    /// unsupported dtype for float32 conversion.
    pub fn read_tensor_f32(&self, name: &str) -> Result<Vec<f32>, AuditError> {
        let info = self.tensors.get(name).ok_or_else(|| {
            AuditError::Safetensors(format!("tensor '{name}' not found in {}", self.path.display()))
        })?;
        let bytes = self.raw_slice(name)?;
        match info.dtype {
            DType::F32 => {
                if bytes.len() % 4 != 0 {
                    return Err(AuditError::Safetensors(format!(
                        "tensor '{name}' F32 byte length {} not divisible by 4",
                        bytes.len()
                    )));
                }
                let mut out = Vec::with_capacity(bytes.len() / 4);
                for chunk in bytes.chunks_exact(4) {
                    out.push(f32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]));
                }
                Ok(out)
            }
            DType::F16 => {
                if bytes.len() % 2 != 0 {
                    return Err(AuditError::Safetensors(format!(
                        "tensor '{name}' F16 byte length {} not divisible by 2",
                        bytes.len()
                    )));
                }
                let mut out = Vec::with_capacity(bytes.len() / 2);
                for chunk in bytes.chunks_exact(2) {
                    out.push(f16_to_f32(u16::from_le_bytes([chunk[0], chunk[1]])));
                }
                Ok(out)
            }
            DType::Bf16 => {
                if bytes.len() % 2 != 0 {
                    return Err(AuditError::Safetensors(format!(
                        "tensor '{name}' BF16 byte length {} not divisible by 2",
                        bytes.len()
                    )));
                }
                let mut out = Vec::with_capacity(bytes.len() / 2);
                for chunk in bytes.chunks_exact(2) {
                    out.push(bf16_to_f32(u16::from_le_bytes([chunk[0], chunk[1]])));
                }
                Ok(out)
            }
            other => Err(AuditError::Safetensors(format!(
                "cannot decode tensor '{name}' of dtype {} to f32",
                other.as_str()
            ))),
        }
    }
}

fn parse_tensor_entry(
    key: &str,
    value: &Value,
    data_len: usize,
    path: &Path,
) -> Result<TensorInfo, AuditError> {
    let obj = value.as_object().ok_or_else(|| {
        AuditError::Safetensors(format!(
            "tensor entry '{key}' is not an object in {}",
            path.display()
        ))
    })?;

    let dtype_str = obj
        .get("dtype")
        .and_then(Value::as_str)
        .ok_or_else(|| AuditError::Safetensors(format!("tensor '{key}' missing string dtype")))?;
    let dtype = DType::from_str(dtype_str)?;

    let shape_val = obj
        .get("shape")
        .and_then(Value::as_array)
        .ok_or_else(|| AuditError::Safetensors(format!("tensor '{key}' missing shape array")))?;
    let mut shape = Vec::with_capacity(shape_val.len());
    let mut elem_count: usize = 1;
    for dim in shape_val {
        let d_u64 = dim.as_u64().ok_or_else(|| {
            AuditError::Safetensors(format!("tensor '{key}' has non-integer shape dimension"))
        })?;
        let d = usize::try_from(d_u64).map_err(|_| {
            AuditError::Safetensors(format!("tensor '{key}' shape dimension overflows usize"))
        })?;
        elem_count = elem_count
            .checked_mul(d)
            .ok_or_else(|| AuditError::Safetensors(format!("tensor '{key}' element count overflow")))?;
        shape.push(d);
    }

    let offsets_arr = obj
        .get("data_offsets")
        .and_then(Value::as_array)
        .filter(|a| a.len() == 2)
        .ok_or_else(|| {
            AuditError::Safetensors(format!("tensor '{key}' missing 2-element data_offsets"))
        })?;
    let start_u64 = offsets_arr[0].as_u64().ok_or_else(|| {
        AuditError::Safetensors(format!("tensor '{key}' invalid start offset"))
    })?;
    let end_u64 = offsets_arr[1]
        .as_u64()
        .ok_or_else(|| AuditError::Safetensors(format!("tensor '{key}' invalid end offset")))?;
    let start = usize::try_from(start_u64)
        .map_err(|_| AuditError::Safetensors(format!("tensor '{key}' start offset overflow")))?;
    let end = usize::try_from(end_u64)
        .map_err(|_| AuditError::Safetensors(format!("tensor '{key}' end offset overflow")))?;

    if end < start || end > data_len {
        return Err(AuditError::Safetensors(format!(
            "tensor '{key}' offsets [{start}, {end}] out of bounds for data length {data_len}"
        )));
    }

    let expected_bytes = elem_count
        .checked_mul(dtype.byte_size())
        .ok_or_else(|| AuditError::Safetensors(format!("tensor '{key}' byte size overflow")))?;
    if end - start != expected_bytes {
        return Err(AuditError::Safetensors(format!(
            "tensor '{key}' byte length {} does not match expected {expected_bytes}",
            end - start
        )));
    }

    Ok(TensorInfo {
        dtype,
        shape,
        data_offsets: [start, end],
    })
}

/// Converts a raw IEEE 754 `bf16` bit pattern to `f32`.
#[inline]
#[must_use]
pub fn bf16_to_f32(bits: u16) -> f32 {
    f32::from_bits(u32::from(bits) << 16)
}

/// Converts a raw IEEE 754 binary16 (`f16`) bit pattern to `f32`.
#[inline]
#[must_use]
pub fn f16_to_f32(bits: u16) -> f32 {
    let sign = u32::from(bits & 0x8000) << 16;
    let exp = (bits >> 10) & 0x001F;
    let mant = bits & 0x03FF;

    let f_bits = if exp == 0 {
        if mant == 0 {
            sign
        } else {
            // Subnormal binary16 -> normalize for float32.
            let mut m = u32::from(mant);
            let mut e: i32 = 127 - 15 + 1;
            while (m & 0x0400) == 0 {
                m <<= 1;
                e -= 1;
            }
            m &= 0x03FF;
            sign | ((e as u32) << 23) | (m << 13)
        }
    } else if exp == 0x001F {
        // Infinity or NaN.
        sign | 0x7F80_0000 | (u32::from(mant) << 13)
    } else {
        // Normal binary16.
        let e = u32::from(exp) + (127 - 15);
        sign | (e << 23) | (u32::from(mant) << 13)
    };
    f32::from_bits(f_bits)
}

/// Parsed GGUF file header summary.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GgufHeader {
    /// Magic string (`"GGUF"`).
    pub magic: String,
    /// GGUF format version.
    pub version: u32,
    /// Number of tensors declared in the header.
    pub tensor_count: u64,
    /// Number of metadata KV pairs declared in the header.
    pub kv_count: u64,
}

/// Reads and validates a GGUF file header (magic, version, tensor count, KV count).
///
/// # Errors
///
/// Returns [`AuditError::Io`] if the file cannot be read, or [`AuditError::Gguf`]
/// if the magic bytes are wrong or the header is truncated.
pub fn inspect_gguf_header(path: &Path) -> Result<GgufHeader, AuditError> {
    let mut file = File::open(path).map_err(|e| AuditError::io(path, e))?;
    let mut magic = [0u8; 4];
    file.read_exact(&mut magic).map_err(|_| {
        AuditError::Gguf(format!("not a valid GGUF file (too short): {}", path.display()))
    })?;
    if &magic != b"GGUF" {
        return Err(AuditError::Gguf(format!(
            "not a valid GGUF file: {}",
            path.display()
        )));
    }
    let mut rest = [0u8; 20];
    file.read_exact(&mut rest)
        .map_err(|_| AuditError::Gguf(format!("truncated GGUF header in {}", path.display())))?;
    let version = u32::from_le_bytes([rest[0], rest[1], rest[2], rest[3]]);
    let tensor_count = u64::from_le_bytes([
        rest[4], rest[5], rest[6], rest[7], rest[8], rest[9], rest[10], rest[11],
    ]);
    let kv_count = u64::from_le_bytes([
        rest[12], rest[13], rest[14], rest[15], rest[16], rest[17], rest[18], rest[19],
    ]);
    Ok(GgufHeader {
        magic: "GGUF".to_owned(),
        version,
        tensor_count,
        kv_count,
    })
}

/// Returns `true` if `path` sits inside an ignored directory (`.cache` or `.git`) relative to `root`.
#[must_use]
pub fn is_ignored_repo_path(path: &Path, root: &Path) -> bool {
    let Ok(rel) = path.strip_prefix(root) else {
        return false;
    };
    rel.components().any(|c| match c {
        Component::Normal(name) => name
            .to_str()
            .is_some_and(|s| IGNORED_DIRS.contains(&s)),
        _ => false,
    })
}

/// Collects all non-ignored files under `root` (or `[root]` if it is a file), sorted by POSIX relative path.
pub(crate) fn collect_model_files(root: &Path) -> Result<Vec<PathBuf>, AuditError> {
    if root.is_file() {
        return Ok(vec![root.to_path_buf()]);
    }
    let mut files = Vec::new();
    for entry in WalkDir::new(root) {
        let entry = entry?;
        if entry.file_type().is_file() && !is_ignored_repo_path(entry.path(), root) {
            files.push(entry.into_path());
        }
    }
    files.sort_by(|a, b| relative_posix(a, root).cmp(&relative_posix(b, root)));
    Ok(files)
}

pub(crate) fn relative_posix(path: &Path, root: &Path) -> String {
    let rel = path.strip_prefix(root).unwrap_or(path);
    rel.components()
        .filter_map(|c| match c {
            Component::Normal(s) => Some(s.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("/")
}

/// Returns all non-ignored `.safetensors` files under `model_dir`, sorted by POSIX relative path.
#[must_use]
pub fn iter_safetensors_files(model_dir: &Path) -> Vec<PathBuf> {
    if model_dir.is_file() {
        return if model_dir
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| e.eq_ignore_ascii_case("safetensors"))
        {
            vec![model_dir.to_path_buf()]
        } else {
            Vec::new()
        };
    }
    let Ok(files) = collect_model_files(model_dir) else {
        return Vec::new();
    };
    files
        .into_iter()
        .filter(|p| {
            p.extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("safetensors"))
        })
        .collect()
}

/// Streams a file through SHA-256 and returns its lowercase hex digest.
///
/// # Errors
///
/// Returns [`AuditError::Io`] if the file cannot be opened or read.
pub fn sha256_file(path: &Path) -> Result<String, AuditError> {
    let mut file = File::open(path).map_err(|e| AuditError::io(path, e))?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let read = file.read(&mut buf).map_err(|e| AuditError::io(path, e))?;
        if read == 0 {
            break;
        }
        hasher.update(&buf[..read]);
    }
    Ok(hex::encode(hasher.finalize()))
}

/// Computes the deterministic SHA-256 Merkle root over all non-ignored files in `model_dir`.
///
/// Matches Python's `path:sha256` leaf encoding with POSIX forward-slash relative paths
/// and odd-leaf duplication at each tree level.
///
/// # Errors
///
/// Returns [`AuditError::Io`] or [`AuditError::WalkDir`] if any file cannot be walked or read.
pub fn compute_merkle_root(model_dir: &Path) -> Result<String, AuditError> {
    if model_dir.is_file() {
        return sha256_file(model_dir);
    }
    let files = collect_model_files(model_dir)?;
    if files.is_empty() {
        return Ok(hex::encode(Sha256::digest(b"")));
    }

    let mut level: Vec<[u8; 32]> = Vec::with_capacity(files.len());
    for file in &files {
        let rel = relative_posix(file, model_dir);
        let file_hash = sha256_file(file)?;
        let mut hasher = Sha256::new();
        hasher.update(rel.as_bytes());
        hasher.update(b":");
        hasher.update(file_hash.as_bytes());
        level.push(hasher.finalize().into());
    }

    while level.len() > 1 {
        if level.len() % 2 == 1 {
            if let Some(&last) = level.last() {
                level.push(last);
            }
        }
        let mut next = Vec::with_capacity(level.len() / 2);
        for pair in level.chunks_exact(2) {
            let mut hasher = Sha256::new();
            hasher.update(pair[0]);
            hasher.update(pair[1]);
            next.push(hasher.finalize().into());
        }
        level = next;
    }

    Ok(hex::encode(level[0]))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::fs;
    use std::io::Write;
    use std::time::{SystemTime, UNIX_EPOCH};

    pub(crate) fn temp_dir(prefix: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock before epoch")
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("{prefix}_{}_{nanos}", std::process::id()));
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    pub(crate) fn write_safetensors_f32(path: &Path, tensors: &[(&str, &[usize], &[f32])]) {
        let mut header = serde_json::Map::new();
        let mut data = Vec::new();
        for (name, shape, values) in tensors {
            let start = data.len();
            for &v in *values {
                data.extend_from_slice(&v.to_le_bytes());
            }
            let end = data.len();
            let entry = serde_json::json!({
                "dtype": "F32",
                "shape": shape,
                "data_offsets": [start, end],
            });
            header.insert((*name).to_owned(), entry);
        }
        let header_bytes = serde_json::to_vec(&Value::Object(header)).expect("encode header");
        let mut f = File::create(path).expect("create safetensors");
        f.write_all(&(header_bytes.len() as u64).to_le_bytes())
            .expect("write header len");
        f.write_all(&header_bytes).expect("write header");
        f.write_all(&data).expect("write data");
    }

    #[test]
    fn safetensors_roundtrip_and_dtypes() {
        let dir = temp_dir("st_roundtrip");
        let path = dir.join("model.safetensors");
        let vals = [1.0f32, -2.5, 3.25, 0.0];
        write_safetensors_f32(&path, &[("layer.weight", &[2, 2], &vals)]);

        let reader = SafetensorsReader::open(&path).expect("open safetensors");
        let info = reader.tensor_info("layer.weight").expect("tensor exists");
        assert_eq!(info.dtype, DType::F32);
        assert_eq!(info.shape, vec![2, 2]);
        assert_eq!(reader.read_tensor_f32("layer.weight").expect("read f32"), vals);

        // Verify bf16 and f16 decoders.
        assert!((bf16_to_f32(0x3F80) - 1.0).abs() < 1e-6);
        assert!((f16_to_f32(0x3C00) - 1.0).abs() < 1e-6);
        assert!((f16_to_f32(0xC000) - (-2.0)).abs() < 1e-6);
        assert_eq!(f16_to_f32(0x0000), 0.0);
        // Subnormal f16 smallest positive value: 2^-24.
        assert!((f16_to_f32(0x0001) - 2f32.powi(-24)).abs() < 1e-10);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn merkle_root_matches_python_spec_and_ignores_cache_git() {
        let dir = temp_dir("merkle_spec");
        fs::write(dir.join("a.txt"), b"alpha").expect("write a");
        fs::write(dir.join("b.txt"), b"beta").expect("write b");
        fs::write(dir.join("c.txt"), b"gamma").expect("write c");
        fs::create_dir_all(dir.join(".cache")).expect("mkdir .cache");
        fs::write(dir.join(".cache").join("ignored.bin"), b"noise").expect("write ignored");
        fs::create_dir_all(dir.join(".git")).expect("mkdir .git");
        fs::write(dir.join(".git").join("HEAD"), b"ref: refs/heads/main").expect("write git");

        let leaf = |name: &str, content: &[u8]| -> [u8; 32] {
            let fh = hex::encode(Sha256::digest(content));
            Sha256::digest(format!("{name}:{fh}").as_bytes()).into()
        };
        let hash_pair = |l: [u8; 32], r: [u8; 32]| -> [u8; 32] {
            let mut h = Sha256::new();
            h.update(l);
            h.update(r);
            h.finalize().into()
        };

        let la = leaf("a.txt", b"alpha");
        let lb = leaf("b.txt", b"beta");
        let lc = leaf("c.txt", b"gamma");
        // Odd leaf count -> duplicate lc.
        let p0 = hash_pair(la, lb);
        let p1 = hash_pair(lc, lc);
        let expected = hex::encode(hash_pair(p0, p1));

        let actual = compute_merkle_root(&dir).expect("merkle root");
        assert_eq!(actual, expected);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn gguf_header_validation() {
        let dir = temp_dir("gguf_test");
        let path = dir.join("model.gguf");
        let mut buf = Vec::new();
        buf.extend_from_slice(b"GGUF");
        buf.extend_from_slice(&3u32.to_le_bytes());
        buf.extend_from_slice(&12u64.to_le_bytes());
        buf.extend_from_slice(&5u64.to_le_bytes());
        fs::write(&path, &buf).expect("write gguf");

        let hdr = inspect_gguf_header(&path).expect("valid gguf");
        assert_eq!(hdr.magic, "GGUF");
        assert_eq!(hdr.version, 3);
        assert_eq!(hdr.tensor_count, 12);
        assert_eq!(hdr.kv_count, 5);

        let bad = dir.join("bad.gguf");
        fs::write(&bad, b"NOPE1234").expect("write bad gguf");
        assert!(inspect_gguf_header(&bad).is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}
