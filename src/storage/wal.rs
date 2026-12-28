//! Binary Self-Verifying Write-Ahead Log (WAL) for Microsecond Random OLTP Durability.
//!
//! Frame layout:
//!   [magic: 4B = "WWAL"][seq: u64 BE][payload_len: u32 BE][sha256: 32B][payload: payload_len B]
//!
//! Payload layout (atomic batch of KV ops):
//!   [op_count: u32 BE]
//!   repeated:
//!     [kind: u8 (1 = Put, 0 = Delete)][k_len: u32 BE][k_bytes][if Put: v_len: u32 BE, v_bytes]
//!
//! Crash-safety under `kill -9`:
//!   Every frame carries its full SHA-256 digest. On reopen, replay validates each frame
//!   sequentially and truncates any partially written or corrupted trailing frame cleanly.

use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions};
use std::io::{BufReader, BufWriter, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use crate::hash::ContentHash;

const WAL_MAGIC: &[u8; 4] = b"WWAL";
const WAL_HDR_LEN: usize = 48; // 4 magic + 8 seq + 4 len + 32 sha256

#[derive(Clone, Debug, Default)]
pub struct WalReplayStats {
    pub frames_replayed: usize,
    pub ops_replayed: usize,
    pub truncated_tail_bytes: u64,
    pub last_seq: u64,
}

pub struct WalWriter {
    path: PathBuf,
    writer: BufWriter<File>,
    next_seq: u64,
    bytes_written: u64,
}

impl WalWriter {
    pub fn open(path: impl AsRef<Path>) -> Result<(Self, BTreeMap<Vec<u8>, Option<Vec<u8>>>, WalReplayStats), String> {
        let path = path.as_ref().to_path_buf();
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| format!("failed to create WAL dir: {}", e))?;
        }

        let mut recovered_mem: BTreeMap<Vec<u8>, Option<Vec<u8>>> = BTreeMap::new();
        let mut stats = WalReplayStats::default();

        if path.exists() {
            let (valid_end, truncated) = replay_and_truncate(&path, &mut recovered_mem, &mut stats)?;
            stats.truncated_tail_bytes = truncated;
            let _ = valid_end;
        }

        let mut wf = OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .open(&path)
            .map_err(|e| format!("failed to open WAL {:?}: {}", path, e))?;
        let end = wf.seek(SeekFrom::End(0)).map_err(|e| e.to_string())?;

        Ok((
            Self {
                path,
                writer: BufWriter::with_capacity(64 * 1024, wf),
                next_seq: stats.last_seq + 1,
                bytes_written: end,
            },
            recovered_mem,
            stats,
        ))
    }

    /// Append an atomic batch of KV mutations as one self-verifying WAL frame.
    pub fn append_batch(
        &mut self,
        edits: &BTreeMap<Vec<u8>, Option<Vec<u8>>>,
        sync_disk: bool,
    ) -> Result<u64, String> {
        if edits.is_empty() {
            return Ok(self.next_seq.saturating_sub(1));
        }
        let payload = encode_batch(edits);
        let payload_len = u32::try_from(payload.len())
            .map_err(|_| "WAL batch exceeds u32 max length".to_string())?;
        let seq = self.next_seq;
        self.next_seq += 1;
        let hash = ContentHash::of(&payload);

        let mut hdr = [0u8; WAL_HDR_LEN];
        hdr[0..4].copy_from_slice(WAL_MAGIC);
        hdr[4..12].copy_from_slice(&seq.to_be_bytes());
        hdr[12..16].copy_from_slice(&payload_len.to_be_bytes());
        hdr[16..48].copy_from_slice(&hash.0);

        self.writer
            .write_all(&hdr)
            .map_err(|e| format!("WAL header write failed: {}", e))?;
        self.writer
            .write_all(&payload)
            .map_err(|e| format!("WAL payload write failed: {}", e))?;
        self.writer
            .flush()
            .map_err(|e| format!("WAL flush failed: {}", e))?;
        if sync_disk {
            self.writer
                .get_ref()
                .sync_data()
                .map_err(|e| format!("WAL sync_data failed: {}", e))?;
        }
        self.bytes_written += WAL_HDR_LEN as u64 + payload_len as u64;
        Ok(seq)
    }

    pub fn sync(&mut self) -> Result<(), String> {
        self.writer.flush().map_err(|e| e.to_string())?;
        self.writer
            .get_ref()
            .sync_all()
            .map_err(|e| format!("WAL sync_all failed: {}", e))
    }

    /// Truncate WAL safely to 0 bytes AFTER a Prolly checkpoint commit has been `fsync`'d to disk.
    pub fn reset_after_checkpoint(&mut self) -> Result<(), String> {
        self.writer.flush().map_err(|e| e.to_string())?;
        let f = self.writer.get_mut();
        f.set_len(0).map_err(|e| format!("WAL truncate failed: {}", e))?;
        f.seek(SeekFrom::Start(0)).map_err(|e| e.to_string())?;
        f.sync_all().map_err(|e| format!("WAL post-truncate fsync failed: {}", e))?;
        self.bytes_written = 0;
        Ok(())
    }

    pub fn bytes_written(&self) -> u64 {
        self.bytes_written
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

fn encode_batch(edits: &BTreeMap<Vec<u8>, Option<Vec<u8>>>) -> Vec<u8> {
    let mut buf = Vec::with_capacity(edits.len() * 48 + 4);
    buf.extend_from_slice(&(edits.len() as u32).to_be_bytes());
    for (k, v) in edits {
        match v {
            Some(val) => {
                buf.push(1u8);
                buf.extend_from_slice(&(k.len() as u32).to_be_bytes());
                buf.extend_from_slice(k);
                buf.extend_from_slice(&(val.len() as u32).to_be_bytes());
                buf.extend_from_slice(val);
            }
            None => {
                buf.push(0u8);
                buf.extend_from_slice(&(k.len() as u32).to_be_bytes());
                buf.extend_from_slice(k);
            }
        }
    }
    buf
}

fn decode_batch(
    bytes: &[u8],
    out: &mut BTreeMap<Vec<u8>, Option<Vec<u8>>>,
) -> Result<usize, String> {
    if bytes.len() < 4 {
        return Err("truncated WAL batch count".to_string());
    }
    let count = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]) as usize;
    let mut pos = 4usize;
    for _ in 0..count {
        if pos >= bytes.len() {
            return Err("truncated WAL op kind".to_string());
        }
        let kind = bytes[pos];
        pos += 1;
        let k = read_slice(bytes, &mut pos)?;
        match kind {
            1 => {
                let v = read_slice(bytes, &mut pos)?;
                out.insert(k, Some(v));
            }
            0 => {
                out.insert(k, None);
            }
            _ => return Err(format!("invalid WAL op kind {}", kind)),
        }
    }
    Ok(count)
}

fn read_slice(bytes: &[u8], pos: &mut usize) -> Result<Vec<u8>, String> {
    if *pos + 4 > bytes.len() {
        return Err("truncated WAL slice len".to_string());
    }
    let len = u32::from_be_bytes([
        bytes[*pos],
        bytes[*pos + 1],
        bytes[*pos + 2],
        bytes[*pos + 3],
    ]) as usize;
    *pos += 4;
    if *pos + len > bytes.len() {
        return Err("truncated WAL slice data".to_string());
    }
    let v = bytes[*pos..*pos + len].to_vec();
    *pos += len;
    Ok(v)
}

fn replay_and_truncate(
    path: &Path,
    mem: &mut BTreeMap<Vec<u8>, Option<Vec<u8>>>,
    stats: &mut WalReplayStats,
) -> Result<(u64, u64), String> {
    let f = File::open(path).map_err(|e| format!("failed to open WAL {:?}: {}", path, e))?;
    let file_len = f.metadata().map_err(|e| e.to_string())?.len();
    let mut reader = BufReader::with_capacity(256 * 1024, f);
    let mut offset = 0u64;
    let mut hdr = [0u8; WAL_HDR_LEN];
    let mut payload = Vec::new();
    let mut needs_truncate = false;

    while offset < file_len {
        let rem = file_len - offset;
        if rem < WAL_HDR_LEN as u64 {
            needs_truncate = true;
            break;
        }
        if reader.read_exact(&mut hdr).is_err() {
            needs_truncate = true;
            break;
        }
        if &hdr[0..4] != WAL_MAGIC {
            needs_truncate = true;
            break;
        }
        let seq = u64::from_be_bytes([
            hdr[4], hdr[5], hdr[6], hdr[7], hdr[8], hdr[9], hdr[10], hdr[11],
        ]);
        let payload_len = u32::from_be_bytes([hdr[12], hdr[13], hdr[14], hdr[15]]);
        let frame_total = WAL_HDR_LEN as u64 + payload_len as u64;
        if offset + frame_total > file_len {
            needs_truncate = true;
            break;
        }
        let mut expected_hash = [0u8; 32];
        expected_hash.copy_from_slice(&hdr[16..48]);

        payload.resize(payload_len as usize, 0);
        if reader.read_exact(&mut payload).is_err() {
            needs_truncate = true;
            break;
        }
        if ContentHash::of(&payload) != ContentHash(expected_hash) {
            needs_truncate = true;
            break;
        }

        let mut frame_ops = BTreeMap::new();
        if let Ok(ops) = decode_batch(&payload, &mut frame_ops) {
            for (k, v) in frame_ops {
                mem.insert(k, v);
            }
            stats.frames_replayed += 1;
            stats.ops_replayed += ops;
            stats.last_seq = seq;
            offset += frame_total;
        } else {
            needs_truncate = true;
            break;
        }
    }

    drop(reader);

    let truncated = if needs_truncate && offset < file_len {
        let wf = OpenOptions::new()
            .write(true)
            .open(path)
            .map_err(|e| e.to_string())?;
        wf.set_len(offset).map_err(|e| e.to_string())?;
        wf.sync_all().map_err(|e| e.to_string())?;
        file_len - offset
    } else {
        0
    };

    Ok((offset, truncated))
}
