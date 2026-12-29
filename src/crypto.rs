//! Pure-Rust GDPR / Right-to-be-Forgotten Per-Subject Envelope Crypto-Shredding.
//!
//! Solves the classic tension between **immutable Merkle content-addressed history** and
//! **GDPR hard deletion**:
//! - PII payloads for a subject (`customer:42`, `user:alice`) are encrypted with a per-subject
//!   256-bit Data Encryption Key (DEK) using pure-Rust **SHA-256 CTR + HMAC-SHA256** (Encrypt-then-MAC).
//! - The immutable Prolly Tree & CAS store only the encrypted `EnvelopeCiphertext` JSON, so every
//!   historical SHA-256 Commit root hash remains 100% cryptographically valid forever.
//! - The DEKs live in a separate, un-Merkle'd mutable `keystore.json` (excluded from immutable
//!   content-addressed backups by default).
//! - Calling `shred_subject("customer:42")` destroys the DEK in RAM and on disk in `O(1)`,
//!   making every historical snapshot, branch, and backup of that customer's PII mathematically
//!   unrecoverable while reads surface a clean `DecryptedPayload::Redacted` state.
//!
//! > **Security / Production Caveat:** `WDB_ENV1` (SHA-256 CTR + HMAC-SHA256 with local
//! > `keystore.json`) is a zero-dependency proof-of-architecture for `O(1)` crypto-shredding
//! > over immutable Merkle history. Regulated production deployments handling live PII should
//! > swap this envelope backend for a standard audited AEAD (AES-256-GCM or ChaCha20-Poly1305)
//! > backed by an external KMS / HSM (e.g., AWS KMS, GCP KMS, HashiCorp Vault) with key rotation
//! > and constant-time primitives.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use crate::hash::{generate_random_seed, sha256, ContentHash, Sha256};
use crate::json::Json;
use crate::storage::repo::now_ms;

/// RFC 2104 HMAC-SHA256 over our verified FIPS 180-4 SHA-256 implementation.
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut k_block = [0u8; 64];
    if key.len() > 64 {
        let kh = sha256(key);
        k_block[..32].copy_from_slice(&kh);
    } else {
        k_block[..key.len()].copy_from_slice(key);
    }
    let mut i_pad = [0x36u8; 64];
    let mut o_pad = [0x5cu8; 64];
    for i in 0..64 {
        i_pad[i] ^= k_block[i];
        o_pad[i] ^= k_block[i];
    }
    let mut inner = Sha256::new();
    inner.update(&i_pad);
    inner.update(data);
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(&o_pad);
    outer.update(&inner_digest);
    outer.finalize()
}

fn derive_subkey(dek: &[u8; 32], domain: &[u8]) -> [u8; 32] {
    hmac_sha256(dek, domain)
}

fn sha256_ctr_xor(enc_key: &[u8; 32], nonce: &[u8; 16], input: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; input.len()];
    let mut counter: u64 = 0;
    let mut offset = 0usize;
    while offset < input.len() {
        let mut h = Sha256::new();
        h.update(enc_key);
        h.update(nonce);
        h.update(&counter.to_be_bytes());
        let keystream = h.finalize();
        let take = (input.len() - offset).min(32);
        for i in 0..take {
            out[offset + i] = input[offset + i] ^ keystream[i];
        }
        offset += take;
        counter = counter.wrapping_add(1);
    }
    out
}

fn random_bytes_32() -> [u8; 32] {
    let a = generate_random_seed();
    let b = generate_random_seed();
    let mut raw = [0u8; 32];
    raw[0..8].copy_from_slice(&a[0].to_le_bytes());
    raw[8..16].copy_from_slice(&a[1].to_le_bytes());
    raw[16..24].copy_from_slice(&b[0].to_le_bytes());
    raw[24..32].copy_from_slice(&b[1].to_le_bytes());
    sha256(&raw)
}

fn random_nonce_16() -> [u8; 16] {
    let s = generate_random_seed();
    let mut n = [0u8; 16];
    n[0..8].copy_from_slice(&s[0].to_le_bytes());
    n[8..16].copy_from_slice(&s[1].to_le_bytes());
    n
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for i in 0..a.len() {
        diff |= a[i] ^ b[i];
    }
    diff == 0
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EnvelopeCiphertext {
    pub version: u32,
    pub subject: String,
    pub key_id: String,
    pub nonce: [u8; 16],
    pub ciphertext: Vec<u8>,
    pub mac: [u8; 32],
}

impl EnvelopeCiphertext {
    pub const MAGIC_PREFIX: &'static str = "WDB_ENV1:";

    pub fn to_bytes(&self) -> Vec<u8> {
        let j = Json::obj(vec![
            ("ciphertext_hex", Json::str(hex_encode(&self.ciphertext))),
            ("key_id", Json::str(&self.key_id)),
            ("mac_hex", Json::str(hex_encode(&self.mac))),
            ("nonce_hex", Json::str(hex_encode(&self.nonce))),
            ("subject", Json::str(&self.subject)),
            ("version", Json::Int(self.version as i64)),
        ]);
        format!("{}{}", Self::MAGIC_PREFIX, j.to_compact_string()).into_bytes()
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Option<Self>, String> {
        let Ok(s) = std::str::from_utf8(bytes) else {
            return Ok(None);
        };
        let Some(rest) = s.strip_prefix(Self::MAGIC_PREFIX) else {
            return Ok(None);
        };
        let j = Json::parse(rest)?;
        let gs = |k: &str| {
            j.get(k)
                .and_then(|v| v.as_str())
                .ok_or_else(|| format!("missing envelope field '{}'", k))
        };
        let nonce_v = hex_decode(gs("nonce_hex")?)?;
        let mac_v = hex_decode(gs("mac_hex")?)?;
        if nonce_v.len() != 16 || mac_v.len() != 32 {
            return Err("invalid envelope nonce or mac length".to_string());
        }
        let mut nonce = [0u8; 16];
        nonce.copy_from_slice(&nonce_v);
        let mut mac = [0u8; 32];
        mac.copy_from_slice(&mac_v);
        Ok(Some(Self {
            version: j.get("version").and_then(|v| v.as_i64()).unwrap_or(1) as u32,
            subject: gs("subject")?.to_string(),
            key_id: gs("key_id")?.to_string(),
            nonce,
            ciphertext: hex_decode(gs("ciphertext_hex")?)?,
            mac,
        }))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum DecryptedPayload {
    Plaintext(Vec<u8>),
    Redacted {
        subject: String,
        key_id: String,
        shredded_at_ms: u64,
    },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShredReceipt {
    pub subject: String,
    pub key_id: String,
    pub shredded_at_ms: u64,
    pub was_present: bool,
}

impl ShredReceipt {
    pub fn to_json(&self) -> Json {
        Json::obj(vec![
            ("key_id", Json::str(&self.key_id)),
            ("shredded_at_ms", Json::Int(self.shredded_at_ms as i64)),
            ("subject", Json::str(&self.subject)),
            ("was_present", Json::Bool(self.was_present)),
        ])
    }
}

#[derive(Clone)]
struct ActiveSubjectKey {
    key_id: String,
    dek: [u8; 32],
}

#[derive(Clone)]
struct ShredTombstone {
    key_id: String,
    shredded_at_ms: u64,
}

/// Un-Merkle'd mutable keystore supporting GDPR per-subject crypto-shredding.
pub struct SubjectKeyStore {
    path: Option<PathBuf>,
    active: BTreeMap<String, ActiveSubjectKey>,
    shredded: BTreeMap<String, ShredTombstone>,
}

impl SubjectKeyStore {
    pub fn in_memory() -> Self {
        Self {
            path: None,
            active: BTreeMap::new(),
            shredded: BTreeMap::new(),
        }
    }

    pub fn open_disk(db_dir: impl AsRef<Path>) -> Result<Self, String> {
        let path = db_dir.as_ref().join("keystore.json");
        let mut ks = Self {
            path: Some(path.clone()),
            active: BTreeMap::new(),
            shredded: BTreeMap::new(),
        };
        if path.exists() {
            let txt = fs::read_to_string(&path).map_err(|e| format!("read keystore: {}", e))?;
            let j = Json::parse(&txt)?;
            if let Some(act) = j.get("active").and_then(|v| v.as_object()) {
                for (subj, entry) in act {
                    let key_id = entry
                        .get("key_id")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    let dek_hex = entry
                        .get("dek_hex")
                        .and_then(|v| v.as_str())
                        .ok_or("missing dek_hex")?;
                    let dek_v = hex_decode(dek_hex)?;
                    if dek_v.len() != 32 {
                        return Err("invalid DEK length".to_string());
                    }
                    let mut dek = [0u8; 32];
                    dek.copy_from_slice(&dek_v);
                    ks.active.insert(subj.clone(), ActiveSubjectKey { key_id, dek });
                }
            }
            if let Some(shr) = j.get("shredded").and_then(|v| v.as_object()) {
                for (subj, entry) in shr {
                    let key_id = entry
                        .get("key_id")
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    let shredded_at_ms = entry
                        .get("shredded_at_ms")
                        .and_then(|v| v.as_i64())
                        .unwrap_or(0) as u64;
                    ks.shredded.insert(
                        subj.clone(),
                        ShredTombstone {
                            key_id,
                            shredded_at_ms,
                        },
                    );
                }
            }
        }
        Ok(ks)
    }

    pub fn is_shredded(&self, subject: &str) -> bool {
        self.shredded.contains_key(subject)
    }

    pub fn encrypt_for_subject(
        &mut self,
        subject: &str,
        plaintext: &[u8],
    ) -> Result<EnvelopeCiphertext, String> {
        if self.shredded.contains_key(subject) {
            return Err(format!(
                "subject '{}' has been crypto-shredded and cannot accept new encrypted data",
                subject
            ));
        }
        if !self.active.contains_key(subject) {
            let dek = random_bytes_32();
            let key_id = format!("dek-{}-{}", subject, ContentHash::of(&dek).short());
            self.active
                .insert(subject.to_string(), ActiveSubjectKey { key_id, dek });
            self.persist()?;
        }
        let sk = &self.active[subject];
        let nonce = random_nonce_16();
        let enc_key = derive_subkey(&sk.dek, b"witnessdb-enc-v1");
        let mac_key = derive_subkey(&sk.dek, b"witnessdb-mac-v1");
        let ciphertext = sha256_ctr_xor(&enc_key, &nonce, plaintext);

        let mut mac_input = Vec::with_capacity(16 + sk.key_id.len() + ciphertext.len());
        mac_input.extend_from_slice(&nonce);
        mac_input.extend_from_slice(sk.key_id.as_bytes());
        mac_input.extend_from_slice(&ciphertext);
        let mac = hmac_sha256(&mac_key, &mac_input);

        Ok(EnvelopeCiphertext {
            version: 1,
            subject: subject.to_string(),
            key_id: sk.key_id.clone(),
            nonce,
            ciphertext,
            mac,
        })
    }

    /// Decrypt raw CAS bytes: if unencrypted returns `Plaintext(bytes)`; if an envelope whose
    /// subject DEK was shredded, returns `Redacted` cleanly without failing!
    pub fn decrypt_bytes(&self, raw: &[u8]) -> Result<DecryptedPayload, String> {
        let Some(env) = EnvelopeCiphertext::from_bytes(raw)? else {
            return Ok(DecryptedPayload::Plaintext(raw.to_vec()));
        };
        if let Some(tomb) = self.shredded.get(&env.subject) {
            return Ok(DecryptedPayload::Redacted {
                subject: env.subject,
                key_id: env.key_id,
                shredded_at_ms: tomb.shredded_at_ms,
            });
        }
        let Some(sk) = self.active.get(&env.subject) else {
            return Ok(DecryptedPayload::Redacted {
                subject: env.subject,
                key_id: env.key_id,
                shredded_at_ms: 0,
            });
        };
        if sk.key_id != env.key_id {
            return Ok(DecryptedPayload::Redacted {
                subject: env.subject,
                key_id: env.key_id,
                shredded_at_ms: 0,
            });
        }

        let enc_key = derive_subkey(&sk.dek, b"witnessdb-enc-v1");
        let mac_key = derive_subkey(&sk.dek, b"witnessdb-mac-v1");
        let mut mac_input = Vec::with_capacity(16 + env.key_id.len() + env.ciphertext.len());
        mac_input.extend_from_slice(&env.nonce);
        mac_input.extend_from_slice(env.key_id.as_bytes());
        mac_input.extend_from_slice(&env.ciphertext);
        let expected_mac = hmac_sha256(&mac_key, &mac_input);
        if !constant_time_eq(&expected_mac, &env.mac) {
            return Err(format!(
                "HMAC verification failed on encrypted envelope for '{}'",
                env.subject
            ));
        }
        let plain = sha256_ctr_xor(&enc_key, &env.nonce, &env.ciphertext);
        Ok(DecryptedPayload::Plaintext(plain))
    }

    /// GDPR Right-to-be-Forgotten: permanently destroy `subject`'s 256-bit DEK in RAM & disk!
    pub fn shred_subject(&mut self, subject: &str) -> Result<ShredReceipt, String> {
        let ts = now_ms();
        let (key_id, was_present) = if let Some(mut old) = self.active.remove(subject) {
            // Overwrite key bytes in RAM before dropping
            for b in &mut old.dek {
                *b = 0;
            }
            (old.key_id, true)
        } else if let Some(existing) = self.shredded.get(subject) {
            return Ok(ShredReceipt {
                subject: subject.to_string(),
                key_id: existing.key_id.clone(),
                shredded_at_ms: existing.shredded_at_ms,
                was_present: false,
            });
        } else {
            (format!("dek-{}-none", subject), false)
        };
        self.shredded.insert(
            subject.to_string(),
            ShredTombstone {
                key_id: key_id.clone(),
                shredded_at_ms: ts,
            },
        );
        self.persist()?;
        Ok(ShredReceipt {
            subject: subject.to_string(),
            key_id,
            shredded_at_ms: ts,
            was_present,
        })
    }

    fn persist(&self) -> Result<(), String> {
        let Some(ref path) = self.path else {
            return Ok(());
        };
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let mut active_obj = BTreeMap::new();
        for (subj, sk) in &self.active {
            active_obj.insert(
                subj.clone(),
                Json::obj(vec![
                    ("dek_hex", Json::str(hex_encode(&sk.dek))),
                    ("key_id", Json::str(&sk.key_id)),
                ]),
            );
        }
        let mut shr_obj = BTreeMap::new();
        for (subj, t) in &self.shredded {
            shr_obj.insert(
                subj.clone(),
                Json::obj(vec![
                    ("key_id", Json::str(&t.key_id)),
                    ("shredded_at_ms", Json::Int(t.shredded_at_ms as i64)),
                ]),
            );
        }
        let j = Json::obj(vec![
            ("active", Json::Object(active_obj)),
            ("shredded", Json::Object(shr_obj)),
        ]);
        let tmp = path.with_extension(format!("json.tmp.{}", std::process::id()));
        {
            use std::io::Write;
            let mut f = fs::File::create(&tmp).map_err(|e| e.to_string())?;
            f.write_all(j.to_pretty_string().as_bytes())
                .map_err(|e| e.to_string())?;
            f.sync_all().map_err(|e| e.to_string())?;
        }
        fs::rename(&tmp, path).map_err(|e| e.to_string())?;
        Ok(())
    }
}

fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0x0f) as usize] as char);
    }
    s
}

fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    if s.len() % 2 != 0 {
        return Err("odd hex string".to_string());
    }
    let raw = s.as_bytes();
    let mut out = Vec::with_capacity(raw.len() / 2);
    let nib = |c: u8| -> Result<u8, String> {
        match c {
            b'0'..=b'9' => Ok(c - b'0'),
            b'a'..=b'f' => Ok(c - b'a' + 10),
            b'A'..=b'F' => Ok(c - b'A' + 10),
            _ => Err(format!("invalid hex char '{}'", c as char)),
        }
    };
    for i in (0..raw.len()).step_by(2) {
        out.push((nib(raw[i])? << 4) | nib(raw[i + 1])?);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc4231_hmac_sha256_test_vector_1() {
        // RFC 4231 Test Case 1: key = 0x0b * 20, data = "Hi There"
        let key = [0x0bu8; 20];
        let mac = hmac_sha256(&key, b"Hi There");
        assert_eq!(
            hex_encode(&mac),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );
    }

    #[test]
    fn envelope_encrypt_decrypt_and_gdpr_shred() {
        let mut ks = SubjectKeyStore::in_memory();
        let env = ks
            .encrypt_for_subject("customer:42", b"SSN 123-45-6789")
            .unwrap();
        let wire = env.to_bytes();
        assert!(
            !String::from_utf8_lossy(&wire).contains("123-45-6789"),
            "plaintext must not appear in envelope"
        );
        assert_eq!(
            ks.decrypt_bytes(&wire).unwrap(),
            DecryptedPayload::Plaintext(b"SSN 123-45-6789".to_vec())
        );

        let receipt = ks.shred_subject("customer:42").unwrap();
        assert!(receipt.was_present);
        assert!(matches!(
            ks.decrypt_bytes(&wire).unwrap(),
            DecryptedPayload::Redacted { ref subject, .. } if subject == "customer:42"
        ));
    }
}
