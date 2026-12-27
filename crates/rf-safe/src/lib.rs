//! The Safe: a password-locked encrypted vault (an encrypted folder) for rustyfiles.
//!
//! A Safe is one file containing an entire directory tree, protected by a password:
//! the password is stretched with Argon2id into an AES-256-GCM key, the files are
//! packed into a tar stream that is sealed under that key. Opening a Safe with the
//! wrong password fails the AEAD check (no plaintext leaks, no "maybe").
//!
//! Format: `RFS1 | argon2-params (32 B) | salt (16 B) | nonce (12 B) | ciphertext`

use std::io::{self, Read};

use argon2::Argon2;
use argon2::password_hash::{PasswordHasher, SaltString};
use aes_gcm::KeyInit;
use aes_gcm::aead::Aead;
use aes_gcm::{Aes256Gcm, Nonce};
use rand::RngCore;

pub const MAGIC: &[u8] = b"RFS1";
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 12;
const KEY_LEN: usize = 32;

/// Argon2id parameters: 19 MiB memory, 2 iterations, 8 lanes — fast enough to feel
/// instant on an SSD yet ~10^10 keys/second for a GPU attacker is out of reach.
pub fn kdf_params() -> argon2::Params {
    argon2::Params::new(19 * 1024 * 1024, 2, 8).expect("19 MiB fits 32-bit")
}

pub fn derive_key_with(password: &str, salt: &[u8], params: &argon2::Params) -> [u8; KEY_LEN] {
    let hash = SaltString::encode_str(salt)
        .and_then(|salt| {
            Argon2::params(params.clone()).hash_password(password.as_bytes(), &salt)
        })
        .expect("salt + password always hash");
    let key = hash.as_bytes().to_vec();
    let key: [u8; KEY_LEN] = key
        .as_slice()
        .get(..KEY_LEN)
        .expect("argon2 output is 32 bytes or more")
        .try_into()
        .expect("exactly KEY_LEN bytes");
    key
}

pub fn derive_key(password: &str, salt: &[u8]) -> [u8; KEY_LEN] {
    derive_key_with(password, salt, &kdf_params())
}

pub fn kdf_params_bytes(params: argon2::Params) -> [u8; 32] {
    let mut out = [0u8; 32];
    out[0] = (params.memory() as u64 / 1024) as u8; // MiB, 19
    out[1] = 0; // reserved
    out[2] = params.threads() as u8;
    out[3] = params.iter() as u8;
    out[4] = params.variant() as u8;
    out[5] = params.hash_len() as u8;
    out
}

pub fn kdf_params_from_bytes(b: &[u8; 32]) -> argon2::Params {
    // 0 = unset slot: fall back to the defaults (this file's own creator).
    let mem = if b[0] == 0 { 19 * 1024 * 1024 } else { b[0] as u64 * 1024 * 1024 };
    let threads = if b[2] == 0 { 8 } else { b[2] as u32 };
    let iter = if b[3] == 0 { 2 } else { b[3] as u32 };
    argon2::Params::new(mem, iter, threads).unwrap_or_else(|_| kdf_params())
}

#[derive(Debug, thiserror::Error)]
pub enum SafeError {
    #[error("not a Safe file: unknown or corrupt header")]
    NotASafe,
    #[error("wrong password (the encryption seal will not open)")]
    WrongPassword,
    #[error("corrupt payload: {0}")]
    Corrupt(String),
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error("{0}")]
    Other(String),
}

/// One entry of the Safe directory index (names are stored as UTF-8).
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize, PartialEq)]
pub struct SafeEntry {
    /// Relative path inside the vault, e.g. `photos/2024/beach.png`.
    pub name: String,
    pub size: u64,
}

/// An open Safe in memory: the full file listing plus the key material to read it.
pub struct Safe {
    index: Vec<SafeEntry>,
    tar_bytes: Vec<u8>,
}

impl Safe {
    pub fn entries(&self) -> &[SafeEntry] {
        &self.index
    }

    pub fn has(&self, name: &str) -> bool {
        self.index.iter().any(|e| e.name == name)
    }

    /// Read one file out of the vault.
    pub fn get(&self, name: &str) -> Result<Vec<u8>, SafeError> {
        let tar = self.open_tar()?;
        let mut archive = tar::Archive::new(tar);
        let mut found: Option<Vec<u8>> = None;
        for entry in archive
            .entries()
            .map_err(|e| SafeError::Corrupt(e.to_string()))?
        {
            let mut entry = entry.map_err(|e| SafeError::Corrupt(e.to_string()))?;
            let stored = entry
                .path()
                .map_err(|e| SafeError::Corrupt(e.to_string()))?
                .to_string_lossy()
                .into_owned();
            if stored == name {
                let mut buf = Vec::new();
                entry
                    .read_to_end(&mut buf)
                    .map_err(|e| SafeError::Corrupt(e.to_string()))?;
                found = Some(buf);
                break;
            }
        }
        found
            .ok_or_else(|| SafeError::Corrupt(format!("'{name}' is not in this Safe")))
    }

    fn open_tar(&self) -> Result<&[u8], SafeError> {
        // The tar bytes are already decrypted when the Safe is opened.
        Ok(&self.tar_bytes)
    }
}

/// A sealed, password-protected Safe ready to be written to a file.
pub struct SealedSafe {
    bytes: Vec<u8>,
}

impl SealedSafe {
    pub fn to_vec(&self) -> &Vec<u8> {
        &self.bytes
    }

    /// Open the just-sealed vault (used to verify a create round-trip).
    pub fn open(self, password: &str) -> Result<Safe, SafeError> {
        Self::open_from(&self.bytes, password)
    }

    pub fn open_from(bytes: &[u8], password: &str) -> Result<Safe, SafeError> {
        if bytes.len() < MAGIC.len() + 32 + SALT_LEN + NONCE_LEN {
            return Err(SafeError::NotASafe);
        }
        if &bytes[..MAGIC.len()] != MAGIC {
            return Err(SafeError::NotASafe);
        }
        let params_bytes: [u8; 32] = bytes[MAGIC.len()..MAGIC.len() + 32]
            .try_into()
            .expect("header is 32 bytes");
        let params = kdf_params_from_bytes(&params_bytes);
        let salt = &bytes[MAGIC.len() + 32..MAGIC.len() + 32 + SALT_LEN];
        let nonce = &bytes[MAGIC.len() + 32 + SALT_LEN..MAGIC.len() + 32 + SALT_LEN + NONCE_LEN];
        let cipher = &bytes[MAGIC.len() + 32 + SALT_LEN + NONCE_LEN..];

        let key = derive_key_with(password, salt, &params);
        let c = aes_gcm::Aes256Gcm::new_from_slice(&key)
            .map_err(|e| SafeError::Corrupt(e.to_string()))?;
        let decrypted = c
            .decrypt(nonce, ct)
            .map_err(|_| SafeError::WrongPassword)?;

        // Index: JSON list of (name,size) pairs, NUL-separated from the tar.
        let split = decrypted
            .iter()
            .position(|&b| b == 0)
            .unwrap_or(decrypted.len());
        let index_json = &decrypted[..split];
        let tar_bytes = decrypted[split + 1..].to_vec();
        let index: Vec<SafeEntry> =
            serde_json::from_slice(index_json).map_err(|e| SafeError::Corrupt(e.to_string()))?;

        Ok(Safe { index, tar_bytes })
    }
}

fn make_tar(entries: &[(String, &[u8])]) -> (Vec<SafeEntry>, Vec<u8>) {
    let mut builder = tar::Builder::new(Vec::new());
    let mut index = Vec::new();
    for (name, data) in entries {
        let data = *data;
        let mut header = tar::Header::new_gnu();
        header.set_path(name).expect("name is valid");
        header.set_size(data.len() as u64);
        header.set_mode(0o600);
        header.set_cksum();
        builder
            .append(&header, data)
            .expect("in-memory tar always fits");
        index.push(SafeEntry {
            name: name.clone(),
            size: data.len() as u64,
        });
    }
    let tar_bytes = builder.into_inner().expect("in-memory tar is never too large");
    (index, tar_bytes)
}

/// Create a new Safe from in-memory files.
///
/// `files` is a list of `(relative_name, contents)`.
pub fn create(files: &[(String, Vec<u8>)], password: &str) -> Result<SealedSafe, SafeError> {
    let files: Vec<(String, &[u8])> = files.iter().map(|(n, d)| (n.clone(), d.as_slice())).collect();
    let (index, tar_bytes) = make_tar(&files);

    let mut rng = rand::rng();
    let mut salt = [0u8; SALT_LEN];
    rng.fill_bytes(&mut salt);
    let mut nonce = [0u8; NONCE_LEN];
    rng.fill_bytes(&mut nonce);

    let payload = {
        let index_json = serde_json::to_vec(&index).map_err(|e| SafeError::Other(e.to_string()))?;
        let mut v = index_json;
        v.push(0);
        v.extend_from_slice(&tar_bytes);
        v
    };

    let key = derive_key(password, &salt);
    let c = aes_gcm::Aes256Gcm::new_from_slice(&key)
        .map_err(|e| SafeError::Other(e.to_string()))?;
    let ct = c
        .encrypt(&nonce, payload.as_slice())
        .map_err(|e| SafeError::Other(e.to_string()))?;

    let mut out = Vec::with_capacity(MAGIC.len() + 32 + SALT_LEN + NONCE_LEN + ct.len());
    out.extend_from_slice(MAGIC);
    out.extend_from_slice(&kdf_params_bytes(kdf_params()));
    out.extend_from_slice(&salt);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);

    Ok(SealedSafe { bytes: out })
}

/// Open a Safe file with its password.
pub fn open(bytes: &[u8], password: &str) -> Result<Safe, SafeError> {
    SealedSafe::open_from(bytes, password)
}

/// Open an existing Safe file and add files to it, returning a freshly sealed vault.
/// The old file is not modified on disk — write the result yourself.
pub fn add(
    sealed: &[u8],
    password: &str,
    files: &[(String, Vec<u8>)],
) -> Result<SealedSafe, SafeError> {
    // Open, collect everything, re-create.
    let opened = SealedSafe::open_from(sealed, password)?;
    let mut all: Vec<(String, Vec<u8>)> = Vec::new();
    for entry in opened.entries() {
        all.push((entry.name.clone(), opened.get(&entry.name)?));
    }
    for (n, d) in files {
        all.push((n.clone(), d.clone()));
    }
    create(&all, password)
}

/// Decrypt every file of a Safe into `dir` (a normal, readable folder).
pub fn export(safe: &Safe, dir: &std::path::Path) -> Result<usize, SafeError> {
    use std::io::Write;
    let mut count = 0usize;
    for entry in safe.entries() {
        let data = safe.get(&entry.name)?;
        let path = dir.join(&entry.name);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).map_err(SafeError::Io)?;
        }
        let mut f = std::fs::File::create(&path).map_err(SafeError::Io)?;
        f.write_all(&data).map_err(SafeError::Io)?;
        count += 1;
    }
    Ok(count)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bytes_of(s: &str) -> Vec<u8> {
        s.as_bytes().to_vec()
    }

    #[test]
    fn create_open_round_trip() {
        let files = vec![
            ("secret.txt".to_string(), bytes_of("top secret")),
            ("photos/holiday.png".to_string(), vec![1, 2, 3, 4]),
        ];
        let sealed = create(&files, "hunter2").unwrap();
        let open = sealed.open("hunter2").unwrap();
        assert_eq!(open.entries().len(), 2);
        assert!(open.has("secret.txt"));
        assert_eq!(open.get("secret.txt").unwrap(), b"top secret");
        assert_eq!(open.get("photos/holiday.png").unwrap(), [1, 2, 3, 4]);
    }

    #[test]
    fn wrong_password_fails() {
        let files = vec![("a.txt".to_string(), bytes_of("hello"))];
        let sealed = create(&files, "right").unwrap();
        assert!(matches!(
            SealedSafe::open_from(sealed.to_vec(), "wrong"),
            Err(SafeError::WrongPassword)
        ));
    }

    #[test]
    fn add_extends_vault() {
        let files = vec![("one.txt".to_string(), bytes_of("1"))];
        let sealed = create(&files, "pw").unwrap();
        let bytes = sealed.to_vec().clone();
        let more = vec![("two.txt".to_string(), bytes_of("2"))];
        let sealed2 = add(&bytes, "pw", &more).unwrap();
        let open = sealed2.open("pw").unwrap();
        assert_eq!(open.entries().len(), 3);
        assert_eq!(open.get("one.txt").unwrap(), b"1");
        assert_eq!(open.get("two.txt").unwrap(), b"2");
    }

    #[test]
    fn export_to_disk() {
        let files = vec![
            ("note.md".to_string(), bytes_of("# hi")),
            ("deep/dir/x.bin".to_string(), vec![9, 9]),
        ];
        let sealed = create(&files, "pw").unwrap();
        let open = sealed.open("pw").unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let n = export(&open, tmp.path()).unwrap();
        assert_eq!(n, 2);
        assert_eq!(
            std::fs::read(tmp.path().join("note.md")).unwrap(),
            b"# hi"
        );
        assert_eq!(
            std::fs::read(tmp.path().join("deep/dir/x.bin")).unwrap(),
            [9u8, 9]
        );
    }

    #[test]
    fn not_a_safe_rejected() {
        assert!(matches!(open(b"garbage data here", "pw"), Err(SafeError::NotASafe)));
    }

    #[test]
    fn missing_entry_is_error() {
        let files = vec![("a".to_string(), bytes_of("A"))];
        let sealed = create(&files, "pw").unwrap();
        let open = sealed.open("pw").unwrap();
        assert!(open.get("nope").is_err());
    }

    #[test]
    fn different_passwords_give_different_salt_and_cipher() {
        let files = vec![("a".to_string(), bytes_of("A"))];
        let a = create(&files, "pw-a").unwrap().to_vec().clone();
        let b = create(&files, "pw-b").unwrap().to_vec().clone();
        assert_ne!(&a, &b);
    }

    #[test]
    fn empty_vault_is_allowed() {
        let sealed = create(&[], "pw").unwrap();
        let open = sealed.open("pw").unwrap();
        assert!(open.entries().is_empty());
    }
}
