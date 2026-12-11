// The .claw snapshot file.
//
// A .claw file is a plain age file (age-encryption.org/v1). Inside is one
// JSON document: a manifest (paths, versions, sha256 of every value) plus the
// values themselves. Nothing is ever written to disk unencrypted; the JSON
// only exists in memory and goes straight into the age writer.
//
// Next to it there can be a small "<name>.claw.json" listing with vault
// names and counts, so the folder can be listed without a key. It has no
// paths, values or hashes.

use age::secrecy::SecretString;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::str::FromStr;

pub const FORMAT: &str = "vault-backup/1";
pub const EXT: &str = "claw";

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
#[serde(default)]
pub struct Snapshot {
    pub format: String,
    pub created_at: String,
    /// api base url the data came from
    pub source: String,
    pub tool: String,
    pub all_versions: bool,
    pub manifest: Vec<ManifestVault>,
    pub vaults: Vec<VaultData>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
#[serde(default)]
pub struct ManifestVault {
    pub id: String,
    pub name: String,
    pub secrets: Vec<ManifestEntry>,
    /// paths that couldn't be read when the backup was made
    pub skipped: Vec<Skipped>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
#[serde(default)]
pub struct ManifestEntry {
    pub path: String,
    pub version: i64,
    pub sha256: String,
    pub history: Vec<VersionHash>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct VersionHash {
    pub version: i64,
    pub sha256: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct Skipped {
    pub path: String,
    pub reason: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
#[serde(default)]
pub struct VaultData {
    pub id: String,
    pub name: String,
    pub description: String,
    pub secrets: Vec<SecretData>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
#[serde(default)]
pub struct SecretData {
    pub path: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub version: i64,
    pub value: String,
    pub metadata: Option<Value>,
    pub created_at: String,
    pub expires_at: Option<String>,
    /// older versions, newest first (only with --all-versions)
    pub history: Vec<VersionData>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
#[serde(default)]
pub struct VersionData {
    pub version: i64,
    #[serde(rename = "type")]
    pub kind: String,
    pub value: String,
    pub created_at: String,
    pub expires_at: Option<String>,
}

pub fn sha256(value: &str) -> String {
    let d = Sha256::digest(value.as_bytes());
    d.iter().map(|b| format!("{b:02x}")).collect()
}

impl Snapshot {
    pub fn new(source: &str, all_versions: bool) -> Self {
        Self {
            format: FORMAT.into(),
            created_at: chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true),
            source: source.into(),
            tool: concat!("vault-backup ", env!("CARGO_PKG_VERSION")).into(),
            all_versions,
            manifest: vec![],
            vaults: vec![],
        }
    }

    /// Add a vault and build its manifest entries from the values.
    pub fn push_vault(&mut self, v: VaultData, skipped: Vec<Skipped>) {
        let secrets = v
            .secrets
            .iter()
            .map(|s| ManifestEntry {
                path: s.path.clone(),
                version: s.version,
                sha256: sha256(&s.value),
                history: s.history.iter().map(|h| VersionHash { version: h.version, sha256: sha256(&h.value) }).collect(),
            })
            .collect();
        self.manifest.push(ManifestVault { id: v.id.clone(), name: v.name.clone(), secrets, skipped });
        self.vaults.push(v);
    }

    pub fn secret_count(&self) -> usize {
        self.vaults.iter().map(|v| v.secrets.len()).sum()
    }

    pub fn version_count(&self) -> usize {
        self.vaults.iter().flat_map(|v| &v.secrets).map(|s| 1 + s.history.len()).sum()
    }

    pub fn vault(&self, name_or_id: &str) -> Option<&VaultData> {
        self.vaults.iter().find(|v| v.name == name_or_id || v.id == name_or_id)
    }

    pub fn listing(&self, enc: &Encryption) -> Listing {
        Listing {
            format: FORMAT.into(),
            created_at: self.created_at.clone(),
            vaults: self.vaults.iter().map(|v| ListedVault { name: v.name.clone(), secrets: v.secrets.len() }).collect(),
            secrets: self.secret_count(),
            versions: self.version_count(),
            all_versions: self.all_versions,
            encryption: enc.label(),
        }
    }
}

// --- verify ---

#[derive(Debug, Default, PartialEq)]
pub struct Report {
    pub vaults: usize,
    pub secrets: usize,
    pub versions: usize,
    pub skipped: usize,
    pub problems: Vec<String>,
}

impl Report {
    pub fn ok(&self) -> bool {
        self.problems.is_empty()
    }
}

/// Recompute every hash and check it against the manifest. No network.
pub fn verify(s: &Snapshot) -> Report {
    let mut r = Report { vaults: s.vaults.len(), ..Default::default() };
    if s.format != FORMAT {
        r.problems.push(format!("unknown format '{}'", s.format));
    }
    for m in &s.manifest {
        r.skipped += m.skipped.len();
        let Some(v) = s.vaults.iter().find(|v| v.id == m.id && v.name == m.name) else {
            r.problems.push(format!("{}: in the manifest but has no data", m.name));
            continue;
        };
        for e in &m.secrets {
            let Some(d) = v.secrets.iter().find(|d| d.path == e.path) else {
                r.problems.push(format!("{}/{}: missing", m.name, e.path));
                continue;
            };
            r.secrets += 1;
            r.versions += 1;
            if d.version != e.version {
                r.problems.push(format!("{}/{}: version {} but manifest says {}", m.name, e.path, d.version, e.version));
            }
            if sha256(&d.value) != e.sha256 {
                r.problems.push(format!("{}/{}: hash mismatch", m.name, e.path));
            }
            for h in &e.history {
                r.versions += 1;
                match d.history.iter().find(|x| x.version == h.version) {
                    Some(x) if sha256(&x.value) == h.sha256 => {}
                    Some(_) => r.problems.push(format!("{}/{} v{}: hash mismatch", m.name, e.path, h.version)),
                    None => r.problems.push(format!("{}/{} v{}: missing", m.name, e.path, h.version)),
                }
            }
            if d.history.len() != e.history.len() {
                r.problems.push(format!("{}/{}: {} old versions, manifest lists {}", m.name, e.path, d.history.len(), e.history.len()));
            }
        }
        if v.secrets.len() != m.secrets.len() {
            r.problems.push(format!("{}: {} secrets but manifest lists {}", m.name, v.secrets.len(), m.secrets.len()));
        }
    }
    if s.vaults.len() != s.manifest.len() {
        r.problems.push(format!("{} vaults but manifest lists {}", s.vaults.len(), s.manifest.len()));
    }
    r
}

// --- encryption ---

/// How a snapshot gets locked.
#[derive(Clone)]
pub enum Lock {
    Passphrase(SecretString),
    /// age1... public keys; the private half can stay offline
    Recipients(Vec<String>),
}

/// How a snapshot gets opened.
#[derive(Clone)]
pub enum Key {
    Passphrase(SecretString),
    /// contents of an age identity file (AGE-SECRET-KEY-1... lines)
    Identity(String),
}

#[derive(Clone, Debug, PartialEq)]
pub enum Encryption {
    Passphrase,
    Recipients(usize),
    Unknown,
}

impl Encryption {
    pub fn label(&self) -> String {
        match self {
            Encryption::Passphrase => "passphrase".into(),
            Encryption::Recipients(1) => "age key".into(),
            Encryption::Recipients(n) => format!("{n} age keys"),
            Encryption::Unknown => "?".into(),
        }
    }
}

pub fn parse_recipient(s: &str) -> Result<age::x25519::Recipient, String> {
    age::x25519::Recipient::from_str(s.trim()).map_err(|e| format!("bad recipient '{}': {e}", s.trim()))
}

pub fn parse_identities(text: &str) -> Result<Vec<age::x25519::Identity>, String> {
    let ids: Vec<_> = text
        .lines()
        .map(str::trim)
        .filter(|l| l.starts_with("AGE-SECRET-KEY-"))
        .map(|l| age::x25519::Identity::from_str(l).map_err(|e| format!("bad identity: {e}")))
        .collect::<Result<_, _>>()?;
    if ids.is_empty() {
        return Err("no AGE-SECRET-KEY-1... line found".into());
    }
    Ok(ids)
}

/// New key pair: (identity file text, public key)
pub fn keygen() -> (String, String) {
    use age::secrecy::ExposeSecret;
    let id = age::x25519::Identity::generate();
    let public = id.to_public().to_string();
    let created = chrono::Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Secs, true);
    let text = format!("# created: {created}\n# public key: {public}\n{}\n", id.to_string().expose_secret());
    (text, public)
}

fn encrypt_with(lock: &Lock, plain: &[u8], work_factor: Option<u8>) -> Result<Vec<u8>, String> {
    let enc = match lock {
        Lock::Passphrase(p) => {
            let mut r = age::scrypt::Recipient::new(p.clone());
            if let Some(n) = work_factor {
                r.set_work_factor(n);
            }
            age::Encryptor::with_recipients(std::iter::once(&r as &dyn age::Recipient)).map_err(|e| e.to_string())?
        }
        Lock::Recipients(keys) => {
            let rs: Vec<age::x25519::Recipient> = keys.iter().map(|k| parse_recipient(k)).collect::<Result<_, _>>()?;
            if rs.is_empty() {
                return Err("no recipients".into());
            }
            age::Encryptor::with_recipients(rs.iter().map(|r| r as &dyn age::Recipient)).map_err(|e| e.to_string())?
        }
    };
    let mut out = vec![];
    let mut w = enc.wrap_output(&mut out).map_err(|e| e.to_string())?;
    w.write_all(plain).map_err(|e| e.to_string())?;
    w.finish().map_err(|e| e.to_string())?;
    Ok(out)
}

pub fn seal(s: &Snapshot, lock: &Lock) -> Result<Vec<u8>, String> {
    seal_with(s, lock, None)
}

fn seal_with(s: &Snapshot, lock: &Lock, work_factor: Option<u8>) -> Result<Vec<u8>, String> {
    let json = serde_json::to_vec(s).map_err(|e| e.to_string())?;
    encrypt_with(lock, &json, work_factor)
}

pub fn open(bytes: &[u8], key: &Key) -> Result<Snapshot, String> {
    let d = age::Decryptor::new(bytes).map_err(|e| format!("not a snapshot file: {e}"))?;
    let mut plain = vec![];
    let res = match key {
        Key::Passphrase(p) => {
            if !d.is_scrypt() {
                return Err("this snapshot is locked to an age key, not a passphrase".into());
            }
            let id = age::scrypt::Identity::new(p.clone());
            d.decrypt(std::iter::once(&id as &dyn age::Identity))
        }
        Key::Identity(text) => {
            if d.is_scrypt() {
                return Err("this snapshot is locked with a passphrase".into());
            }
            let ids = parse_identities(text)?;
            d.decrypt(ids.iter().map(|i| i as &dyn age::Identity))
        }
    };
    let mut r = res.map_err(|e| match e {
        age::DecryptError::DecryptionFailed | age::DecryptError::NoMatchingKeys => "wrong passphrase or key".to_string(),
        e => e.to_string(),
    })?;
    r.read_to_end(&mut plain).map_err(|e| format!("snapshot is damaged: {e}"))?;
    let snap: Snapshot = serde_json::from_slice(&plain).map_err(|e| format!("snapshot is damaged: {e}"))?;
    Ok(snap)
}

/// Look at the age header without decrypting anything.
pub fn sniff(bytes: &[u8]) -> Encryption {
    let head = &bytes[..bytes.len().min(4096)];
    let text = String::from_utf8_lossy(head);
    let mut lines = text.lines();
    if lines.next() != Some("age-encryption.org/v1") {
        return Encryption::Unknown;
    }
    let mut scrypt = false;
    let mut x25519 = 0;
    for l in lines {
        if l.starts_with("---") {
            break;
        }
        if let Some(stanza) = l.strip_prefix("-> ") {
            match stanza.split(' ').next() {
                Some("scrypt") => scrypt = true,
                Some("X25519") => x25519 += 1,
                _ => {}
            }
        }
    }
    match (scrypt, x25519) {
        (true, _) => Encryption::Passphrase,
        (false, n) if n > 0 => Encryption::Recipients(n),
        _ => Encryption::Unknown,
    }
}

pub fn lock_kind(lock: &Lock) -> Encryption {
    match lock {
        Lock::Passphrase(_) => Encryption::Passphrase,
        Lock::Recipients(r) => Encryption::Recipients(r.len()),
    }
}

// --- files ---

/// "2026-12-11T1830-production.claw"
pub fn file_name(created_at: &str, vaults: &[&str]) -> String {
    let t = chrono::DateTime::parse_from_rfc3339(created_at)
        .map(|t| t.with_timezone(&chrono::Utc).format("%Y-%m-%dT%H%M").to_string())
        .unwrap_or_else(|_| "snapshot".into());
    let label = match vaults {
        [] => "empty".to_string(),
        [one] => clean(one),
        [one, rest @ ..] => format!("{}+{}", clean(one), rest.len()),
    };
    format!("{t}-{label}.{EXT}")
}

fn clean(s: &str) -> String {
    let c: String = s
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' { c.to_ascii_lowercase() } else { '-' })
        .collect();
    let c = c.trim_matches('-').to_string();
    if c.is_empty() { "vault".into() } else { c.chars().take(40).collect() }
}

/// The unencrypted sidecar: enough to list a folder, nothing secret.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
#[serde(default)]
pub struct Listing {
    pub format: String,
    pub created_at: String,
    pub vaults: Vec<ListedVault>,
    pub secrets: usize,
    pub versions: usize,
    pub all_versions: bool,
    pub encryption: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct ListedVault {
    pub name: String,
    pub secrets: usize,
}

pub fn listing_path(file: &Path) -> PathBuf {
    let mut s = file.as_os_str().to_owned();
    s.push(".json");
    PathBuf::from(s)
}

/// Encrypt and write. Goes through a temp file + rename so a crash never
/// leaves half a snapshot behind under the real name.
/// `everything`: all vaults were picked, name the file "...-all.claw"
pub fn write(dir: &Path, s: &Snapshot, lock: &Lock, with_listing: bool, everything: bool) -> Result<PathBuf, String> {
    std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let mut names: Vec<&str> = s.vaults.iter().map(|v| v.name.as_str()).collect();
    if everything && names.len() > 1 {
        names = vec!["all"];
    }
    let mut path = dir.join(file_name(&s.created_at, &names));
    let mut n = 2;
    while path.exists() {
        path = dir.join(file_name(&s.created_at, &names).replace(&format!(".{EXT}"), &format!("-{n}.{EXT}")));
        n += 1;
    }
    let bytes = seal(s, lock)?;
    let tmp = path.with_extension("claw.part");
    write_private(&tmp, &bytes)?;
    std::fs::rename(&tmp, &path).map_err(|e| e.to_string())?;
    if with_listing {
        let l = s.listing(&lock_kind(lock));
        let json = serde_json::to_string_pretty(&l).map_err(|e| e.to_string())?;
        write_private(&listing_path(&path), json.as_bytes())?;
    }
    Ok(path)
}

pub fn write_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let err = |e: std::io::Error| format!("{}: {e}", path.display());
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut f = std::fs::OpenOptions::new().write(true).create(true).truncate(true).mode(0o600).open(path).map_err(err)?;
        f.set_permissions(std::fs::Permissions::from_mode(0o600)).map_err(err)?;
        f.write_all(bytes).map_err(err)?;
        f.sync_all().map_err(err)?;
    }
    #[cfg(not(unix))]
    std::fs::write(path, bytes).map_err(err)?;
    Ok(())
}

/// One row of a backup folder listing.
#[derive(Clone, Debug)]
pub struct FileInfo {
    pub path: PathBuf,
    pub name: String,
    pub size: u64,
    pub created: chrono::DateTime<chrono::Utc>,
    pub encryption: Encryption,
    pub listing: Option<Listing>,
}

/// Time from the file name, else the listing, else mtime.
fn created_of(name: &str, listing: Option<&Listing>, meta: &std::fs::Metadata) -> chrono::DateTime<chrono::Utc> {
    if let Some(t) = name.get(..15).and_then(|p| chrono::NaiveDateTime::parse_from_str(p, "%Y-%m-%dT%H%M").ok()) {
        return t.and_utc();
    }
    if let Some(t) = listing.and_then(|l| chrono::DateTime::parse_from_rfc3339(&l.created_at).ok()) {
        return t.with_timezone(&chrono::Utc);
    }
    meta.modified().map(chrono::DateTime::<chrono::Utc>::from).unwrap_or_default()
}

/// All .claw files in a folder, newest first.
pub fn scan(dir: &Path) -> Result<Vec<FileInfo>, String> {
    let rd = std::fs::read_dir(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    let mut out = vec![];
    for e in rd.flatten() {
        let path = e.path();
        if path.extension().and_then(|x| x.to_str()) != Some(EXT) {
            continue;
        }
        let Ok(meta) = e.metadata() else { continue };
        let name = e.file_name().to_string_lossy().to_string();
        let mut head = vec![0u8; 1024];
        let n = std::fs::File::open(&path).and_then(|mut f| f.read(&mut head)).unwrap_or(0);
        head.truncate(n);
        let listing = std::fs::read_to_string(listing_path(&path)).ok().and_then(|s| serde_json::from_str::<Listing>(&s).ok());
        out.push(FileInfo {
            created: created_of(&name, listing.as_ref(), &meta),
            path,
            name,
            size: meta.len(),
            encryption: sniff(&head),
            listing,
        });
    }
    out.sort_by(|a, b| b.created.cmp(&a.created).then(b.name.cmp(&a.name)));
    Ok(out)
}

pub fn human_size(n: u64) -> String {
    match n {
        0..1024 => format!("{n} B"),
        1024..1_048_576 => format!("{:.1} KB", n as f64 / 1024.0),
        _ => format!("{:.1} MB", n as f64 / 1_048_576.0),
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    pub fn sample() -> Snapshot {
        let mut s = Snapshot::new("http://test", true);
        s.created_at = "2026-12-11T18:30:00Z".into();
        let v = VaultData {
            id: "v1".into(),
            name: "production".into(),
            description: String::new(),
            secrets: vec![
                SecretData {
                    path: "db/password".into(),
                    kind: "password".into(),
                    version: 3,
                    value: "hunter2-v3".into(),
                    history: vec![
                        VersionData { version: 2, value: "hunter2-v2".into(), ..Default::default() },
                        VersionData { version: 1, value: "hunter2".into(), ..Default::default() },
                    ],
                    ..Default::default()
                },
                SecretData { path: "stripe/key".into(), kind: "api_key".into(), version: 1, value: "sk_test_123".into(), ..Default::default() },
            ],
        };
        s.push_vault(v, vec![Skipped { path: "old/thing".into(), reason: "410 expired".into() }]);
        s
    }

    fn pass(p: &str) -> SecretString {
        SecretString::from(p.to_string())
    }

    #[test]
    fn manifest_has_hashes() {
        let s = sample();
        let m = &s.manifest[0];
        assert_eq!(m.secrets.len(), 2);
        assert_eq!(m.secrets[0].sha256, sha256("hunter2-v3"));
        assert_eq!(m.secrets[0].history.len(), 2);
        assert_eq!(m.secrets[0].history[1], VersionHash { version: 1, sha256: sha256("hunter2") });
        assert_eq!(sha256("abc"), "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
        assert_eq!(s.secret_count(), 2);
        assert_eq!(s.version_count(), 4);
    }

    #[test]
    fn passphrase_round_trip() {
        let s = sample();
        let lock = Lock::Passphrase(pass("correct horse"));
        let bytes = seal_with(&s, &lock, Some(4)).unwrap();
        assert_eq!(sniff(&bytes), Encryption::Passphrase);
        // the values must not show up in the file
        assert!(!String::from_utf8_lossy(&bytes).contains("hunter2"));
        let back = open(&bytes, &Key::Passphrase(pass("correct horse"))).unwrap();
        assert_eq!(back, s);
        assert_eq!(open(&bytes, &Key::Passphrase(pass("wrong"))).unwrap_err(), "wrong passphrase or key");
    }

    #[test]
    fn recipient_round_trip() {
        let s = sample();
        let (id_a, pub_a) = keygen();
        let (id_b, pub_b) = keygen();
        let (id_c, _) = keygen();
        let bytes = seal(&s, &Lock::Recipients(vec![pub_a, pub_b])).unwrap();
        assert_eq!(sniff(&bytes), Encryption::Recipients(2));
        assert_eq!(open(&bytes, &Key::Identity(id_a)).unwrap(), s);
        assert_eq!(open(&bytes, &Key::Identity(id_b.clone())).unwrap(), s);
        assert!(open(&bytes, &Key::Identity(id_c)).is_err());
        // a passphrase on a key-locked file gets a clear message
        assert!(open(&bytes, &Key::Passphrase(pass("x"))).unwrap_err().contains("age key"));
        assert!(parse_identities("# nothing here").is_err());
        assert!(parse_recipient("age1nope").is_err());
        assert_eq!(parse_identities(&id_b).unwrap().len(), 1);
    }

    #[test]
    fn tampered_file_does_not_open() {
        let s = sample();
        let mut bytes = seal_with(&s, &Lock::Passphrase(pass("p")), Some(4)).unwrap();
        let n = bytes.len();
        bytes[n - 20] ^= 1;
        assert!(open(&bytes, &Key::Passphrase(pass("p"))).is_err());
        assert_eq!(sniff(b"hello"), Encryption::Unknown);
    }

    #[test]
    fn verify_catches_changes() {
        let mut s = sample();
        let r = verify(&s);
        assert!(r.ok(), "{:?}", r.problems);
        assert_eq!((r.vaults, r.secrets, r.versions, r.skipped), (1, 2, 4, 1));

        s.vaults[0].secrets[1].value = "sk_test_456".into();
        s.vaults[0].secrets[0].history.pop();
        let r = verify(&s);
        assert!(r.problems.iter().any(|p| p == "production/stripe/key: hash mismatch"));
        assert!(r.problems.iter().any(|p| p == "production/db/password v1: missing"));

        let mut s = sample();
        s.manifest[0].secrets.push(ManifestEntry { path: "ghost".into(), ..Default::default() });
        assert!(verify(&s).problems.iter().any(|p| p == "production/ghost: missing"));
    }

    #[test]
    fn file_names() {
        assert_eq!(file_name("2026-12-11T18:30:12Z", &["production"]), "2026-12-11T1830-production.claw");
        assert_eq!(file_name("2026-12-11T18:30:12Z", &["Shop API", "b", "c"]), "2026-12-11T1830-shop-api+2.claw");
        assert_eq!(file_name("2026-12-11T18:30:12Z", &["../.."]), "2026-12-11T1830-vault.claw");
        assert_eq!(listing_path(Path::new("/x/a.claw")), PathBuf::from("/x/a.claw.json"));
    }

    #[test]
    fn write_and_scan() {
        let dir = std::env::temp_dir().join(format!("vb-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let s = sample();
        let (_, public) = keygen();
        let lock = Lock::Recipients(vec![public]);
        let a = write(&dir, &s, &lock, true, false).unwrap();
        let b = write(&dir, &s, &lock, false, false).unwrap();
        assert_ne!(a, b);
        assert!(b.to_string_lossy().ends_with("-production-2.claw"));
        let files = scan(&dir).unwrap();
        assert_eq!(files.len(), 2);
        let with = files.iter().find(|f| f.path == a).unwrap();
        let l = with.listing.as_ref().unwrap();
        assert_eq!(l.secrets, 2);
        assert_eq!(l.encryption, "age key");
        assert_eq!(with.encryption, Encryption::Recipients(1));
        assert_eq!(with.created.to_rfc3339(), "2026-12-11T18:30:00+00:00");
        let side = std::fs::read_to_string(listing_path(&a)).unwrap();
        assert!(!side.contains("db/password") && !side.contains("hunter2"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
