// Reading vaults out of 1Claw: into a Snapshot (values kept in memory only),
// or into a hash-only view of the live state for diff/restore.

use crate::api::{Client, Vault};
use crate::diff::Live;
use crate::snapshot::{SecretData, Skipped, Snapshot, VaultData, VersionData, sha256};

/// (done, total, what) - total is 0 while the lists are still being fetched
pub type Progress<'a> = &'a mut dyn FnMut(usize, usize, &str);

pub fn collect(c: &mut Client, vaults: &[Vault], all_versions: bool, progress: Progress) -> Result<Snapshot, String> {
    let mut snap = Snapshot::new(c.base_url(), all_versions);
    let mut lists = vec![];
    for v in vaults {
        progress(0, 0, &v.name);
        let list = c.secrets(&v.id).map_err(|e| format!("{}: {e}", v.name))?;
        lists.push(list);
    }
    let total: usize = lists.iter().map(|l| l.len()).sum();
    let mut done = 0;
    for (v, list) in vaults.iter().zip(lists) {
        let mut data = VaultData { id: v.id.clone(), name: v.name.clone(), description: v.description.clone().unwrap_or_default(), secrets: vec![] };
        let mut skipped = vec![];
        for m in list {
            progress(done, total, &format!("{}/{}", v.name, m.path));
            done += 1;
            if m.is_disabled == Some(true) {
                skipped.push(Skipped { path: m.path.clone(), reason: "disabled".into() });
                continue;
            }
            let s = match c.secret(&v.id, &m.path) {
                Ok(s) => s,
                Err(e) => {
                    skipped.push(Skipped { path: m.path.clone(), reason: e });
                    continue;
                }
            };
            let mut history = vec![];
            if all_versions {
                let versions = c.versions(&v.id, &m.path).unwrap_or_default();
                for old in versions.iter().filter(|o| o.version != s.version && o.is_disabled != Some(true)) {
                    // expired/disabled versions answer 410, that's fine to leave out
                    if let Ok(o) = c.secret_version(&v.id, &m.path, old.version) {
                        history.push(VersionData { version: o.version, kind: o.kind, value: o.value, created_at: o.created_at, expires_at: o.expires_at });
                    }
                }
            }
            data.secrets.push(SecretData {
                path: m.path.clone(),
                kind: if s.kind.is_empty() { m.kind } else { s.kind },
                version: if s.version > 0 { s.version } else { m.version },
                value: s.value,
                metadata: s.metadata.or(m.metadata),
                created_at: if s.created_at.is_empty() { m.created_at } else { s.created_at },
                expires_at: s.expires_at.or(m.expires_at),
                history,
            });
        }
        snap.push_vault(data, skipped);
    }
    progress(total, total, "");
    Ok(snap)
}

/// Hashes of what's in a vault right now. Values are hashed and dropped.
pub fn live_state(c: &mut Client, vault_id: &str, progress: Progress) -> Result<(Vec<Live>, Vec<Skipped>), String> {
    let list = c.secrets(vault_id)?;
    let mut out = vec![];
    let mut skipped = vec![];
    for (i, m) in list.iter().enumerate() {
        progress(i, list.len(), &m.path);
        if m.is_disabled == Some(true) {
            continue;
        }
        match c.secret(vault_id, &m.path) {
            Ok(s) => out.push(Live { path: m.path.clone(), kind: m.kind.clone(), version: m.version.max(s.version), sha256: sha256(&s.value) }),
            Err(e) => skipped.push(Skipped { path: m.path.clone(), reason: e }),
        }
    }
    progress(list.len(), list.len(), "");
    Ok((out, skipped))
}

/// Pick vaults by name or id; empty selection = all of them.
pub fn pick(all: &[Vault], wanted: &[String]) -> Result<Vec<Vault>, String> {
    if wanted.is_empty() {
        return Ok(all.to_vec());
    }
    wanted
        .iter()
        .map(|w| all.iter().find(|v| &v.name == w || &v.id == w).cloned().ok_or_else(|| format!("no vault named '{w}'")))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn picks_by_name_or_id() {
        let v = |id: &str, n: &str| Vault { id: id.into(), name: n.into(), ..Default::default() };
        let all = vec![v("1", "prod"), v("2", "staging")];
        assert_eq!(pick(&all, &[]).unwrap().len(), 2);
        assert_eq!(pick(&all, &["2".into()]).unwrap()[0].name, "staging");
        assert!(pick(&all, &["nope".into()]).unwrap_err().contains("nope"));
    }
}
