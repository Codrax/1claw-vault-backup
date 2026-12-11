// Snapshot vs live vault, by sha256 of the values. Neither side's values
// are needed here, only hashes, so a diff can be shown without revealing
// anything.

use crate::snapshot::ManifestVault;

/// A live secret, hashed in memory right after it was read.
#[derive(Clone, Debug, PartialEq)]
pub struct Live {
    pub path: String,
    pub kind: String,
    pub version: i64,
    pub sha256: String,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, PartialOrd, Ord, Hash)]
pub enum Change {
    /// in both, value differs
    Changed,
    /// in the snapshot, gone from the vault (deleted since)
    Removed,
    /// in the vault, not in the snapshot (created since)
    Added,
    Same,
}

impl Change {
    pub fn label(self) -> &'static str {
        match self {
            Change::Changed => "changed",
            Change::Removed => "deleted since",
            Change::Added => "new since",
            Change::Same => "same",
        }
    }

    pub fn sign(self) -> char {
        match self {
            Change::Changed => '~',
            Change::Removed => '-',
            Change::Added => '+',
            Change::Same => '=',
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Row {
    pub path: String,
    pub change: Change,
    pub snap_version: Option<i64>,
    pub live_version: Option<i64>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq)]
pub struct Counts {
    pub changed: usize,
    pub removed: usize,
    pub added: usize,
    pub same: usize,
}

impl Counts {
    pub fn of(rows: &[Row]) -> Self {
        let mut c = Counts::default();
        for r in rows {
            match r.change {
                Change::Changed => c.changed += 1,
                Change::Removed => c.removed += 1,
                Change::Added => c.added += 1,
                Change::Same => c.same += 1,
            }
        }
        c
    }

    pub fn differs(&self) -> bool {
        self.changed + self.removed + self.added > 0
    }
}

/// Rows sorted with the interesting ones first, then by path.
pub fn diff(snap: &ManifestVault, live: &[Live]) -> Vec<Row> {
    let mut rows: Vec<Row> = snap
        .secrets
        .iter()
        .map(|e| match live.iter().find(|l| l.path == e.path) {
            Some(l) => Row {
                path: e.path.clone(),
                change: if l.sha256 == e.sha256 { Change::Same } else { Change::Changed },
                snap_version: Some(e.version),
                live_version: Some(l.version),
            },
            None => Row { path: e.path.clone(), change: Change::Removed, snap_version: Some(e.version), live_version: None },
        })
        .collect();
    for l in live.iter().filter(|l| !snap.secrets.iter().any(|e| e.path == l.path)) {
        rows.push(Row { path: l.path.clone(), change: Change::Added, snap_version: None, live_version: Some(l.version) });
    }
    rows.sort_by(|a, b| a.change.cmp(&b.change).then_with(|| a.path.cmp(&b.path)));
    rows
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::snapshot::{ManifestEntry, sha256};

    fn entry(path: &str, v: i64, value: &str) -> ManifestEntry {
        ManifestEntry { path: path.into(), version: v, sha256: sha256(value), history: vec![] }
    }

    fn live(path: &str, v: i64, value: &str) -> Live {
        Live { path: path.into(), kind: "generic".into(), version: v, sha256: sha256(value) }
    }

    #[test]
    fn classifies_by_hash() {
        let snap = ManifestVault {
            id: "v".into(),
            name: "prod".into(),
            secrets: vec![entry("a", 1, "x"), entry("b", 2, "y"), entry("c", 1, "z"), entry("e", 4, "same")],
            skipped: vec![],
        };
        // e got re-written with the same value: newer version, still "same"
        let l = vec![live("a", 1, "x"), live("b", 3, "y2"), live("d", 1, "new"), live("e", 5, "same")];
        let rows = diff(&snap, &l);
        let got: Vec<(&str, Change)> = rows.iter().map(|r| (r.path.as_str(), r.change)).collect();
        assert_eq!(
            got,
            vec![("b", Change::Changed), ("c", Change::Removed), ("d", Change::Added), ("a", Change::Same), ("e", Change::Same)]
        );
        assert_eq!(rows[0].snap_version, Some(2));
        assert_eq!(rows[0].live_version, Some(3));
        assert_eq!(rows[1].live_version, None);
        assert_eq!(rows[2].snap_version, None);
        let c = Counts::of(&rows);
        assert_eq!(c, Counts { changed: 1, removed: 1, added: 1, same: 2 });
        assert!(c.differs());
    }

    #[test]
    fn empty_sides() {
        let snap = ManifestVault::default();
        assert!(diff(&snap, &[]).is_empty());
        let rows = diff(&snap, &[live("a", 1, "x")]);
        assert_eq!(rows[0].change, Change::Added);
        assert!(!Counts::of(&[]).differs());
    }
}
