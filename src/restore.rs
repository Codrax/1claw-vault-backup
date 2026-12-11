// Restore planning: what would be created, overwritten or left alone.
// The plan is pure; apply() does the PUTs.

use crate::api::Client;
use crate::diff::Live;
use crate::snapshot::{SecretData, VaultData, sha256};
use serde_json::{Value, json};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Action {
    Create,
    Overwrite,
    Skip,
}

impl Action {
    pub fn label(self) -> &'static str {
        match self {
            Action::Create => "create",
            Action::Overwrite => "overwrite",
            Action::Skip => "skip",
        }
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct Step {
    pub path: String,
    pub action: Action,
    pub note: String,
}

/// `filter` entries are exact paths, or prefixes ending in '/' or '*'.
/// An empty filter matches everything.
pub fn matches(path: &str, filter: &[String]) -> bool {
    filter.is_empty()
        || filter.iter().map(|f| f.trim()).filter(|f| !f.is_empty()).any(|f| {
            if let Some(p) = f.strip_suffix('*') {
                path.starts_with(p)
            } else if f.ends_with('/') {
                path.starts_with(f)
            } else {
                path == f
            }
        })
}

pub fn parse_filter(s: &str) -> Vec<String> {
    s.split([',', '\n']).map(|p| p.trim().to_string()).filter(|p| !p.is_empty()).collect()
}

pub fn plan(src: &VaultData, live: &[Live], filter: &[String], only_missing: bool) -> Vec<Step> {
    src.secrets
        .iter()
        .filter(|s| matches(&s.path, filter))
        .map(|s| {
            let (action, note) = match live.iter().find(|l| l.path == s.path) {
                None => (Action::Create, format!("v{} from the snapshot", s.version)),
                Some(l) if l.sha256 == sha256(&s.value) => (Action::Skip, "already the same value".to_string()),
                Some(l) if only_missing => (Action::Skip, format!("exists (live v{}), only restoring missing", l.version)),
                Some(l) => (Action::Overwrite, format!("live v{} gets the v{} value as a new version", l.version, s.version)),
            };
            Step { path: s.path.clone(), action, note }
        })
        .collect()
}

pub fn count(steps: &[Step], a: Action) -> usize {
    steps.iter().filter(|s| s.action == a).count()
}

/// PUT body for a backed up secret. An expiry that has already passed is
/// dropped, otherwise the API would refuse it (or store a dead secret).
pub fn body(s: &SecretData, now: chrono::DateTime<chrono::Utc>) -> Value {
    let mut b = json!({ "type": if s.kind.is_empty() { "generic" } else { &s.kind }, "value": s.value });
    if let Some(m) = s.metadata.as_ref().filter(|m| m.is_object()) {
        b["metadata"] = m.clone();
    }
    if let Some(e) = s.expires_at.as_deref().filter(|e| {
        chrono::DateTime::parse_from_rfc3339(e).map(|t| t.with_timezone(&chrono::Utc) > now).unwrap_or(false)
    }) {
        b["expires_at"] = Value::String(e.to_string());
    }
    b
}

pub struct Outcome {
    pub written: usize,
    pub errors: Vec<String>,
}

pub fn apply(c: &mut Client, vault_id: &str, src: &VaultData, steps: &[Step], mut progress: impl FnMut(usize, usize, &str)) -> Outcome {
    let todo: Vec<&Step> = steps.iter().filter(|s| s.action != Action::Skip).collect();
    let now = chrono::Utc::now();
    let mut out = Outcome { written: 0, errors: vec![] };
    for (i, st) in todo.iter().enumerate() {
        progress(i, todo.len(), &st.path);
        let Some(s) = src.secrets.iter().find(|s| s.path == st.path) else { continue };
        match c.put_secret(vault_id, &s.path, &body(s, now)) {
            Ok(_) => out.written += 1,
            Err(e) => out.errors.push(format!("{}: {e}", s.path)),
        }
    }
    progress(todo.len(), todo.len(), "");
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn src() -> VaultData {
        let s = |p: &str, v: &str| SecretData { path: p.into(), kind: "api_key".into(), version: 2, value: v.into(), ..Default::default() };
        VaultData { secrets: vec![s("db/pw", "a"), s("db/user", "b"), s("stripe/key", "c"), s("ci/token", "d")], ..Default::default() }
    }

    fn live(p: &str, v: &str) -> Live {
        Live { path: p.into(), kind: "generic".into(), version: 7, sha256: sha256(v) }
    }

    #[test]
    fn plans_create_overwrite_skip() {
        let l = vec![live("db/pw", "a"), live("db/user", "changed"), live("unrelated", "z")];
        let p = plan(&src(), &l, &[], false);
        let got: Vec<(&str, Action)> = p.iter().map(|s| (s.path.as_str(), s.action)).collect();
        assert_eq!(
            got,
            vec![("db/pw", Action::Skip), ("db/user", Action::Overwrite), ("stripe/key", Action::Create), ("ci/token", Action::Create)]
        );
        assert_eq!(count(&p, Action::Create), 2);
    }

    #[test]
    fn safe_mode_never_overwrites() {
        let l = vec![live("db/user", "changed")];
        let p = plan(&src(), &l, &[], true);
        assert_eq!(count(&p, Action::Overwrite), 0);
        assert_eq!(p[1].action, Action::Skip);
        assert!(p[1].note.contains("only restoring missing"));
    }

    #[test]
    fn path_filters() {
        assert!(matches("db/pw", &[]));
        let f = parse_filter("db/, stripe/key");
        assert_eq!(f, vec!["db/", "stripe/key"]);
        assert!(matches("db/pw", &f));
        assert!(matches("stripe/key", &f));
        assert!(!matches("stripe/key2", &f));
        assert!(matches("ci/token", &parse_filter("ci*")));
        let p = plan(&src(), &[], &f, false);
        assert_eq!(p.len(), 3);
    }

    #[test]
    fn body_drops_past_expiry() {
        let now = chrono::DateTime::parse_from_rfc3339("2026-12-11T00:00:00Z").unwrap().with_timezone(&chrono::Utc);
        let mut s = src().secrets[0].clone();
        s.metadata = Some(json!({"owner": "alex@acme.dev"}));
        s.expires_at = Some("2026-01-01T00:00:00Z".into());
        let b = body(&s, now);
        assert_eq!(b["type"], "api_key");
        assert_eq!(b["value"], "a");
        assert_eq!(b["metadata"]["owner"], "alex@acme.dev");
        assert!(b.get("expires_at").is_none());
        s.expires_at = Some("2027-06-01T00:00:00Z".into());
        s.kind.clear();
        let b = body(&s, now);
        assert_eq!(b["expires_at"], "2027-06-01T00:00:00Z");
        assert_eq!(b["type"], "generic");
    }
}
