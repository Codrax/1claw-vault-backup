// Headless commands, made for cron and CI. No args opens the app.

use crate::api::{Client, Credentials, Vault};
use crate::backup;
use crate::config::{self, LockMode, Settings};
use crate::diff::{self, Counts};
use crate::restore::{self, Action};
use crate::retention::{self, Policy};
use crate::snapshot::{self, Encryption, Key, Lock, Snapshot, VaultData};
use age::secrecy::SecretString;
use std::io::{BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};

// like println!, but a closed pipe (| head) isn't a panic
macro_rules! out {
    ($($t:tt)*) => {{
        let _ = writeln!(std::io::stdout(), $($t)*);
    }};
}

const HELP: &str = "vault-backup: encrypted offline snapshots of 1Claw vaults

usage:
  vault-backup                        open the app
  vault-backup create [options]       back up vaults into one encrypted .claw file
      --vault NAME          only this vault (repeat for more; default: all)
      --all-versions        also keep every older version of each secret
      --recipient age1...   encrypt to an age public key (repeatable)
      --passphrase-env VAR  encrypt with the passphrase in $VAR
      -o, --out DIR         where to write (default: the folder set in the app)
      --no-listing          don't write the unencrypted <file>.json listing
      --strict              exit 3 if any secret couldn't be read
  vault-backup list [DIR]             snapshots in a folder
  vault-backup verify FILE            decrypt and check every hash (offline)
  vault-backup diff FILE [--vault NAME] [--live NAME] [--show-values]
                                      snapshot vs what's in 1Claw now
  vault-backup restore FILE [options]
      --vault NAME          which vault from the snapshot (default: all)
      --to-vault NAME       restore into this vault instead (created if missing)
      --paths p1,p2         only these paths (a trailing / or * is a prefix)
      --only-missing        never overwrite, only put back what's gone
      --dry-run             show the plan and stop
      -y, --yes             don't ask before writing
  vault-backup prune [DIR] --keep N [--daily D] [--dry-run]
                                      keep the newest N (+ one a day for D days)
  vault-backup keygen [-o FILE]       new age key pair for --recipient

opening a snapshot: --identity FILE (age key file) or --passphrase-env VAR.
VAULT_BACKUP_PASSPHRASE and VAULT_BACKUP_IDENTITY (a file path) work too.
1Claw: ONECLAW_API_KEY (1ck_ or ocv_), ONECLAW_BASE_URL, or the key saved
with 'remember me' in the app. Restoring into another org = run restore
with that org's key.";

fn flag(args: &[String], names: &[&str]) -> Option<String> {
    args.iter().position(|a| names.contains(&a.as_str())).and_then(|i| args.get(i + 1).cloned())
}

fn flags(args: &[String], name: &str) -> Vec<String> {
    args.windows(2).filter(|w| w[0] == name).map(|w| w[1].clone()).collect()
}

fn has(args: &[String], names: &[&str]) -> bool {
    args.iter().any(|a| names.contains(&a.as_str()))
}

/// first argument that isn't a flag or a flag's value
fn positional(args: &[String]) -> Option<String> {
    const WITH_VALUE: &[&str] = &[
        "--vault", "--recipient", "--passphrase-env", "-o", "--out", "--identity", "--live", "--to-vault", "--paths", "--keep", "--daily",
    ];
    let mut i = 0;
    while i < args.len() {
        let a = &args[i];
        if WITH_VALUE.contains(&a.as_str()) {
            i += 2;
            continue;
        }
        if !a.starts_with('-') {
            return Some(a.clone());
        }
        i += 1;
    }
    None
}

fn fail(e: &str) -> i32 {
    eprintln!("vault-backup: {e}");
    1
}

fn client(s: &Settings) -> Result<Client, String> {
    let key = s.key().ok_or("no api key: set ONECLAW_API_KEY or use 'remember me' in the app")?;
    let mut c = Client::new(Credentials::new(&s.base(), &key));
    c.login()?;
    Ok(c)
}

fn env_secret(var: &str) -> Result<SecretString, String> {
    let v = std::env::var(var).map_err(|_| format!("${var} is not set"))?;
    if v.is_empty() {
        return Err(format!("${var} is empty"));
    }
    Ok(SecretString::from(v))
}

fn lock_for(s: &Settings, args: &[String]) -> Result<Lock, String> {
    let recips = flags(args, "--recipient");
    if !recips.is_empty() {
        for r in &recips {
            snapshot::parse_recipient(r)?;
        }
        return Ok(Lock::Recipients(recips));
    }
    if let Some(var) = flag(args, &["--passphrase-env"]) {
        return Ok(Lock::Passphrase(env_secret(&var)?));
    }
    if std::env::var("VAULT_BACKUP_PASSPHRASE").is_ok_and(|v| !v.is_empty()) {
        return Ok(Lock::Passphrase(env_secret("VAULT_BACKUP_PASSPHRASE")?));
    }
    if s.lock == LockMode::Recipients && !s.recipients.is_empty() {
        return Ok(Lock::Recipients(s.recipients.clone()));
    }
    Err("how should it be encrypted? pass --recipient age1... or --passphrase-env VAR".into())
}

fn key_for(s: &Settings, args: &[String], bytes: &[u8]) -> Result<Key, String> {
    let read_id = |p: &str| std::fs::read_to_string(config::expand(p)).map(Key::Identity).map_err(|e| format!("{p}: {e}"));
    match snapshot::sniff(bytes) {
        Encryption::Passphrase => {
            let var = flag(args, &["--passphrase-env"]).unwrap_or_else(|| "VAULT_BACKUP_PASSPHRASE".into());
            Ok(Key::Passphrase(env_secret(&var).map_err(|e| format!("this snapshot needs a passphrase: {e}"))?))
        }
        Encryption::Recipients(_) => {
            if let Some(p) = flag(args, &["--identity"]) {
                return read_id(&p);
            }
            if let Ok(p) = std::env::var("VAULT_BACKUP_IDENTITY") {
                return read_id(&p);
            }
            if !s.identity_path.is_empty() {
                return read_id(&s.identity_path);
            }
            Err("this snapshot is locked to an age key: pass --identity FILE".into())
        }
        Encryption::Unknown => Err("not a snapshot file (no age header)".into()),
    }
}

fn load(s: &Settings, args: &[String]) -> Result<(PathBuf, Snapshot), String> {
    let file = positional(args).ok_or("which snapshot file?")?;
    let path = config::expand(&file);
    let bytes = std::fs::read(&path).map_err(|e| format!("{file}: {e}"))?;
    let key = key_for(s, args, &bytes)?;
    Ok((path, snapshot::open(&bytes, &key)?))
}

fn out_dir(s: &Settings, args: &[String]) -> PathBuf {
    config::expand(&flag(args, &["-o", "--out"]).or_else(|| positional(args)).unwrap_or_else(|| s.backup_dir.clone()))
}

pub fn run(args: &[String]) -> Option<i32> {
    let cmd = args.get(1)?.as_str();
    let rest = &args[2..];
    let s = Settings::load();
    let r = match cmd {
        "-h" | "--help" | "help" => {
            out!("{HELP}");
            Ok(0)
        }
        "-V" | "--version" => {
            out!("vault-backup {}", env!("CARGO_PKG_VERSION"));
            Ok(0)
        }
        "create" => create(&s, rest),
        "list" | "ls" => list(&s, rest),
        "verify" => verify(&s, rest),
        "diff" => diff_cmd(&s, rest),
        "restore" => restore_cmd(&s, rest),
        "prune" => prune(&s, rest),
        "keygen" => keygen(rest),
        other => Err(format!("unknown command '{other}', see --help")),
    };
    Some(r.unwrap_or_else(|e| fail(&e)))
}

fn create(s: &Settings, args: &[String]) -> Result<i32, String> {
    let lock = lock_for(s, args)?;
    let dir = config::expand(&flag(args, &["-o", "--out"]).unwrap_or_else(|| s.backup_dir.clone()));
    let mut c = client(s)?;
    let vaults = backup::pick(&c.vaults()?, &flags(args, "--vault"))?;
    if vaults.is_empty() {
        return Err("no vaults to back up".into());
    }
    let tty = std::io::stderr().is_terminal();
    let mut progress = |done: usize, total: usize, what: &str| {
        if tty && total > 0 {
            eprint!("\r\x1b[2K[{done}/{total}] {what}");
        }
    };
    let snap = backup::collect(&mut c, &vaults, has(args, &["--all-versions"]), &mut progress)?;
    if tty {
        eprint!("\r\x1b[2K");
    }
    let everything = flags(args, "--vault").is_empty();
    let path = snapshot::write(&dir, &snap, &lock, !has(args, &["--no-listing"]), everything)?;
    let skipped: Vec<_> = snap.manifest.iter().flat_map(|m| m.skipped.iter().map(move |k| (m.name.clone(), k))).collect();
    for (v, k) in &skipped {
        eprintln!("skipped {v}/{}: {}", k.path, k.reason);
    }
    eprintln!(
        "{} vault{}, {} secrets, {} versions, {}, {}",
        snap.vaults.len(),
        if snap.vaults.len() == 1 { "" } else { "s" },
        snap.secret_count(),
        snap.version_count(),
        snapshot::lock_kind(&lock).label(),
        snapshot::human_size(std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0))
    );
    out!("{}", path.display());
    Ok(if has(args, &["--strict"]) && !skipped.is_empty() { 3 } else { 0 })
}

fn list(s: &Settings, args: &[String]) -> Result<i32, String> {
    let dir = out_dir(s, args);
    let files = snapshot::scan(&dir)?;
    if files.is_empty() {
        eprintln!("no snapshots in {}", config::tilde(&dir.to_string_lossy()));
        return Ok(0);
    }
    out!("{:<17} {:<11} {:>7} {:>9}  {:<36} {}", "created (utc)", "encrypted", "secrets", "size", "file", "vaults");
    for f in files {
        let (n, vaults) = match &f.listing {
            Some(l) => (l.secrets.to_string(), l.vaults.iter().map(|v| v.name.as_str()).collect::<Vec<_>>().join(",")),
            None => ("?".into(), "?".into()),
        };
        out!(
            "{:<17} {:<11} {:>7} {:>9}  {:<36} {}",
            f.created.format("%Y-%m-%d %H:%M"),
            f.encryption.label(),
            n,
            snapshot::human_size(f.size),
            f.name,
            vaults
        );
    }
    Ok(0)
}

fn verify(s: &Settings, args: &[String]) -> Result<i32, String> {
    let (path, snap) = load(s, args)?;
    let r = snapshot::verify(&snap);
    let name = path.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
    for p in &r.problems {
        out!("✖ {p}");
    }
    if r.ok() {
        out!(
            "ok {name}: {} vault(s), {} secrets, {} versions, every hash matches{}",
            r.vaults,
            r.secrets,
            r.versions,
            if r.skipped > 0 { format!(" ({} were skipped at backup time)", r.skipped) } else { String::new() }
        );
        Ok(0)
    } else {
        out!("{name}: {} problem(s)", r.problems.len());
        Ok(1)
    }
}

/// live vault for a snapshot vault: same id, else same name
fn live_match<'a>(all: &'a [Vault], v: &VaultData) -> Option<&'a Vault> {
    all.iter().find(|x| x.id == v.id).or_else(|| all.iter().find(|x| x.name == v.name))
}

fn chosen<'a>(snap: &'a Snapshot, args: &[String]) -> Result<Vec<&'a VaultData>, String> {
    match flag(args, &["--vault"]) {
        Some(n) => Ok(vec![snap.vault(&n).ok_or_else(|| format!("no vault '{n}' in this snapshot"))?]),
        None => Ok(snap.vaults.iter().collect()),
    }
}

fn diff_cmd(s: &Settings, args: &[String]) -> Result<i32, String> {
    let (_, snap) = load(s, args)?;
    let picked = chosen(&snap, args)?;
    let mut c = client(s)?;
    let all = c.vaults()?;
    let mut any = false;
    for v in picked {
        let target = match flag(args, &["--live"]) {
            Some(n) => all.iter().find(|x| x.name == n || x.id == n),
            None => live_match(&all, v),
        };
        let Some(target) = target else {
            out!("{}: no such vault in 1Claw now (all {} secrets would be restored)", v.name, v.secrets.len());
            any = true;
            continue;
        };
        let (live, skipped) = backup::live_state(&mut c, &target.id, &mut |_, _, _| {})?;
        let m = snap.manifest.iter().find(|m| m.id == v.id && m.name == v.name).ok_or("snapshot manifest is incomplete, run verify")?;
        let rows = diff::diff(m, &live);
        let n = Counts::of(&rows);
        out!(
            "{} -> {}: {} changed, {} deleted since, {} new since, {} same",
            v.name, target.name, n.changed, n.removed, n.added, n.same
        );
        for r in rows.iter().filter(|r| r.change != diff::Change::Same) {
            let ver = match (r.snap_version, r.live_version) {
                (Some(a), Some(b)) => format!("v{a} -> v{b}"),
                (Some(a), None) => format!("v{a}"),
                (None, Some(b)) => format!("live v{b}"),
                _ => String::new(),
            };
            out!("  {} {:<40} {:<14} {}", r.change.sign(), r.path, r.change.label(), ver);
            if has(args, &["--show-values"])
                && let Some(d) = v.secrets.iter().find(|d| d.path == r.path)
            {
                out!("      snapshot: {}", d.value);
            }
        }
        for k in skipped {
            out!("  ? {:<40} couldn't read live value: {}", k.path, k.reason);
        }
        any |= n.differs();
    }
    // like diff(1): 0 = same, 1 = differences
    Ok(if any { 1 } else { 0 })
}

fn confirm(q: &str) -> bool {
    eprint!("{q} [y/N] ");
    let _ = std::io::stderr().flush();
    let mut line = String::new();
    let _ = std::io::stdin().lock().read_line(&mut line);
    matches!(line.trim(), "y" | "Y" | "yes")
}

fn restore_cmd(s: &Settings, args: &[String]) -> Result<i32, String> {
    let (_, snap) = load(s, args)?;
    let picked = chosen(&snap, args)?;
    let to = flag(args, &["--to-vault"]);
    if to.is_some() && picked.len() > 1 {
        return Err("--to-vault needs a single source vault, add --vault NAME".into());
    }
    let filter = flag(args, &["--paths"]).map(|p| restore::parse_filter(&p)).unwrap_or_default();
    let only_missing = has(args, &["--only-missing"]);
    let dry = has(args, &["--dry-run"]);
    let mut c = client(s)?;
    let all = c.vaults()?;

    // plan everything first, write nothing until it's all known
    let mut plans = vec![];
    for v in picked {
        let target = match &to {
            Some(n) => all.iter().find(|x| &x.name == n || &x.id == n),
            None => live_match(&all, v),
        };
        let target_name = to.clone().unwrap_or_else(|| v.name.clone());
        let live = match target {
            Some(t) => backup::live_state(&mut c, &t.id, &mut |_, _, _| {})?.0,
            None => vec![],
        };
        let steps = restore::plan(v, &live, &filter, only_missing);
        out!(
            "{} -> {}{}: {} create, {} overwrite, {} skip",
            v.name,
            target_name,
            if target.is_none() { " (new vault)" } else { "" },
            restore::count(&steps, Action::Create),
            restore::count(&steps, Action::Overwrite),
            restore::count(&steps, Action::Skip)
        );
        for st in &steps {
            out!("  {:<9} {:<40} {}", st.action.label(), st.path, st.note);
        }
        plans.push((v, target.cloned(), target_name, steps));
    }
    let writes: usize = plans.iter().map(|p| p.3.iter().filter(|s| s.action != Action::Skip).count()).sum();
    if writes == 0 {
        out!("nothing to write");
        return Ok(0);
    }
    if dry {
        out!("dry run, {writes} secret(s) would be written");
        return Ok(0);
    }
    if !has(args, &["-y", "--yes"]) {
        if !std::io::stdin().is_terminal() {
            return Err("not a terminal: add --yes to write, or --dry-run to only look".into());
        }
        if !confirm(&format!("write {writes} secret(s)?")) {
            out!("nothing written");
            return Ok(1);
        }
    }
    let mut errors = 0;
    for (v, target, name, steps) in plans {
        let id = match target {
            Some(t) => t.id,
            None => c.create_vault(&name, &format!("restored by vault-backup from {}", v.name))?.id,
        };
        let out = restore::apply(&mut c, &id, v, &steps, |_, _, _| {});
        out!("{name}: wrote {}", out.written);
        for e in &out.errors {
            out!("  ✖ {e}");
        }
        errors += out.errors.len();
    }
    Ok(if errors > 0 { 1 } else { 0 })
}

fn prune(s: &Settings, args: &[String]) -> Result<i32, String> {
    let dir = out_dir(s, args);
    let num = |f: &str| flag(args, &[f]).map(|v| v.parse::<u32>().map_err(|_| format!("{f} takes a number"))).transpose();
    let keep = num("--keep")?;
    let daily = num("--daily")?;
    if keep.is_none() && daily.is_none() {
        return Err("prune needs --keep N and/or --daily D".into());
    }
    let p = Policy { keep_last: keep.unwrap_or(0) as usize, daily_days: daily.unwrap_or(0) };
    let files = snapshot::scan(&dir)?;
    let times: Vec<_> = files.iter().map(|f| f.created).collect();
    let gone = retention::to_prune(&times, p, chrono::Utc::now());
    let dry = has(args, &["--dry-run"]);
    for &i in &gone {
        let f = &files[i];
        if dry {
            out!("would delete {}", f.name);
        } else {
            remove_snapshot(&f.path).map_err(|e| format!("{}: {e}", f.name))?;
            out!("deleted {}", f.name);
        }
    }
    eprintln!("{} kept, {} {}", files.len() - gone.len(), gone.len(), if dry { "to delete" } else { "deleted" });
    Ok(0)
}

pub fn remove_snapshot(p: &Path) -> std::io::Result<()> {
    std::fs::remove_file(p)?;
    let side = snapshot::listing_path(p);
    if side.exists() {
        std::fs::remove_file(side)?;
    }
    Ok(())
}

fn keygen(args: &[String]) -> Result<i32, String> {
    let (text, public) = snapshot::keygen();
    match flag(args, &["-o", "--out"]) {
        Some(f) => {
            let p = config::expand(&f);
            if p.exists() {
                return Err(format!("{f} already exists"));
            }
            snapshot::write_private(&p, text.as_bytes())?;
            eprintln!("private key written to {f} - keep it offline");
        }
        None => print!("{text}"),
    }
    eprintln!("public key: {public}");
    Ok(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn positional_skips_flag_values() {
        assert_eq!(positional(&a(&["--vault", "prod", "snap.claw", "--dry-run"])), Some("snap.claw".into()));
        assert_eq!(positional(&a(&["--keep", "7"])), None);
        assert_eq!(flags(&a(&["--vault", "a", "--x", "--vault", "b"]), "--vault"), a(&["a", "b"]));
    }
}
