use crate::api::{Client, Credentials, Vault};
use crate::backup;
use crate::config::{self, LockMode, Settings};
use crate::diff::{self, Row};
use crate::restore::{self, Step};
use crate::snapshot::{self, FileInfo, Key, Lock, Report, Skipped, Snapshot};
use crate::theme::{self, Role, chip, dialog, field_label};
use age::secrecy::SecretString;
use eframe::egui::{self, Color32, CornerRadius, Margin, RichText};
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Clone, PartialEq)]
pub enum View {
    New,
    Snapshot(PathBuf),
    Retention,
}

#[derive(Clone, Copy, PartialEq)]
pub enum Tab {
    Contents,
    Diff,
    Restore,
    Verify,
}

pub enum Msg {
    Connected(Result<(Client, Vec<Vault>), String>),
    Vaults(Vec<Vault>),
    Counts(Vec<(String, usize)>),
    Progress(usize, usize, String),
    Created(Result<(PathBuf, usize), String>),
    Opened(PathBuf, Result<Snapshot, String>),
    Diffed(DiffResult),
    Planned(PlanResult),
    Restored { written: usize, errors: Vec<String> },
    Error(String),
    Done,
}

pub struct Toast {
    pub text: String,
    pub error: bool,
    pub at: Instant,
}

pub struct Account {
    pub open: bool,
    pub key: String,
    pub error: Option<String>,
    pub busy: bool,
}

pub struct DiffResult {
    pub file: PathBuf,
    pub vault: String,
    pub target: String,
    pub rows: Vec<Row>,
    pub skipped: Vec<Skipped>,
}

pub struct PlanResult {
    pub file: PathBuf,
    pub vault: String,
    /// None = vault doesn't exist yet and will be created
    pub target: Option<Vault>,
    pub target_name: String,
    pub steps: Vec<Step>,
}

/// New-snapshot form. Passphrases live here only while typed.
pub struct NewForm {
    pub picked: HashSet<String>,
    pub passphrase: String,
    pub confirm: String,
    pub recipients: String,
}

#[derive(Default)]
pub struct Unlock {
    pub passphrase: String,
    pub busy: bool,
    pub error: Option<String>,
}

/// Restore form for the open snapshot.
#[derive(Default)]
pub struct RestoreForm {
    pub vault: String,
    /// "" = same vault as in the snapshot
    pub target: String,
    pub new_name: String,
    pub only_missing: bool,
    pub paths: HashSet<String>,
    pub plan: Option<PlanResult>,
    pub confirm: bool,
    pub result: Option<(usize, Vec<String>)>,
}

pub const NEW_VAULT: &str = "\u{0}new";

pub struct App {
    pub settings: Settings,
    pub client: Option<Arc<Mutex<Client>>>,
    pub account: Account,
    pub tx: Sender<Msg>,
    rx: Receiver<Msg>,
    pub ctx: egui::Context,
    pub busy: usize,

    pub vaults: Vec<Vault>,
    pub counts: HashMap<String, usize>,
    pub files: Vec<FileInfo>,
    pub scan_error: Option<String>,

    pub view: View,
    pub tab: Tab,
    pub form: NewForm,
    pub progress: Option<(usize, usize, String)>,
    pub creating: bool,
    pub keygen: Option<(String, String, String)>,

    /// decrypted snapshots, memory only
    pub open: HashMap<PathBuf, Snapshot>,
    pub reports: HashMap<PathBuf, Report>,
    pub unlock: Unlock,
    pub revealed: HashSet<(String, String)>,
    pub diff_vault: String,
    pub diff_live: String,
    pub diffs: HashMap<(PathBuf, String), DiffResult>,
    pub restore: RestoreForm,
    pub prune_confirm: bool,
    pub toast: Option<Toast>,
    sized: bool,
}

impl App {
    pub fn new(cc: &eframe::CreationContext) -> Self {
        let settings = Settings::load();
        theme::apply(&cc.egui_ctx, settings.seed, settings.dark);
        let (tx, rx) = channel();
        let recipients = settings.recipients.join("\n");
        let mut app = Self {
            settings,
            client: None,
            account: Account { open: false, key: String::new(), error: None, busy: false },
            tx,
            rx,
            ctx: cc.egui_ctx.clone(),
            busy: 0,
            vaults: vec![],
            counts: HashMap::new(),
            files: vec![],
            scan_error: None,
            view: View::New,
            tab: Tab::Contents,
            form: NewForm { picked: HashSet::new(), passphrase: String::new(), confirm: String::new(), recipients },
            progress: None,
            creating: false,
            keygen: None,
            open: HashMap::new(),
            reports: HashMap::new(),
            unlock: Unlock::default(),
            revealed: HashSet::new(),
            diff_vault: String::new(),
            diff_live: String::new(),
            diffs: HashMap::new(),
            restore: RestoreForm::default(),
            prune_confirm: false,
            toast: None,
            sized: false,
        };
        app.rescan();
        match app.settings.key() {
            Some(k) => app.connect(k, false),
            None => app.account.open = true,
        }
        app
    }

    pub fn info(&mut self, t: impl Into<String>) {
        self.toast = Some(Toast { text: t.into(), error: false, at: Instant::now() });
    }

    pub fn error(&mut self, t: impl Into<String>) {
        self.toast = Some(Toast { text: t.into(), error: true, at: Instant::now() });
    }

    pub fn backup_dir(&self) -> PathBuf {
        config::expand(&self.settings.backup_dir)
    }

    pub fn rescan(&mut self) {
        match snapshot::scan(&self.backup_dir()) {
            Ok(f) => {
                self.files = f;
                self.scan_error = None;
            }
            Err(_) if !self.backup_dir().exists() => {
                self.files.clear();
                self.scan_error = None;
            }
            Err(e) => {
                self.files.clear();
                self.scan_error = Some(e);
            }
        }
    }

    pub fn file(&self, p: &PathBuf) -> Option<&FileInfo> {
        self.files.iter().find(|f| &f.path == p)
    }

    pub fn connect(&mut self, key: String, from_form: bool) {
        if from_form {
            self.settings.api_key = if self.settings.remember { key.trim().to_string() } else { String::new() };
            self.settings.save();
        }
        self.account.busy = true;
        self.account.error = None;
        let creds = Credentials::new(&self.settings.base(), &key);
        let (tx, ctx) = (self.tx.clone(), self.ctx.clone());
        std::thread::spawn(move || {
            let mut c = Client::new(creds);
            let r = c.login().and_then(|_| c.vaults());
            let _ = tx.send(Msg::Connected(r.map(|v| (c, v))));
            ctx.request_repaint();
        });
    }

    /// Run something against 1Claw on a worker thread.
    pub fn bg(&mut self, f: impl FnOnce(&mut Client, &Sender<Msg>) -> Vec<Msg> + Send + 'static) {
        let Some(c) = self.client.clone() else {
            self.account.open = true;
            return;
        };
        self.busy += 1;
        let (tx, ctx) = (self.tx.clone(), self.ctx.clone());
        std::thread::spawn(move || {
            let msgs = f(&mut c.lock().unwrap(), &tx);
            for m in msgs {
                let _ = tx.send(m);
            }
            let _ = tx.send(Msg::Done);
            ctx.request_repaint();
        });
    }

    fn progress_sink(tx: &Sender<Msg>, ctx: egui::Context) -> impl FnMut(usize, usize, &str) {
        let tx = tx.clone();
        let mut last = Instant::now() - Duration::from_secs(1);
        move |d, t, s| {
            if last.elapsed() > Duration::from_millis(40) || d == t {
                last = Instant::now();
                let _ = tx.send(Msg::Progress(d, t, s.to_string()));
                ctx.request_repaint();
            }
        }
    }

    pub fn lock(&self) -> Result<Lock, String> {
        match self.settings.lock {
            LockMode::Passphrase => {
                if self.form.passphrase.chars().count() < 8 {
                    return Err("use a passphrase of at least 8 characters".into());
                }
                if self.form.passphrase != self.form.confirm {
                    return Err("the two passphrases don't match".into());
                }
                Ok(Lock::Passphrase(SecretString::from(self.form.passphrase.clone())))
            }
            LockMode::Recipients => {
                let r: Vec<String> = self.form.recipients.split_whitespace().map(str::to_string).collect();
                if r.is_empty() {
                    return Err("add at least one age1... public key".into());
                }
                for k in &r {
                    snapshot::parse_recipient(k)?;
                }
                Ok(Lock::Recipients(r))
            }
        }
    }

    pub fn picked_vaults(&self) -> Vec<Vault> {
        self.vaults.iter().filter(|v| self.form.picked.contains(&v.id)).cloned().collect()
    }

    pub fn create(&mut self) {
        let lock = match self.lock() {
            Ok(l) => l,
            Err(e) => return self.error(e),
        };
        let vaults = self.picked_vaults();
        if vaults.is_empty() {
            return self.error("pick at least one vault");
        }
        if let Lock::Recipients(r) = &lock {
            self.settings.recipients = r.clone();
        }
        self.settings.save();
        let everything = vaults.len() == self.vaults.len();
        let (dir, all, listing) = (self.backup_dir(), self.settings.all_versions, self.settings.write_listing);
        self.creating = true;
        self.progress = Some((0, 0, "listing secrets".into()));
        let ctx = self.ctx.clone();
        self.bg(move |c, tx| {
            let mut p = Self::progress_sink(tx, ctx);
            let r = backup::collect(c, &vaults, all, &mut p).and_then(|snap| {
                let skipped = snap.manifest.iter().map(|m| m.skipped.len()).sum();
                snapshot::write(&dir, &snap, &lock, listing, everything).map(|p| (p, skipped))
            });
            vec![Msg::Created(r)]
        });
    }

    pub fn open_snapshot(&mut self, path: PathBuf) {
        let key = match self.file(&path).map(|f| f.encryption.clone()) {
            Some(snapshot::Encryption::Passphrase) => Key::Passphrase(SecretString::from(self.unlock.passphrase.clone())),
            _ => match std::fs::read_to_string(config::expand(&self.settings.identity_path)) {
                Ok(t) => Key::Identity(t),
                Err(e) => {
                    self.unlock.error = Some(format!("can't read the key file: {e}"));
                    return;
                }
            },
        };
        self.unlock.busy = true;
        self.unlock.error = None;
        let (tx, ctx) = (self.tx.clone(), self.ctx.clone());
        std::thread::spawn(move || {
            let r = std::fs::read(&path).map_err(|e| e.to_string()).and_then(|b| snapshot::open(&b, &key));
            let _ = tx.send(Msg::Opened(path, r));
            ctx.request_repaint();
        });
    }

    pub fn run_diff(&mut self, file: PathBuf) {
        let Some(snap) = self.open.get(&file) else { return };
        let Some(m) = snap.manifest.iter().find(|m| m.name == self.diff_vault).cloned() else { return };
        let target = self
            .vaults
            .iter()
            .find(|v| v.id == self.diff_live)
            .or_else(|| self.vaults.iter().find(|v| v.id == m.id))
            .or_else(|| self.vaults.iter().find(|v| v.name == m.name))
            .cloned();
        let Some(target) = target else {
            return self.error(format!("no live vault called {} - pick one to compare with", m.name));
        };
        self.progress = Some((0, 0, format!("reading {}", target.name)));
        let ctx = self.ctx.clone();
        self.bg(move |c, tx| {
            let mut p = Self::progress_sink(tx, ctx);
            match backup::live_state(c, &target.id, &mut p) {
                Ok((live, skipped)) => {
                    let rows = diff::diff(&m, &live);
                    vec![Msg::Diffed(DiffResult { file, vault: m.name.clone(), target: target.name.clone(), rows, skipped })]
                }
                Err(e) => vec![Msg::Error(e)],
            }
        });
    }

    pub fn restore_target(&self) -> (Option<Vault>, String) {
        let r = &self.restore;
        if r.target == NEW_VAULT {
            let name = r.new_name.trim().to_string();
            return (self.vaults.iter().find(|v| v.name == name).cloned(), name);
        }
        if !r.target.is_empty() {
            if let Some(v) = self.vaults.iter().find(|v| v.id == r.target) {
                return (Some(v.clone()), v.name.clone());
            }
        }
        let src = self.vault_in_open(&r.vault);
        let v = src.and_then(|(id, name)| self.vaults.iter().find(|v| v.id == id).or_else(|| self.vaults.iter().find(|v| v.name == name)));
        (v.cloned(), r.vault.clone())
    }

    fn vault_in_open(&self, name: &str) -> Option<(String, String)> {
        let View::Snapshot(p) = &self.view else { return None };
        self.open.get(p)?.vault(name).map(|v| (v.id.clone(), v.name.clone()))
    }

    pub fn plan_restore(&mut self, file: PathBuf) {
        let Some(src) = self.open.get(&file).and_then(|s| s.vault(&self.restore.vault)).cloned() else { return };
        let (target, target_name) = self.restore_target();
        if target_name.is_empty() {
            return self.error("name the new vault");
        }
        let filter: Vec<String> = self.restore.paths.iter().cloned().collect();
        if filter.is_empty() {
            return self.error("pick at least one path");
        }
        let only_missing = self.restore.only_missing;
        self.restore.plan = None;
        self.restore.result = None;
        self.progress = Some((0, 0, format!("reading {target_name}")));
        let ctx = self.ctx.clone();
        self.bg(move |c, tx| {
            let live = match &target {
                Some(t) => match backup::live_state(c, &t.id, &mut Self::progress_sink(tx, ctx)) {
                    Ok((l, _)) => l,
                    Err(e) => return vec![Msg::Error(e)],
                },
                None => vec![],
            };
            let steps = restore::plan(&src, &live, &filter, only_missing);
            vec![Msg::Planned(PlanResult { file, vault: src.name.clone(), target, target_name, steps })]
        });
    }

    pub fn apply_restore(&mut self) {
        let Some(plan) = self.restore.plan.as_ref() else { return };
        let Some(src) = self.open.get(&plan.file).and_then(|s| s.vault(&plan.vault)).cloned() else { return };
        let (steps, target, name) = (plan.steps.clone(), plan.target.clone(), plan.target_name.clone());
        self.progress = Some((0, 0, "restoring".into()));
        let ctx = self.ctx.clone();
        self.bg(move |c, tx| {
            let id = match target {
                Some(t) => t.id,
                None => match c.create_vault(&name, &format!("restored by vault-backup from {}", src.name)) {
                    Ok(v) => v.id,
                    Err(e) => return vec![Msg::Error(format!("couldn't create {name}: {e}"))],
                },
            };
            let mut p = Self::progress_sink(tx, ctx);
            let out = restore::apply(c, &id, &src, &steps, &mut p);
            let mut msgs = vec![Msg::Restored { written: out.written, errors: out.errors }];
            // a new vault may exist now, and counts changed
            if let Ok(v) = c.vaults() {
                msgs.push(Msg::Vaults(v));
            }
            msgs
        });
    }

    pub fn load_counts(&mut self) {
        let vaults = self.vaults.clone();
        self.bg(move |c, _| {
            let counts = vaults.iter().filter_map(|v| c.secrets(&v.id).ok().map(|s| (v.id.clone(), s.len()))).collect();
            vec![Msg::Counts(counts)]
        });
    }

    pub fn select(&mut self, p: PathBuf) {
        if self.view != View::Snapshot(p.clone()) {
            self.unlock = Unlock::default();
            self.restore = RestoreForm::default();
            self.revealed.clear();
            self.diff_vault.clear();
            self.diff_live.clear();
            self.tab = Tab::Contents;
        }
        self.view = View::Snapshot(p);
    }

    fn handle(&mut self, m: Msg) {
        match m {
            Msg::Connected(Ok((client, vaults))) => {
                self.client = Some(Arc::new(Mutex::new(client)));
                let first = self.vaults.is_empty();
                self.vaults = vaults;
                if first {
                    self.form.picked = self.vaults.iter().map(|v| v.id.clone()).collect();
                    self.info(format!("Connected · {} vaults", self.vaults.len()));
                }
                self.account = Account { open: false, key: String::new(), error: None, busy: false };
                self.load_counts();
            }
            Msg::Connected(Err(e)) => {
                self.account.busy = false;
                self.account.error = Some(e);
                self.account.open = true;
            }
            Msg::Vaults(v) => {
                self.vaults = v;
                self.load_counts();
            }
            Msg::Counts(c) => self.counts.extend(c),
            Msg::Progress(d, t, s) => self.progress = Some((d, t, s)),
            Msg::Created(r) => {
                self.creating = false;
                self.progress = None;
                match r {
                    Ok((p, skipped)) => {
                        self.form.passphrase.clear();
                        self.form.confirm.clear();
                        self.rescan();
                        let name = p.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
                        if skipped > 0 {
                            self.error(format!("Saved {name}, but {skipped} secret(s) couldn't be read - see the snapshot"));
                        } else {
                            self.info(format!("Saved {name}"));
                        }
                        self.select(p);
                    }
                    Err(e) => self.error(format!("Backup failed: {e}")),
                }
            }
            Msg::Opened(p, r) => {
                self.unlock.busy = false;
                match r {
                    Ok(s) => {
                        self.unlock.passphrase.clear();
                        self.reports.insert(p.clone(), snapshot::verify(&s));
                        if let Some(v) = s.vaults.first() {
                            self.diff_vault = v.name.clone();
                            self.restore.vault = v.name.clone();
                            self.restore.paths = v.secrets.iter().map(|x| x.path.clone()).collect();
                        }
                        self.open.insert(p, s);
                    }
                    Err(e) => self.unlock.error = Some(e),
                }
            }
            Msg::Diffed(d) => {
                self.progress = None;
                self.diffs.insert((d.file.clone(), d.vault.clone()), d);
            }
            Msg::Planned(p) => {
                self.progress = None;
                self.restore.plan = Some(p);
            }
            Msg::Restored { written, errors } => {
                self.progress = None;
                if errors.is_empty() {
                    self.info(format!("✔ Restored {written} secret(s)"));
                } else {
                    self.error(format!("Restored {written}, {} failed", errors.len()));
                }
                self.restore.result = Some((written, errors));
                self.restore.plan = None;
                // what was diffed before is stale now
                self.diffs.clear();
            }
            Msg::Error(e) => {
                self.progress = None;
                self.creating = false;
                self.error(e);
            }
            Msg::Done => self.busy = self.busy.saturating_sub(1),
        }
    }

    // --- chrome ---

    fn top_bar(&mut self, ctx: &egui::Context) {
        let sc = theme::scheme(ctx);
        egui::TopBottomPanel::top("top")
            .show_separator_line(false)
            .exact_height(60.0)
            .frame(sc.panel(sc.surface_container_low).inner_margin(Margin::symmetric(16, 0)))
            .show(ctx, |ui| {
                ui.horizontal_centered(|ui| {
                    crate::ui::vault_tile(ui, &sc, 36.0);
                    ui.label(RichText::new("Vault Backup").size(19.0).color(sc.on_surface));
                    ui.label(RichText::new("for 1Claw").color(sc.on_surface_variant));
                    ui.allocate_ui_with_layout(egui::vec2(ui.available_width(), 40.0), egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        ui.menu_button(RichText::new("🎨").size(16.0).color(sc.on_surface_variant), |ui| self.palette_menu(ui, ctx));
                        if self.client.is_some() {
                            let b = egui::Button::new(RichText::new("✔  1Claw connected").color(sc.on_success_container))
                                .fill(sc.success_container)
                                .corner_radius(CornerRadius::same(18))
                                .min_size(egui::vec2(0.0, 34.0));
                            if ui.add(b).clicked() {
                                self.account.open = true;
                            }
                        } else if ui.add(sc.filled("🔑  Connect 1Claw").min_size(egui::vec2(0.0, 36.0))).clicked() {
                            self.account.open = true;
                        }
                        if self.busy > 0 || self.account.busy || self.unlock.busy {
                            ui.add(egui::Spinner::new().color(sc.primary));
                        }
                    });
                });
            });
    }

    fn palette_menu(&mut self, ui: &mut egui::Ui, ctx: &egui::Context) {
        let sc = theme::scheme(ctx);
        ui.label(RichText::new("Color").small().color(sc.on_surface_variant));
        ui.horizontal(|ui| {
            let amber = ([0xC7, 0x8A, 0x00], "Vault gold");
            for (seed, name) in std::iter::once(&amber).chain(theme::SEEDS.iter()) {
                let c = Color32::from_rgb(seed[0], seed[1], seed[2]);
                if theme::swatch(ui, c, *seed == self.settings.seed, sc.on_surface).on_hover_text(*name).clicked() {
                    self.settings.seed = *seed;
                    theme::apply(ctx, self.settings.seed, self.settings.dark);
                    self.settings.save();
                }
            }
        });
        ui.horizontal(|ui| {
            for (dark, lab) in [(false, "☀ Light"), (true, "🌙 Dark")] {
                if ui.selectable_label(self.settings.dark == dark, lab).clicked() {
                    self.settings.dark = dark;
                    theme::apply(ctx, self.settings.seed, dark);
                    self.settings.save();
                }
            }
        });
    }

    fn account_dialog(&mut self, ctx: &egui::Context) {
        if !self.account.open {
            return;
        }
        let sc = theme::scheme(ctx);
        let mut close = ctx.input(|i| i.key_pressed(egui::Key::Escape));
        let mut go = None;
        let mut disconnect = false;
        dialog(ctx, "1Claw account", |ui| {
            ui.set_width(430.0);
            if self.client.is_some() {
                ui.horizontal(|ui| {
                    chip(ui, &sc, "connected", Role::Success);
                    ui.label(RichText::new(format!("{} vaults", self.vaults.len())).color(sc.on_surface_variant));
                });
                ui.add_space(14.0);
                ui.allocate_ui_with_layout(egui::vec2(ui.available_width(), 40.0), egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.add(sc.filled("Done")).clicked() {
                        close = true;
                    }
                    if ui.add(sc.text_button("Disconnect", sc.error)).clicked() {
                        disconnect = true;
                    }
                });
                return;
            }
            ui.label(
                RichText::new("Backups, diffs and restores read from 1Claw. Verifying a snapshot works offline.").color(sc.on_surface_variant),
            );
            ui.add_space(10.0);
            field_label(ui, &sc, "API key");
            let r = ui.add(
                egui::TextEdit::singleline(&mut self.account.key)
                    .password(true)
                    .hint_text("1ck_... or ocv_...")
                    .margin(Margin::symmetric(14, 10))
                    .desired_width(f32::INFINITY),
            );
            ui.checkbox(&mut self.settings.remember, "Remember me")
                .on_hover_text("Keeps the key in the settings file (plain text, readable only by you).");
            egui::CollapsingHeader::new(RichText::new("Advanced").color(sc.on_surface_variant)).show(ui, |ui| {
                field_label(ui, &sc, "API base URL");
                ui.add(egui::TextEdit::singleline(&mut self.settings.base_url).margin(Margin::symmetric(14, 10)).desired_width(f32::INFINITY));
            });
            if let Some(e) = &self.account.error {
                ui.add_space(6.0);
                egui::Frame::new().fill(sc.error_container).corner_radius(CornerRadius::same(12)).inner_margin(Margin::symmetric(12, 8)).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(RichText::new(format!("⚠ {e}")).color(sc.on_error_container));
                });
            }
            ui.add_space(12.0);
            ui.allocate_ui_with_layout(egui::vec2(ui.available_width(), 40.0), egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let ok = !self.account.key.trim().is_empty() && !self.account.busy;
                let enter = r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                if (ui.add_enabled(ok, sc.filled(if self.account.busy { "Connecting..." } else { "Connect" })).clicked() || enter) && ok {
                    go = Some(self.account.key.clone());
                }
                if ui.add(sc.text_button("Not now", sc.primary)).clicked() {
                    close = true;
                }
            });
        });
        if let Some(k) = go {
            self.connect(k, true);
        }
        if disconnect {
            self.client = None;
            self.vaults.clear();
            self.counts.clear();
            self.settings.api_key.clear();
            self.settings.save();
        }
        if close {
            self.account.open = false;
            self.settings.save();
        }
    }

    fn snackbar(&mut self, ctx: &egui::Context) {
        let Some(t) = &self.toast else { return };
        if t.at.elapsed() >= Duration::from_secs(if t.error { 8 } else { 5 }) {
            self.toast = None;
            return;
        }
        ctx.request_repaint_after(Duration::from_millis(250));
        let sc = theme::scheme(ctx);
        let (bg, fg) = if t.error { (sc.error_container, sc.on_error_container) } else { (sc.on_surface, sc.surface) };
        let mut dismiss = false;
        egui::Area::new(egui::Id::new("snackbar"))
            .anchor(egui::Align2::CENTER_BOTTOM, [0.0, -20.0])
            .order(egui::Order::Foreground)
            .show(ctx, |ui| {
                egui::Frame::new().fill(bg).corner_radius(CornerRadius::same(10)).inner_margin(Margin::symmetric(16, 12)).shadow(ctx.style().visuals.popup_shadow).show(ui, |ui| {
                    ui.set_max_width(620.0);
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(&t.text).color(fg));
                        ui.add_space(12.0);
                        if ui.add(sc.text_button("Dismiss", if t.error { sc.error } else { sc.primary_container })).clicked() {
                            dismiss = true;
                        }
                    });
                });
            });
        if dismiss {
            self.toast = None;
        }
    }
}

impl eframe::App for App {
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        while let Ok(m) = self.rx.try_recv() {
            self.handle(m);
        }
        if !self.sized {
            self.sized = true;
            let r = ctx.screen_rect();
            if r.width() < 800.0 || r.height() < 500.0 {
                ctx.send_viewport_cmd(egui::ViewportCommand::InnerSize(egui::vec2(1240.0, 780.0)));
            }
        }

        self.top_bar(ctx);
        crate::ui::show(self, ctx);
        self.account_dialog(ctx);
        self.snackbar(ctx);
    }
}
