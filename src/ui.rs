use crate::app::{App, NEW_VAULT, Tab, View};
use crate::config::{self, LockMode};
use crate::diff::{Change, Counts};
use crate::restore::{self, Action};
use crate::retention::{self, Policy};
use crate::snapshot::{self, Encryption, FileInfo, Snapshot};
use crate::theme::{self, Role, Scheme, chip, dialog, field_label, segmented};
use eframe::egui::{self, Color32, CornerRadius, Margin, RichText, Stroke};
use std::path::PathBuf;

fn pane(sc: &Scheme) -> egui::Frame {
    egui::Frame::new().fill(sc.surface_container_low).inner_margin(Margin { left: 0, right: 12, top: 0, bottom: 12 })
}

fn sheet(ui: &mut egui::Ui, sc: &Scheme, add: impl FnOnce(&mut egui::Ui)) {
    egui::Frame::new().fill(sc.surface).corner_radius(CornerRadius::same(24)).inner_margin(Margin::same(24)).show(ui, |ui| {
        ui.set_min_size(ui.available_size());
        egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, add);
    });
}

fn right_row(ui: &mut egui::Ui, add: impl FnOnce(&mut egui::Ui)) {
    ui.allocate_ui_with_layout(egui::vec2(ui.available_width(), 44.0), egui::Layout::right_to_left(egui::Align::Center), add);
}

/// fixed width, left aligned table cell
fn cell<R>(ui: &mut egui::Ui, w: f32, add: impl FnOnce(&mut egui::Ui) -> R) -> R {
    ui.allocate_ui_with_layout(egui::vec2(w, 28.0), egui::Layout::left_to_right(egui::Align::Center), |ui| {
        ui.set_min_width(w);
        ui.set_max_width(w);
        add(ui)
    })
    .inner
}

fn code(ui: &mut egui::Ui, text: &str, rows: usize) {
    ui.add(egui::TextEdit::multiline(&mut &*text).font(egui::TextStyle::Monospace).desired_rows(rows).desired_width(f32::INFINITY));
}

fn header(ui: &mut egui::Ui, sc: &Scheme, icon: &str, title: &str, sub: &str) {
    ui.horizontal(|ui| {
        theme::icon_tile(ui, sc, icon, 48.0);
        ui.vertical(|ui| {
            ui.label(RichText::new(title).size(22.0).color(sc.on_surface));
            ui.label(RichText::new(sub).color(sc.on_surface_variant));
        });
    });
    ui.add_space(16.0);
}

/// small padlock, painted (the emoji font's lock is hard to read small)
pub fn padlock(p: &egui::Painter, c: egui::Pos2, size: f32, color: Color32, open: bool) {
    let w = size * 0.78;
    let body = egui::Rect::from_min_size(egui::pos2(c.x - w / 2.0, c.y - size * 0.05), egui::vec2(w, size * 0.55));
    let r = size * 0.24;
    let top = body.top();
    let sx = if open { c.x + r * 0.9 } else { c.x };
    let stroke = Stroke::new((size * 0.11).max(1.5), color);
    let pts: Vec<egui::Pos2> = (0..=16)
        .map(|i| {
            let a = std::f32::consts::PI * (i as f32 / 16.0);
            egui::pos2(sx - r * a.cos(), top - size * 0.12 - r * a.sin())
        })
        .collect();
    p.add(egui::Shape::line(pts, stroke));
    p.line_segment([egui::pos2(sx - r, top - size * 0.12), egui::pos2(sx - r, top)], stroke);
    if !open {
        p.line_segment([egui::pos2(sx + r, top - size * 0.12), egui::pos2(sx + r, top)], stroke);
    }
    p.rect_filled(body, CornerRadius::same((size * 0.1) as u8), color);
}

/// the app icon: a round vault door with a dial
pub fn vault_tile(ui: &mut egui::Ui, sc: &Scheme, size: f32) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(size, size), egui::Sense::hover());
    let p = ui.painter();
    p.rect_filled(rect, CornerRadius::same((size * 0.3) as u8), sc.primary_container);
    let c = rect.center();
    let fg = sc.on_primary_container;
    p.circle_stroke(c, size * 0.34, Stroke::new(size * 0.05, fg));
    for i in 0..12 {
        let a = i as f32 * std::f32::consts::TAU / 12.0;
        let d = egui::vec2(a.cos(), a.sin());
        p.line_segment([c + d * size * 0.22, c + d * size * 0.28], Stroke::new(size * 0.03, fg));
    }
    for i in 0..3 {
        let a = i as f32 * std::f32::consts::TAU / 3.0 - 0.5;
        let d = egui::vec2(a.cos(), a.sin());
        p.line_segment([c, c + d * size * 0.17], Stroke::new(size * 0.05, fg));
    }
    p.circle_filled(c, size * 0.07, fg);
}

pub fn lock_tile(ui: &mut egui::Ui, sc: &Scheme, size: f32, open: bool) {
    let (rect, _) = ui.allocate_exact_size(egui::vec2(size, size), egui::Sense::hover());
    let p = ui.painter();
    p.rect_filled(rect, CornerRadius::same((size * 0.3) as u8), sc.primary_container);
    padlock(p, rect.center() + egui::vec2(0.0, size * 0.04), size * 0.46, sc.on_primary_container, open);
}

fn local(t: &chrono::DateTime<chrono::Utc>) -> String {
    t.with_timezone(&chrono::Local).format("%a %d %b %Y · %H:%M").to_string()
}

fn enc_chip(ui: &mut egui::Ui, sc: &Scheme, e: &Encryption) {
    match e {
        Encryption::Passphrase => chip(ui, sc, "passphrase", Role::Primary),
        Encryption::Recipients(_) => chip(ui, sc, &format!("🔑 {}", e.label()), Role::Tertiary),
        Encryption::Unknown => chip(ui, sc, "not an age file", Role::Error),
    }
}

fn progress(app: &App, ui: &mut egui::Ui, sc: &Scheme) {
    if let Some((d, t, s)) = &app.progress {
        let frac = if *t > 0 { *d as f32 / *t as f32 } else { 0.0 };
        let text = if *t > 0 { format!("{d}/{t}  {s}") } else { s.clone() };
        ui.add(egui::ProgressBar::new(frac).fill(sc.primary).animate(*t == 0).desired_height(8.0));
        ui.label(RichText::new(text).small().monospace().color(sc.on_surface_variant));
    }
}

pub fn show(app: &mut App, ctx: &egui::Context) {
    let sc = theme::scheme(ctx);
    drawer(app, ctx, &sc);
    egui::CentralPanel::default().frame(pane(&sc)).show(ctx, |ui| {
        sheet(ui, &sc, |ui| match app.view.clone() {
            View::New => new_snapshot(app, ui, &sc),
            View::Snapshot(p) => match app.file(&p).cloned() {
                Some(f) => snapshot_view(app, ui, &sc, &f),
                None => app.view = View::New,
            },
            View::Retention => retention_view(app, ui, &sc),
        });
    });
    keygen_dialog(app, ctx, &sc);
    restore_dialog(app, ctx, &sc);
    prune_dialog(app, ctx, &sc);
}

// --- drawer ---

fn drawer(app: &mut App, ctx: &egui::Context, sc: &Scheme) {
    egui::SidePanel::left("snapshots")
        .resizable(true)
        .show_separator_line(false)
        .default_width(300.0)
        .frame(sc.panel(sc.surface_container_low).inner_margin(Margin::symmetric(12, 12)))
        .show(ctx, |ui| {
            let b = sc.filled("💾   New snapshot").min_size(egui::vec2(ui.available_width(), 48.0)).corner_radius(CornerRadius::same(16));
            if ui.add(b).clicked() {
                app.view = View::New;
            }
            ui.add_space(8.0);
            if theme::nav_item(ui, sc, "🕑   Retention", app.view == View::Retention, 44.0).clicked() {
                app.view = View::Retention;
            }
            ui.add_space(10.0);
            ui.horizontal(|ui| {
                ui.label(RichText::new(format!("SNAPSHOTS · {}", app.files.len())).small().strong().color(sc.on_surface_variant));
                ui.allocate_ui_with_layout(egui::vec2(ui.available_width(), 20.0), egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.add(sc.text_button("⟳", sc.on_surface_variant).min_size(egui::vec2(24.0, 20.0))).on_hover_text("Rescan the folder").clicked() {
                        app.rescan();
                    }
                });
            });
            ui.label(RichText::new(format!("📂 {}", config::tilde(&app.settings.backup_dir))).small().color(sc.on_surface_variant));
            ui.add_space(4.0);
            let mut clicked = None;
            egui::ScrollArea::vertical().show(ui, |ui| {
                if let Some(e) = &app.scan_error {
                    ui.label(RichText::new(format!("⚠ {e}")).small().color(sc.error));
                } else if app.files.is_empty() {
                    ui.label(RichText::new("Snapshots you make show up here. Each one is a single encrypted .claw file.").small().color(sc.on_surface_variant));
                }
                for f in &app.files {
                    let sel = app.view == View::Snapshot(f.path.clone());
                    let unlocked = app.open.contains_key(&f.path);
                    if item(ui, sc, f, sel, unlocked).clicked() {
                        clicked = Some(f.path.clone());
                    }
                }
            });
            if let Some(p) = clicked {
                app.select(p);
            }
        });
}

fn item(ui: &mut egui::Ui, sc: &Scheme, f: &FileInfo, selected: bool, unlocked: bool) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(ui.available_width(), 58.0), egui::Sense::click());
    if ui.is_rect_visible(rect) {
        let p = ui.painter();
        let bg = if selected {
            sc.secondary_container
        } else if resp.hovered() {
            theme::mix(sc.surface_container_low, sc.on_surface, 0.08)
        } else {
            sc.surface_container_low
        };
        p.rect_filled(rect, CornerRadius::same(18), bg);
        // little lock badge: gold when it's open in memory
        let c = egui::pos2(rect.left() + 24.0, rect.center().y);
        let ring = if unlocked { sc.tertiary } else { sc.primary };
        p.circle_filled(c, 15.0, theme::mix(bg, ring, 0.22));
        padlock(p, c + egui::vec2(0.0, 1.0), 15.0, ring, unlocked);
        let fg = if selected { sc.on_secondary_container } else { sc.on_surface };
        let x = rect.left() + 48.0;
        let title = f.created.with_timezone(&chrono::Local).format("%d %b %Y  %H:%M").to_string();
        let sub = match &f.listing {
            Some(l) => {
                let names: Vec<&str> = l.vaults.iter().map(|v| v.name.as_str()).collect();
                let vs = if names.len() > 2 { format!("{} vaults", names.len()) } else { names.join(", ") };
                format!("{vs} · {} secrets · {}", l.secrets, snapshot::human_size(f.size))
            }
            None => format!("{} · {}", f.encryption.label(), snapshot::human_size(f.size)),
        };
        let name = p.layout_no_wrap(title, egui::FontId::proportional(14.5), fg);
        let sub = p.layout_no_wrap(sub, egui::FontId::proportional(11.5), sc.on_surface_variant);
        let clip = p.with_clip_rect(rect.shrink(4.0));
        clip.galley(egui::pos2(x, rect.center().y - 18.0), name, fg);
        clip.galley(egui::pos2(x, rect.center().y + 2.0), sub, sc.on_surface_variant);
        let tag = p.layout_no_wrap(if matches!(f.encryption, Encryption::Passphrase) { "PASS" } else { "KEY" }.into(), egui::FontId::proportional(10.0), sc.on_surface_variant);
        clip.galley(egui::pos2(rect.right() - tag.size().x - 14.0, rect.center().y - 17.0), tag, sc.on_surface_variant);
    }
    resp
}

// --- new snapshot ---

fn new_snapshot(app: &mut App, ui: &mut egui::Ui, sc: &Scheme) {
    header(ui, sc, "💾", "New snapshot", "Reads every secret from 1Claw and writes one encrypted file. Nothing hits the disk unencrypted.");
    if app.client.is_none() {
        sc.card(1).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(RichText::new("Connect your 1Claw key to make snapshots. Opening and verifying old ones works without it.").color(sc.on_surface_variant));
            ui.add_space(6.0);
            if ui.add(sc.filled("🔑  Connect 1Claw")).clicked() {
                app.account.open = true;
            }
        });
        return;
    }
    ui.columns(2, |cols| {
        let ui = &mut cols[0];
        ui.horizontal(|ui| {
            field_label(ui, sc, &format!("VAULTS · {} of {}", app.form.picked.len(), app.vaults.len()));
            ui.allocate_ui_with_layout(egui::vec2(ui.available_width(), 20.0), egui::Layout::right_to_left(egui::Align::Center), |ui| {
                let all = app.form.picked.len() == app.vaults.len();
                if ui.add(sc.text_button(if all { "None" } else { "All" }, sc.primary).min_size(egui::vec2(0.0, 20.0))).clicked() {
                    app.form.picked = if all { Default::default() } else { app.vaults.iter().map(|v| v.id.clone()).collect() };
                }
            });
        });
        for v in app.vaults.clone() {
            let on = app.form.picked.contains(&v.id);
            if drawer_row(ui, sc, &v.name, v.description.as_deref().unwrap_or(""), app.counts.get(&v.id).copied(), on).clicked() {
                if on {
                    app.form.picked.remove(&v.id);
                } else {
                    app.form.picked.insert(v.id.clone());
                }
            }
        }

        let ui = &mut cols[1];
        field_label(ui, sc, "ENCRYPT WITH");
        let before = app.settings.lock;
        segmented(ui, sc, &mut app.settings.lock, &[(LockMode::Passphrase, "Passphrase"), (LockMode::Recipients, "age public key")]);
        if before != app.settings.lock {
            app.settings.save();
        }
        ui.add_space(6.0);
        match app.settings.lock {
            LockMode::Passphrase => {
                ui.add(
                    egui::TextEdit::singleline(&mut app.form.passphrase)
                        .password(true)
                        .hint_text("passphrase (8+ characters)")
                        .margin(Margin::symmetric(14, 10))
                        .desired_width(f32::INFINITY),
                );
                ui.add(
                    egui::TextEdit::singleline(&mut app.form.confirm)
                        .password(true)
                        .hint_text("same again")
                        .margin(Margin::symmetric(14, 10))
                        .desired_width(f32::INFINITY),
                );
                ui.label(RichText::new("scrypt, never saved. Lose it and the snapshot is gone for good.").small().color(sc.on_surface_variant));
            }
            LockMode::Recipients => {
                ui.add(
                    egui::TextEdit::multiline(&mut app.form.recipients)
                        .font(egui::TextStyle::Monospace)
                        .hint_text("age1... (one per line)")
                        .desired_rows(3)
                        .desired_width(f32::INFINITY),
                );
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Only the public key is needed here. Keep the private one offline.").small().color(sc.on_surface_variant));
                });
                if ui.add(sc.tonal("🔑  Generate a key pair")).clicked() {
                    let (text, public) = snapshot::keygen();
                    let path = config::tilde(&config::expand("~/vault-backup-key.txt").to_string_lossy());
                    app.keygen = Some((text, public, path));
                }
            }
        }
        ui.add_space(8.0);
        field_label(ui, sc, "OPTIONS");
        if ui.checkbox(&mut app.settings.all_versions, "Every version, not just the current one").changed() {
            app.settings.save();
        }
        if ui
            .checkbox(&mut app.settings.write_listing, "Write a plain listing next to it")
            .on_hover_text("<file>.claw.json with vault names and counts, so the folder can be listed without a key. No paths, values or hashes.")
            .changed()
        {
            app.settings.save();
        }
        ui.add_space(4.0);
        field_label(ui, sc, "SAVE TO");
        let mut dir = config::tilde(&app.settings.backup_dir);
        if ui.add(egui::TextEdit::singleline(&mut dir).margin(Margin::symmetric(14, 10)).desired_width(f32::INFINITY)).changed() {
            app.settings.backup_dir = config::expand(&dir).to_string_lossy().to_string();
            app.settings.save();
            app.rescan();
        }
        ui.add_space(10.0);
        let label = if app.creating { "Locking..." } else { "Lock it in the vault" };
        let b = sc.filled(label).min_size(egui::vec2(ui.available_width(), 48.0)).corner_radius(CornerRadius::same(16));
        if ui.add_enabled(!app.creating && !app.form.picked.is_empty(), b).clicked() {
            app.create();
        }
        if app.creating {
            progress(app, ui, sc);
        }
    });
    ui.add_space(14.0);
    field_label(ui, sc, "SAME THING FROM CRON");
    code(ui, &cron_line(app), 1);
}

fn cron_line(app: &App) -> String {
    let mut s = String::from("vault-backup create");
    if app.form.picked.len() != app.vaults.len() {
        for v in app.picked_vaults() {
            s.push_str(&format!(" --vault {}", v.name));
        }
    }
    if app.settings.all_versions {
        s.push_str(" --all-versions");
    }
    match app.settings.lock {
        LockMode::Passphrase => s.push_str(" --passphrase-env BACKUP_PASS"),
        LockMode::Recipients => {
            for r in app.form.recipients.split_whitespace() {
                let short = if r.len() > 20 { format!("{}...{}", &r[..12], &r[r.len() - 6..]) } else { r.to_string() };
                s.push_str(&format!(" --recipient {short}"));
            }
        }
    }
    s.push_str(&format!(" -o {}", config::tilde(&app.settings.backup_dir)));
    s
}

/// a vault as a safe-deposit drawer: brass handle, name, count
fn drawer_row(ui: &mut egui::Ui, sc: &Scheme, name: &str, desc: &str, count: Option<usize>, on: bool) -> egui::Response {
    let (rect, resp) = ui.allocate_exact_size(egui::vec2(ui.available_width(), 52.0), egui::Sense::click());
    if ui.is_rect_visible(rect) {
        let p = ui.painter();
        let bg = if on { sc.secondary_container } else { sc.surface_container };
        let bg = if resp.hovered() { theme::mix(bg, sc.on_surface, 0.06) } else { bg };
        p.rect_filled(rect, CornerRadius::same(10), bg);
        p.rect_stroke(rect, CornerRadius::same(10), Stroke::new(1.0f32, if on { sc.primary } else { sc.outline_variant }), egui::StrokeKind::Inside);
        // handle
        let h = egui::Rect::from_center_size(egui::pos2(rect.left() + 26.0, rect.center().y), egui::vec2(22.0, 8.0));
        p.rect_filled(h, CornerRadius::same(4), if on { sc.primary } else { sc.outline });
        let fg = if on { sc.on_secondary_container } else { sc.on_surface };
        let clip = p.with_clip_rect(rect.shrink(2.0));
        clip.text(egui::pos2(rect.left() + 50.0, rect.center().y - 9.0), egui::Align2::LEFT_CENTER, name, egui::FontId::proportional(15.0), fg);
        clip.text(egui::pos2(rect.left() + 50.0, rect.center().y + 10.0), egui::Align2::LEFT_CENTER, desc, egui::FontId::proportional(11.5), sc.on_surface_variant);
        let right = match count {
            Some(n) => format!("{n} secrets"),
            None => "...".into(),
        };
        clip.text(egui::pos2(rect.right() - 44.0, rect.center().y), egui::Align2::RIGHT_CENTER, right, egui::FontId::proportional(12.5), sc.on_surface_variant);
        let c = egui::pos2(rect.right() - 22.0, rect.center().y);
        if on {
            p.circle_filled(c, 9.0, sc.primary);
            p.text(c, egui::Align2::CENTER_CENTER, "✔", egui::FontId::proportional(11.0), sc.on_primary);
        } else {
            p.circle_stroke(c, 8.5, Stroke::new(1.5f32, sc.outline));
        }
    }
    resp
}

fn keygen_dialog(app: &mut App, ctx: &egui::Context, sc: &Scheme) {
    let Some((text, public, mut path)) = app.keygen.clone() else { return };
    let mut close = ctx.input(|i| i.key_pressed(egui::Key::Escape));
    let mut save = false;
    dialog(ctx, "New age key pair", |ui| {
        ui.set_width(560.0);
        field_label(ui, sc, "PUBLIC KEY · goes in the app / cron job");
        code(ui, &public, 1);
        ui.add_space(6.0);
        field_label(ui, sc, "PRIVATE KEY · needed to open the snapshots");
        code(ui, &text, 3);
        egui::Frame::new().fill(sc.tertiary_container).corner_radius(CornerRadius::same(12)).inner_margin(Margin::symmetric(12, 8)).show(ui, |ui| {
            ui.set_width(ui.available_width());
            ui.label(
                RichText::new("⚠ Save the private key somewhere offline (a password manager, a USB stick in a drawer). Without it nobody, including you, can open these backups.")
                    .color(sc.on_tertiary_container),
            );
        });
        ui.add_space(6.0);
        field_label(ui, sc, "SAVE PRIVATE KEY TO");
        ui.add(egui::TextEdit::singleline(&mut path).margin(Margin::symmetric(14, 10)).desired_width(f32::INFINITY));
        ui.add_space(8.0);
        right_row(ui, |ui| {
            if ui.add(sc.filled("💾  Save + use this key")).clicked() {
                save = true;
            }
            if ui.add(sc.text_button("📋 Copy private key", sc.primary)).clicked() {
                ui.ctx().copy_text(text.clone());
            }
            if ui.add(sc.text_button("Cancel", sc.primary)).clicked() {
                close = true;
            }
        });
    });
    if save {
        let p = config::expand(&path);
        if p.exists() {
            app.error(format!("{path} already exists, pick another name"));
        } else {
            match snapshot::write_private(&p, text.as_bytes()) {
                Ok(()) => {
                    if !app.form.recipients.contains(&public) {
                        if !app.form.recipients.trim().is_empty() {
                            app.form.recipients.push('\n');
                        }
                        app.form.recipients.push_str(&public);
                    }
                    app.settings.identity_path = p.to_string_lossy().to_string();
                    app.settings.save();
                    app.info(format!("Key saved to {path} (readable only by you)"));
                    close = true;
                }
                Err(e) => app.error(e),
            }
        }
    }
    app.keygen = if close { None } else { Some((text, public, path)) };
}

// --- one snapshot ---

fn snapshot_view(app: &mut App, ui: &mut egui::Ui, sc: &Scheme, f: &FileInfo) {
    ui.horizontal(|ui| {
        lock_tile(ui, sc, 48.0, app.open.contains_key(&f.path));
        ui.vertical(|ui| {
            ui.label(RichText::new(&f.name).size(22.0).color(sc.on_surface));
            ui.horizontal(|ui| {
                ui.label(RichText::new(local(&f.created)).color(sc.on_surface_variant));
                enc_chip(ui, sc, &f.encryption);
                chip(ui, sc, &snapshot::human_size(f.size), Role::Neutral);
            });
        });
        if app.open.contains_key(&f.path) {
            right_row(ui, |ui| {
                if ui.add(sc.tonal("Lock again")).on_hover_text("Forget the decrypted copy in memory").clicked() {
                    app.open.remove(&f.path);
                    app.diffs.retain(|k, _| k.0 != f.path);
                    app.revealed.clear();
                }
            });
        }
    });
    ui.add_space(16.0);
    let Some(snap) = app.open.get(&f.path).cloned() else {
        unlock_card(app, ui, sc, f);
        return;
    };
    stats(app, ui, sc, &snap, &f.path);
    ui.add_space(12.0);
    segmented(ui, sc, &mut app.tab, &[(Tab::Contents, "Contents"), (Tab::Diff, "Diff vs live"), (Tab::Restore, "Restore"), (Tab::Verify, "Verify")]);
    ui.add_space(12.0);
    match app.tab {
        Tab::Contents => contents(app, ui, sc, &snap),
        Tab::Diff => diff_tab(app, ui, sc, &snap, &f.path),
        Tab::Restore => restore_tab(app, ui, sc, &snap, &f.path),
        Tab::Verify => verify_tab(app, ui, sc, &snap, &f.path),
    }
}

fn unlock_card(app: &mut App, ui: &mut egui::Ui, sc: &Scheme, f: &FileInfo) {
    if let Some(l) = &f.listing {
        ui.horizontal_wrapped(|ui| {
            for v in &l.vaults {
                chip(ui, sc, &format!("{} · {}", v.name, v.secrets), Role::Secondary);
            }
        });
        ui.add_space(10.0);
    }
    sc.card(1).show(ui, |ui| {
        ui.set_width(ui.available_width().min(560.0));
        match f.encryption {
            Encryption::Passphrase => {
                ui.label(RichText::new("Locked with a passphrase").size(17.0).color(sc.on_surface));
                ui.add_space(6.0);
                let r = ui.add(
                    egui::TextEdit::singleline(&mut app.unlock.passphrase)
                        .password(true)
                        .hint_text("passphrase")
                        .margin(Margin::symmetric(14, 10))
                        .desired_width(f32::INFINITY),
                );
                let enter = r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                ui.add_space(6.0);
                let ok = !app.unlock.passphrase.is_empty() && !app.unlock.busy;
                if (ui.add_enabled(ok, sc.filled(if app.unlock.busy { "Opening..." } else { "Open" })).clicked() || enter) && ok {
                    app.open_snapshot(f.path.clone());
                }
            }
            Encryption::Recipients(_) => {
                ui.label(RichText::new("Locked to an age key").size(17.0).color(sc.on_surface));
                ui.label(RichText::new("Point at the private key file (AGE-SECRET-KEY-1...). Only the path is remembered.").color(sc.on_surface_variant));
                ui.add_space(6.0);
                let mut p = config::tilde(&app.settings.identity_path);
                if ui.add(egui::TextEdit::singleline(&mut p).hint_text("~/vault-backup-key.txt").margin(Margin::symmetric(14, 10)).desired_width(f32::INFINITY)).changed() {
                    app.settings.identity_path = config::expand(&p).to_string_lossy().to_string();
                    app.settings.save();
                }
                ui.add_space(6.0);
                let ok = !app.settings.identity_path.is_empty() && !app.unlock.busy;
                if ui.add_enabled(ok, sc.filled(if app.unlock.busy { "Opening..." } else { "Open" })).clicked() {
                    app.open_snapshot(f.path.clone());
                }
            }
            Encryption::Unknown => {
                ui.label(RichText::new("⚠ This file has no age header. It isn't a snapshot, or it got truncated.").color(sc.error));
            }
        }
        if let Some(e) = &app.unlock.error {
            ui.add_space(6.0);
            ui.label(RichText::new(format!("⚠ {e}")).color(sc.error));
        }
    });
}

fn stat(ui: &mut egui::Ui, sc: &Scheme, n: String, label: &str, color: Color32) {
    egui::Frame::new().fill(sc.surface_container).corner_radius(CornerRadius::same(16)).inner_margin(Margin::symmetric(18, 10)).show(ui, |ui| {
        ui.set_min_width(110.0);
        ui.vertical(|ui| {
            ui.label(RichText::new(n).size(26.0).color(color));
            ui.label(RichText::new(label).small().color(sc.on_surface_variant));
        });
    });
}

fn stats(app: &App, ui: &mut egui::Ui, sc: &Scheme, s: &Snapshot, path: &PathBuf) {
    let skipped: usize = s.manifest.iter().map(|m| m.skipped.len()).sum();
    ui.horizontal(|ui| {
        stat(ui, sc, s.vaults.len().to_string(), "vaults", sc.primary);
        stat(ui, sc, s.secret_count().to_string(), "secrets", sc.primary);
        stat(ui, sc, s.version_count().to_string(), if s.all_versions { "versions (all)" } else { "versions" }, sc.primary);
        if skipped > 0 {
            stat(ui, sc, skipped.to_string(), "skipped at backup", sc.error);
        }
        if let Some(r) = app.reports.get(path) {
            if r.ok() {
                stat(ui, sc, "✔".into(), "hashes verified", sc.success);
            } else {
                stat(ui, sc, r.problems.len().to_string(), "integrity problems", sc.error);
            }
        }
    });
}

fn contents(app: &mut App, ui: &mut egui::Ui, sc: &Scheme, s: &Snapshot) {
    for v in &s.vaults {
        let m = s.manifest.iter().find(|m| m.id == v.id);
        egui::CollapsingHeader::new(RichText::new(format!("🗄  {}  ·  {} secrets", v.name, v.secrets.len())).size(16.0).color(sc.on_surface))
            .id_salt(("contents", &v.name))
            .default_open(true)
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    for (w, h) in [(300.0, "PATH"), (90.0, "TYPE"), (70.0, "VERSION"), (110.0, "EXPIRES"), (130.0, "SHA-256")] {
                        cell(ui, w, |ui| field_label(ui, sc, h));
                    }
                });
                for d in &v.secrets {
                    let key = (v.name.clone(), d.path.clone());
                    let shown = app.revealed.contains(&key);
                    ui.horizontal(|ui| {
                        cell(ui, 300.0, |ui| ui.label(RichText::new(&d.path).monospace().color(sc.on_surface)));
                        cell(ui, 90.0, |ui| chip(ui, sc, if d.kind.is_empty() { "generic" } else { &d.kind }, Role::Neutral));
                        let hist = if d.history.is_empty() { String::new() } else { format!(" +{}", d.history.len()) };
                        cell(ui, 70.0, |ui| ui.label(RichText::new(format!("v{}{hist}", d.version)).color(sc.on_surface_variant)));
                        cell(ui, 110.0, |ui| ui.label(RichText::new(d.expires_at.as_deref().map(|e| e.get(..10).unwrap_or(e)).unwrap_or("never")).color(sc.on_surface_variant)));
                        let h = m.and_then(|m| m.secrets.iter().find(|e| e.path == d.path)).map(|e| e.sha256.get(..12).unwrap_or("").to_string()).unwrap_or_default();
                        cell(ui, 130.0, |ui| ui.label(RichText::new(h).monospace().color(sc.on_surface_variant)));
                        if ui.add(sc.text_button(if shown { "Hide" } else { "👁 Reveal" }, sc.primary)).clicked() {
                            if shown {
                                app.revealed.remove(&key);
                            } else {
                                app.revealed.insert(key.clone());
                            }
                        }
                    });
                    if shown {
                        code(ui, &d.value, 1);
                    }
                }
                if let Some(m) = m {
                    for k in &m.skipped {
                        ui.horizontal(|ui| {
                            cell(ui, 300.0, |ui| ui.label(RichText::new(&k.path).monospace().color(sc.on_surface_variant)));
                            ui.label(RichText::new(format!("⚠ not in the snapshot: {}", k.reason)).small().color(sc.error));
                        });
                    }
                }
            });
        ui.add_space(6.0);
    }
}

fn vault_combo(ui: &mut egui::Ui, id: &str, value: &mut String, names: &[String]) {
    egui::ComboBox::from_id_salt(id).width(220.0).selected_text(value.clone()).show_ui(ui, |ui| {
        for n in names {
            ui.selectable_value(value, n.clone(), n);
        }
    });
}

fn diff_tab(app: &mut App, ui: &mut egui::Ui, sc: &Scheme, s: &Snapshot, file: &PathBuf) {
    if app.client.is_none() {
        ui.label(RichText::new("Connect 1Claw to compare with what's live.").color(sc.on_surface_variant));
        return;
    }
    let names: Vec<String> = s.vaults.iter().map(|v| v.name.clone()).collect();
    ui.horizontal(|ui| {
        field_label(ui, sc, "SNAPSHOT VAULT");
        vault_combo(ui, "diff_vault", &mut app.diff_vault, &names);
        field_label(ui, sc, "AGAINST LIVE");
        let auto = format!("{} (same)", app.diff_vault);
        let sel = app.vaults.iter().find(|v| v.id == app.diff_live).map(|v| v.name.clone()).unwrap_or(auto.clone());
        egui::ComboBox::from_id_salt("diff_live").width(220.0).selected_text(sel).show_ui(ui, |ui| {
            ui.selectable_value(&mut app.diff_live, String::new(), auto);
            for v in &app.vaults {
                ui.selectable_value(&mut app.diff_live, v.id.clone(), &v.name);
            }
        });
        if ui.add_enabled(app.progress.is_none(), sc.filled("🔍  Compare")).clicked() {
            app.run_diff(file.clone());
        }
    });
    ui.label(RichText::new("Reads each live value, hashes it and throws it away. Only the hashes are compared.").small().color(sc.on_surface_variant));
    progress(app, ui, sc);
    ui.add_space(8.0);
    let Some(d) = app.diffs.get(&(file.clone(), app.diff_vault.clone())) else { return };
    let n = Counts::of(&d.rows);
    ui.horizontal(|ui| {
        stat(ui, sc, n.changed.to_string(), "changed", if n.changed > 0 { sc.tertiary } else { sc.on_surface_variant });
        stat(ui, sc, n.removed.to_string(), "deleted since", if n.removed > 0 { sc.error } else { sc.on_surface_variant });
        stat(ui, sc, n.added.to_string(), "new since", if n.added > 0 { sc.primary } else { sc.on_surface_variant });
        stat(ui, sc, n.same.to_string(), "same", sc.success);
    });
    ui.add_space(8.0);
    ui.label(RichText::new(format!("snapshot  {}   vs   live  {}", d.vault, d.target)).color(sc.on_surface_variant));
    let vault = s.vault(&d.vault).cloned();
    let mut restore_these = None;
    for r in &d.rows {
        let (role, col) = match r.change {
            Change::Changed => (Role::Tertiary, sc.tertiary),
            Change::Removed => (Role::Error, sc.error),
            Change::Added => (Role::Primary, sc.primary),
            Change::Same => (Role::Neutral, sc.on_surface_variant),
        };
        let key = (d.vault.clone(), r.path.clone());
        let shown = app.revealed.contains(&key);
        ui.horizontal(|ui| {
            cell(ui, 28.0, |ui| ui.label(RichText::new(r.change.sign().to_string()).monospace().size(16.0).color(col)));
            cell(ui, 320.0, |ui| ui.label(RichText::new(&r.path).monospace().color(if r.change == Change::Same { sc.on_surface_variant } else { sc.on_surface })));
            cell(ui, 120.0, |ui| chip(ui, sc, r.change.label(), role));
            let ver = match (r.snap_version, r.live_version) {
                (Some(a), Some(b)) => format!("v{a}  ⏵  v{b}"),
                (Some(a), None) => format!("v{a}  ⏵  gone"),
                (None, Some(b)) => format!("live v{b}"),
                _ => String::new(),
            };
            cell(ui, 120.0, |ui| ui.label(RichText::new(ver).color(sc.on_surface_variant)));
            if matches!(r.change, Change::Changed | Change::Removed) && ui.add(sc.text_button(if shown { "Hide" } else { "👁 Snapshot value" }, sc.primary)).clicked() {
                if shown {
                    app.revealed.remove(&key);
                } else {
                    app.revealed.insert(key.clone());
                }
            }
        });
        if shown && let Some(v) = vault.as_ref().and_then(|v| v.secrets.iter().find(|x| x.path == r.path)) {
            code(ui, &v.value, 1);
        }
    }
    for k in &d.skipped {
        ui.label(RichText::new(format!("?  {}  couldn't read the live value: {}", k.path, k.reason)).small().color(sc.on_surface_variant));
    }
    let lost: Vec<String> = d.rows.iter().filter(|r| matches!(r.change, Change::Changed | Change::Removed)).map(|r| r.path.clone()).collect();
    if !lost.is_empty() {
        ui.add_space(10.0);
        if ui.add(sc.filled(&format!("↺  Restore these {}", lost.len()))).clicked() {
            restore_these = Some((d.vault.clone(), lost));
        }
    }
    if let Some((v, paths)) = restore_these {
        app.restore.vault = v;
        app.restore.target.clear();
        app.restore.paths = paths.into_iter().collect();
        app.restore.plan = None;
        app.tab = Tab::Restore;
        app.plan_restore(file.clone());
    }
}

fn restore_tab(app: &mut App, ui: &mut egui::Ui, sc: &Scheme, s: &Snapshot, file: &PathBuf) {
    if app.client.is_none() {
        ui.label(RichText::new("Connect 1Claw (the org you want to restore into) to restore.").color(sc.on_surface_variant));
        return;
    }
    let names: Vec<String> = s.vaults.iter().map(|v| v.name.clone()).collect();
    let before = app.restore.vault.clone();
    ui.horizontal(|ui| {
        field_label(ui, sc, "FROM SNAPSHOT VAULT");
        vault_combo(ui, "restore_vault", &mut app.restore.vault, &names);
        field_label(ui, sc, "INTO");
        let same = format!("{} (same)", app.restore.vault);
        let sel = if app.restore.target == NEW_VAULT {
            "New vault...".to_string()
        } else {
            app.vaults.iter().find(|v| v.id == app.restore.target).map(|v| v.name.clone()).unwrap_or(same.clone())
        };
        egui::ComboBox::from_id_salt("restore_target").width(220.0).selected_text(sel).show_ui(ui, |ui| {
            ui.selectable_value(&mut app.restore.target, String::new(), same);
            for v in &app.vaults {
                ui.selectable_value(&mut app.restore.target, v.id.clone(), &v.name);
            }
            ui.selectable_value(&mut app.restore.target, NEW_VAULT.to_string(), "New vault...");
        });
        if app.restore.target == NEW_VAULT {
            ui.add(egui::TextEdit::singleline(&mut app.restore.new_name).hint_text("vault name").desired_width(160.0));
        }
    });
    if before != app.restore.vault {
        app.restore.paths = s.vault(&app.restore.vault).map(|v| v.secrets.iter().map(|x| x.path.clone()).collect()).unwrap_or_default();
        app.restore.plan = None;
    }
    ui.checkbox(&mut app.restore.only_missing, "Only restore missing (safe mode: never overwrites anything)");
    ui.label(RichText::new("Restoring into another org: connect with that org's key, then pick the vault here.").small().color(sc.on_surface_variant));
    ui.add_space(6.0);
    let Some(v) = s.vault(&app.restore.vault) else { return };
    let plan = app.restore.plan.as_ref().filter(|p| &p.file == file && p.vault == v.name);
    ui.horizontal(|ui| {
        field_label(ui, sc, &format!("PATHS · {} of {}", app.restore.paths.len(), v.secrets.len()));
        if ui.add(sc.text_button("All", sc.primary).min_size(egui::vec2(0.0, 20.0))).clicked() {
            app.restore.paths = v.secrets.iter().map(|x| x.path.clone()).collect();
        }
        if ui.add(sc.text_button("None", sc.primary).min_size(egui::vec2(0.0, 20.0))).clicked() {
            app.restore.paths.clear();
        }
    });
    let mut changed = false;
    for d in &v.secrets {
        let step = plan.and_then(|p| p.steps.iter().find(|st| st.path == d.path));
        ui.horizontal(|ui| {
            let mut on = app.restore.paths.contains(&d.path);
            cell(ui, 340.0, |ui| {
                if ui.checkbox(&mut on, RichText::new(&d.path).monospace()).changed() {
                    changed = true;
                    if on {
                        app.restore.paths.insert(d.path.clone());
                    } else {
                        app.restore.paths.remove(&d.path);
                    }
                }
            });
            if let Some(st) = step {
                let role = match st.action {
                    Action::Create => Role::Success,
                    Action::Overwrite => Role::Tertiary,
                    Action::Skip => Role::Neutral,
                };
                cell(ui, 100.0, |ui| chip(ui, sc, st.action.label(), role));
                ui.label(RichText::new(&st.note).small().color(sc.on_surface_variant));
            }
        });
    }
    if changed {
        app.restore.plan = None;
    }
    ui.add_space(10.0);
    progress(app, ui, sc);
    let plan_ready = app.restore.plan.as_ref().is_some_and(|p| &p.file == file && p.vault == v.name);
    ui.horizontal(|ui| {
        if ui.add_enabled(app.progress.is_none() && !app.restore.paths.is_empty(), sc.tonal("🔍  Preview")).clicked() {
            app.plan_restore(file.clone());
        }
        if let Some(p) = app.restore.plan.as_ref().filter(|_| plan_ready) {
            let n = p.steps.iter().filter(|s| s.action != Action::Skip).count();
            ui.label(
                RichText::new(format!(
                    "{} create · {} overwrite · {} skip{}",
                    restore::count(&p.steps, Action::Create),
                    restore::count(&p.steps, Action::Overwrite),
                    restore::count(&p.steps, Action::Skip),
                    if p.target.is_none() { format!(" · new vault {}", p.target_name) } else { String::new() }
                ))
                .color(sc.on_surface_variant),
            );
            if n > 0 && ui.add(sc.filled(&format!("↺  Restore {n} into {}", p.target_name))).clicked() {
                app.restore.confirm = true;
            }
        }
    });
    if let Some((w, errs)) = &app.restore.result {
        ui.add_space(8.0);
        ui.label(RichText::new(format!("✔ wrote {w} secret(s)")).color(sc.success));
        for e in errs {
            ui.label(RichText::new(format!("✖ {e}")).color(sc.error));
        }
    }
}

fn restore_dialog(app: &mut App, ctx: &egui::Context, sc: &Scheme) {
    if !app.restore.confirm {
        return;
    }
    let Some(p) = &app.restore.plan else {
        app.restore.confirm = false;
        return;
    };
    let (c, o) = (restore::count(&p.steps, Action::Create), restore::count(&p.steps, Action::Overwrite));
    let name = p.target_name.clone();
    let new = p.target.is_none();
    let mut close = ctx.input(|i| i.key_pressed(egui::Key::Escape));
    let mut go = false;
    dialog(ctx, "Restore into 1Claw?", |ui| {
        ui.set_width(460.0);
        if new {
            ui.label(RichText::new(format!("A new vault \"{name}\" will be created first.")).color(sc.on_surface));
        }
        ui.label(RichText::new(format!("{c} secret(s) will be created in {name}.")).color(sc.on_surface));
        if o > 0 {
            ui.label(RichText::new(format!("⚠ {o} existing secret(s) get the snapshot value as a new version. The current value stays in their version history.")).color(sc.tertiary));
        }
        ui.add_space(12.0);
        right_row(ui, |ui| {
            if ui.add(sc.filled(&format!("Restore {}", c + o))).clicked() {
                go = true;
            }
            if ui.add(sc.text_button("Cancel", sc.primary)).clicked() {
                close = true;
            }
        });
    });
    if go {
        app.restore.confirm = false;
        app.apply_restore();
    } else if close {
        app.restore.confirm = false;
    }
}

fn verify_tab(app: &mut App, ui: &mut egui::Ui, sc: &Scheme, s: &Snapshot, file: &PathBuf) {
    ui.label(RichText::new("Recomputes the sha256 of every value and checks it against the manifest inside the file. No network.").color(sc.on_surface_variant));
    ui.add_space(6.0);
    if ui.add(sc.tonal("⟳  Verify again")).clicked() {
        app.reports.insert(file.clone(), snapshot::verify(s));
        app.info("Verified");
    }
    ui.add_space(8.0);
    let Some(r) = app.reports.get(file) else { return };
    let (bg, fg) = if r.ok() { (sc.success_container, sc.on_success_container) } else { (sc.error_container, sc.on_error_container) };
    egui::Frame::new().fill(bg).corner_radius(CornerRadius::same(16)).inner_margin(Margin::same(16)).show(ui, |ui| {
        ui.set_width(ui.available_width());
        if r.ok() {
            ui.label(RichText::new("✔  Every hash matches").size(18.0).color(fg));
            ui.label(RichText::new(format!("{} vaults · {} secrets · {} versions checked", r.vaults, r.secrets, r.versions)).color(fg));
        } else {
            ui.label(RichText::new(format!("✖  {} problem(s)", r.problems.len())).size(18.0).color(fg));
            for p in &r.problems {
                ui.label(RichText::new(p).monospace().color(fg));
            }
        }
        if r.skipped > 0 {
            ui.label(RichText::new(format!("{} secret(s) couldn't be read when this was made, see Contents.", r.skipped)).small().color(fg));
        }
    });
    ui.add_space(10.0);
    field_label(ui, sc, "FROM A SCRIPT");
    let name = file.file_name().map(|n| n.to_string_lossy().to_string()).unwrap_or_default();
    let how = match snapshot::sniff(&std::fs::read(file).unwrap_or_default()) {
        Encryption::Passphrase => "--passphrase-env BACKUP_PASS",
        _ => "--identity ~/vault-backup-key.txt",
    };
    code(ui, &format!("vault-backup verify {name} {how}"), 1);
}

// --- retention ---

fn retention_view(app: &mut App, ui: &mut egui::Ui, sc: &Scheme) {
    header(ui, sc, "🕑", "Retention", "Keep the newest few, plus one a day for a while. Older snapshot files get deleted.");
    let before = (app.settings.keep_last, app.settings.daily_days);
    ui.horizontal(|ui| {
        field_label(ui, sc, "KEEP THE LAST");
        ui.add(egui::DragValue::new(&mut app.settings.keep_last).range(1..=500).suffix(" snapshots"));
        ui.add_space(12.0);
        field_label(ui, sc, "PLUS ONE A DAY FOR");
        ui.add(egui::DragValue::new(&mut app.settings.daily_days).range(0..=3650).suffix(" days"));
    });
    if before != (app.settings.keep_last, app.settings.daily_days) {
        app.settings.save();
    }
    let p = Policy { keep_last: app.settings.keep_last, daily_days: app.settings.daily_days };
    let times: Vec<_> = app.files.iter().map(|f| f.created).collect();
    let gone = retention::to_prune(&times, p, chrono::Utc::now());
    ui.add_space(10.0);
    ui.horizontal(|ui| {
        stat(ui, sc, (app.files.len() - gone.len()).to_string(), "kept", sc.success);
        stat(ui, sc, gone.len().to_string(), "to delete", if gone.is_empty() { sc.on_surface_variant } else { sc.error });
        let freed: u64 = gone.iter().map(|&i| app.files[i].size).sum();
        stat(ui, sc, snapshot::human_size(freed), "freed", sc.on_surface_variant);
    });
    ui.add_space(10.0);
    for (i, f) in app.files.iter().enumerate() {
        let del = gone.contains(&i);
        ui.horizontal(|ui| {
            cell(ui, 90.0, |ui| chip(ui, sc, if del { "delete" } else { "keep" }, if del { Role::Error } else { Role::Success }));
            cell(ui, 360.0, |ui| ui.label(RichText::new(&f.name).monospace().color(if del { sc.on_surface_variant } else { sc.on_surface })));
            cell(ui, 200.0, |ui| ui.label(RichText::new(local(&f.created)).color(sc.on_surface_variant)));
            ui.label(RichText::new(snapshot::human_size(f.size)).color(sc.on_surface_variant));
        });
    }
    ui.add_space(10.0);
    if !gone.is_empty() && ui.add(sc.danger(&format!("🗑  Delete {} old snapshot(s)", gone.len()))).clicked() {
        app.prune_confirm = true;
    }
    ui.add_space(14.0);
    field_label(ui, sc, "SAME THING FROM CRON");
    code(
        ui,
        &format!(
            "vault-backup prune {} --keep {}{}",
            config::tilde(&app.settings.backup_dir),
            p.keep_last,
            if p.daily_days > 0 { format!(" --daily {}", p.daily_days) } else { String::new() }
        ),
        1,
    );
}

fn prune_dialog(app: &mut App, ctx: &egui::Context, sc: &Scheme) {
    if !app.prune_confirm {
        return;
    }
    let p = Policy { keep_last: app.settings.keep_last, daily_days: app.settings.daily_days };
    let times: Vec<_> = app.files.iter().map(|f| f.created).collect();
    let gone = retention::to_prune(&times, p, chrono::Utc::now());
    let mut close = ctx.input(|i| i.key_pressed(egui::Key::Escape));
    let mut go = false;
    dialog(ctx, "Delete old snapshots?", |ui| {
        ui.set_width(440.0);
        ui.label(RichText::new(format!("{} file(s) will be deleted from disk. This can't be undone.", gone.len())).color(sc.on_surface));
        ui.add_space(12.0);
        right_row(ui, |ui| {
            if ui.add(sc.danger("Delete")).clicked() {
                go = true;
            }
            if ui.add(sc.text_button("Cancel", sc.primary)).clicked() {
                close = true;
            }
        });
    });
    if go {
        let mut n = 0;
        for &i in &gone {
            let path = app.files[i].path.clone();
            match crate::cli::remove_snapshot(&path) {
                Ok(()) => {
                    n += 1;
                    app.open.remove(&path);
                }
                Err(e) => app.error(format!("{}: {e}", app.files[i].name)),
            }
        }
        app.rescan();
        app.info(format!("Deleted {n} snapshot(s)"));
    }
    if go || close {
        app.prune_confirm = false;
    }
}
