# 1claw-vault-backup

Encrypted, offline snapshots of your [1Claw](https://1claw.co) vaults. For the day someone deletes the wrong secret, a key leaks and you need to know what changed, or you're moving everything to another org. A desktop app and a CLI in the same binary; the CLI is made for cron and GitHub Actions.

![Diff vs live](docs/screenshots/diff.png)

## What it does

- **Backup.** Pick vaults (or all of them). It reads every secret with its type, metadata and expiry, and optionally every older version too, then writes **one encrypted file** like `2026-12-11T1830-production.claw`.
- **Encrypted with [age](https://age-encryption.org).** Either a passphrase (scrypt) or one or more age public keys. With a key, a nightly cron job only needs the public half, and the private key can live offline. Nothing is written to disk unencrypted: the snapshot is built in memory and goes straight into the age writer (then a temp file + rename, mode 0600).
- **Manifest inside.** Every snapshot carries vault names, paths, versions, a sha256 of every value and when it was made, inside the encrypted payload. Next to it there's an optional `<file>.claw.json` with only vault names and counts, so a folder can be listed without the key.
- **Snapshots list.** Date, vaults, secret count, size and how it's encrypted (read from the age header, no key needed).
- **Diff against live.** Snapshot vs what's in 1Claw now: changed, deleted since, new since, same. It compares hashes; values are only shown when you click to reveal them. Useful right after an incident.
- **Restore.** A whole vault, a selection of paths, or into a different vault (created if missing) or org. You get a preview of what will be created, overwritten or skipped, then a confirm. **Only restore missing** never overwrites anything.
- **Verify.** Decrypts and re-checks every hash against the manifest. Doesn't touch 1Claw.
- **Retention.** Keep the last *N*, plus one a day for *D* days, delete older files. The newest snapshot is never pruned.

| | |
|---|---|
| ![New](docs/screenshots/new.png) | ![Contents](docs/screenshots/contents.png) |
| New snapshot: vaults, age key or passphrase, and the same thing as a cron line | An opened snapshot, values hidden until revealed |
| ![Restore](docs/screenshots/restore.png) | ![Confirm](docs/screenshots/confirm.png) |
| Restore preview: create / overwrite / skip per path | Confirm before anything is written |
| ![Retention](docs/screenshots/retention.png) | ![Verify](docs/screenshots/verify.png) |
| Retention, with what would be deleted | Verify (light theme) |
| ![Key pair](docs/screenshots/keygen.png) | ![Unlock](docs/screenshots/unlock.png) |
| Generate an age key pair | A passphrase snapshot, still locked |

*(screenshots use a fake local 1Claw server)*

## CLI

```sh
vault-backup create [--vault NAME]... [--all-versions] [--recipient age1...|--passphrase-env VAR] [-o DIR]
vault-backup list DIR
vault-backup verify FILE
vault-backup diff FILE [--vault NAME] [--live NAME] [--show-values]
vault-backup restore FILE [--vault NAME] [--only-missing] [--paths p1,p2] [--to-vault NAME] [--dry-run] [-y]
vault-backup prune DIR --keep 7 [--daily 30] [--dry-run]
vault-backup keygen [-o FILE]
```

Opening a snapshot takes `--identity FILE` (an age key file) or `--passphrase-env VAR`; `VAULT_BACKUP_IDENTITY` and `VAULT_BACKUP_PASSPHRASE` work too. 1Claw access comes from `ONECLAW_API_KEY` (`1ck_` user key or `ocv_` agent key), `ONECLAW_BASE_URL`, or the key saved with "remember me" in the app. To restore into another org, run `restore` with that org's key.

```
$ vault-backup diff 2026-12-11T0300-all.claw --vault production --identity ~/keys/backup.txt
production -> production: 1 changed, 3 deleted since, 1 new since, 6 same
  ~ redis/password                           changed        v1 -> v2
  - aws/secret-key                           deleted since  v1
  - sendgrid/api-key                         deleted since  v1
  - stripe/secret-key                        deleted since  v1
  + debug/tmp-token                          new since      live v1

$ vault-backup restore 2026-12-11T0300-all.claw --vault production --only-missing --dry-run ...
production -> production: 3 create, 0 overwrite, 7 skip
  create    aws/secret-key                           v1 from the snapshot
  skip      redis/password                           exists (live v2), only restoring missing
  ...
dry run, 3 secret(s) would be written
```

`diff` exits 1 when something differs, like `diff(1)`. `restore` asks before writing on a terminal and refuses without `--yes` when there isn't one. `create --strict` exits 3 if any secret couldn't be read (an expired one answers 410, for example); otherwise those are listed in the manifest as skipped.

### Nightly cron

Make a key pair once, keep the private key somewhere offline, and only put the public key on the server:

```sh
vault-backup keygen -o ~/vault-backup-key.txt     # prints the public key
```

```cron
# 03:00 every night: back up everything, keep 14 + one a day for 60 days
0 3 * * *  ONECLAW_API_KEY=1ck_... /usr/local/bin/vault-backup create --all-versions --recipient age1yourpublickey... -o /var/backups/1claw && /usr/local/bin/vault-backup prune /var/backups/1claw --keep 14 --daily 60
```

### GitHub Action

```yaml
name: 1claw backup
on:
  schedule:
    - cron: "0 3 * * *"
  workflow_dispatch:

jobs:
  backup:
    runs-on: ubuntu-latest
    steps:
      - uses: dtolnay/rust-toolchain@stable
      - run: cargo install --git https://github.com/Codrax/1claw-vault-backup --no-default-features
      - run: vault-backup create --all-versions --recipient "${{ vars.BACKUP_RECIPIENT }}" -o backups
        env:
          ONECLAW_API_KEY: ${{ secrets.ONECLAW_API_KEY }}
      - run: vault-backup list backups
      - uses: actions/upload-artifact@v4
        with:
          name: 1claw-snapshot
          path: backups/
          retention-days: 30
```

The snapshot is encrypted to the public key, so the artifact is safe to keep around; only the holder of the private key can open it. `--no-default-features` builds the CLI without the GUI, so the runner needs no graphics libraries.

## The .claw format

A `.claw` file is a standard age file, so `age -d -i key.txt file.claw` also opens it. Inside is one JSON document:

```json
{
  "format": "vault-backup/1",
  "created_at": "2026-12-11T03:00:00Z",
  "source": "https://api.1claw.co",
  "all_versions": true,
  "manifest": [{ "id": "...", "name": "production",
                 "secrets": [{ "path": "db/password", "version": 3, "sha256": "...", "history": [{ "version": 2, "sha256": "..." }] }],
                 "skipped": [{ "path": "legacy/old-token", "reason": "410 secret has expired" }] }],
  "vaults": [{ "id": "...", "name": "production", "description": "...",
               "secrets": [{ "path": "db/password", "type": "password", "version": 3, "value": "...",
                             "metadata": {}, "created_at": "...", "expires_at": null, "history": [ ... ] }] }]
}
```

A restore writes the backed-up value as a new version (1Claw keeps the current one in its history). Expiry dates that have already passed are dropped, metadata and type are kept.

## 1Claw endpoints it uses

| What | Endpoint |
|---|---|
| sign in | `POST /v1/auth/api-key-token` (or `agent-token` for `ocv_` keys) |
| vaults | `GET /v1/vaults`, `POST /v1/vaults` (restore into a new vault) |
| list secrets | `GET /v1/vaults/{id}/secrets?latest=true` |
| read a value | `GET /v1/vaults/{id}/secrets/{path}` |
| old versions | `GET /v1/vaults/{id}/secret-versions/{path}`, `GET /v1/vaults/{id}/secret-version/{path}/{version}` |
| restore | `PUT /v1/vaults/{id}/secrets/{path}` with `value`, `type`, `metadata`, `expires_at` |

## Building

```sh
cargo build --release                        # CLI + app
cargo build --release --no-default-features  # CLI only
```

The app needs `libxkbcommon-dev libgl1-mesa-dev libwayland-dev` on Linux. Settings live in the config dir (`settings.json`, 0600). The API key is only saved with "remember me", passphrases never, and for age keys only the public keys and the path of the identity file.

```
src/
  snapshot.rs  .claw format, age encryption, manifest, verify, folder scan (unit tested)
  diff.rs      snapshot vs live by hash (tested)
  restore.rs   restore planning + PUT bodies (tested)
  retention.rs keep-last / daily pruning (tested)
  backup.rs    reading vaults out of 1Claw
  api.rs       1Claw client
  cli.rs       create / list / verify / diff / restore / prune / keygen
  app.rs ui.rs the desktop app (feature "gui")
```

MIT licensed.
