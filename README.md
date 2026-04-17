# Eraser

Eraser is a cross-platform Rust CLI that scans **full git history** (not just the working tree) for:

- **Credentials / secrets** (starter rules for common token formats)
- **Malware indicators** (static, heuristic “IOC-style” signals such as suspicious installers)
- **Suspicious leak / exfiltration patterns** (e.g., webhook URLs that are frequently abused)

It also includes a **guarded** `rewrite` helper intended to integrate with [`git-filter-repo`](https://github.com/newren/git-filter-repo) after you have **rotated/revoked** impacted credentials.

## Important limitations

- This tool performs **static analysis only**. It is not antivirus and it is not a completeness guarantee.
- Rewriting git history **does not** remove secrets from forks, old clones, CI logs, backups, or hosting-provider caches.
- If you find real credentials, assume compromise: **revoke/rotate first**, then consider history cleanup.

## Install (from source)

```bash
cargo install --path crates/eraser
```

You need a normal `git` installation for repository fixtures and for `git-filter-repo` workflows.

## Quickstart

```bash
# Human-readable output (default)
eraser scan /path/to/repo

# JSON (stable ordering) — exit 1 if any findings exist
eraser scan /path/to/repo --format json

# SARIF (for CI ingestion)
eraser scan /path/to/repo --format sarif > eraser.sarif.json
```

### Policy packs

Built-in packs are embedded at compile time from [`assets/packs/`](assets/packs/).

- `secrets`
- `malware-indicators`
- `suspicious-leaks`

Tune what runs:

```bash
eraser scan . --only-pack secrets
eraser scan . --except-pack suspicious-leaks
eraser scan . --min-severity high
eraser scan . --only-category credential
```

### Revealing raw matches (dangerous)

Machine formats can optionally include raw substrings (useful for local triage, never for CI logs):

```bash
eraser scan . --format json --reveal
```

### CI baseline / verify mode

`verify` fails if the scan produces any finding whose fingerprint is not present in the baseline file.

Baseline format:

```json
{
  "version": 1,
  "fingerprints": ["<sha256-hex>", "<sha256-hex>"]
}
```

Each fingerprint is the lowercase hex SHA-256 of the UTF-8 string:

`commit_sha|path|pack_id|rule_id|byte_start|byte_end|blob_oid`

The repository integration tests include an example of generating a compatible baseline from a JSON scan output.

```bash
eraser verify . --baseline baseline.json
```

### Rewrite (dangerous)

Dry-run (does not require `git-filter-repo` on `PATH`):

```bash
eraser rewrite /path/to/repo
```

Apply (writes `.eraser-replace-text.txt` and requires acknowledgement + clean working tree):

```bash
eraser rewrite /path/to/repo --apply --acknowledge-dangerous-history-rewrite
```

You must have `git-filter-repo` installed for `--apply`.

## Repository layout

- [`crates/eraser`](crates/eraser): CLI
- [`crates/eraser-core`](crates/eraser-core): scanning engine (`git2`)
- [`crates/eraser-rules`](crates/eraser-rules): YAML packs + compilation
- [`crates/eraser-output`](crates/eraser-output): JSON / SARIF / human renderers
- [`assets/packs/`](assets/packs/): curated default YAML packs

## License

This repository is licensed under the terms in [`LICENSE`](LICENSE).
