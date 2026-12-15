# `tincture-recover` & `tincture-core` (MIT Open-Core)

Standalone, zero-lock-in **MIT-licensed** cryptographic verification and disaster-recovery tools for [Tincture](https://github.com/aipothery/tincture) storage pools and encrypted offsite vaults.

## Included Crates

- `crates/tincture-core` (`license = "MIT"`): Auditable `BLAKE3`, `192 KiB` `quick_blake3`, `TINCENC1`/`TINCENC2`/`TINCENC3` authenticated streaming encryption, `SecretBox`, signed `drive.toml` manifests, `.tincture_pool/catalog.json`, and `.tincture_manifest/catalog-latest.jsonl.tenc` codecs.
- `apps/tincture-recover` (`license = "MIT"`): Standalone CLI binary with zero database, HTTP, WebDAV, OAuth, or UI dependencies.

## CLI Usage

```bash
# 1. Verify an intact pool drive (signed drive.toml + full BLAKE3 + catalog.json)
tincture-recover verify-drive --mount /Volumes/VaultDrive

# 2. Decrypt & BLAKE3-verify a single TINCENC1/2/3 .tenc file
TINCTURE_RECOVER_PASSPHRASE="..." tincture-recover decrypt-file \
  --input ./node-123.tenc --output ./restored.mov --expected-blake3 <hex>

# 3. Inspect an encrypted offsite catalog without tincture.db
TINCTURE_RECOVER_PASSPHRASE="..." tincture-recover inspect-catalog --vault-dir ./offsite-vault

# 4. Restore an entire encrypted vault tree (space_slug/virtual_path) with zero tincture.db
TINCTURE_RECOVER_PASSPHRASE="..." tincture-recover restore-vault \
  --vault-dir ./offsite-vault --output-dir ./restored-files
```

## Build & Verify

```bash
cargo test --workspace --locked
cargo build --release --locked
```

## License

Licensed under the [MIT License](LICENSE-MIT).
