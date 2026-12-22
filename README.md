# rp-backup-check (prototype)

Offline, read-only validator for a Rocket Pool Smart Node backup directory.
Standard-library Python only, no network, no wallet connection.

Safety rules by design:

- Never asks for a node mnemonic or any password; never decrypts a keystore.
- Password/secret files are checked for existence and permissions only —
  their contents are not read.
- Keystore JSON is parsed only for structural fields (pubkey, crypto
  presence); encrypted payloads and secret contents never appear in reports.
- A file whose name suggests plaintext secret material (mnemonic/seed/
  private key) is reported as an error: a node mnemonic belongs offline.

Checks: corrupt/invalid keystore JSON, duplicate validator pubkeys
(double-signing risk if both copies are loaded), world-readable
keystores/password files, stale backup files, empty backup, and
sha256 manifest write/verify for tamper/corruption detection.

## Usage

```bash
python3 rp_backup_check.py /path/to/backup
python3 rp_backup_check.py /path/to/backup --json
python3 rp_backup_check.py /path/to/backup --write-manifest manifest.json
python3 rp_backup_check.py /path/to/backup --verify-manifest manifest.json
```

Exit code 1 if any error-level finding, 0 otherwise (warnings allowed).

## Tests

8 tests in `tests/test_rp_backup_check.py` (synthetic fixtures only — no real
keys): clean backup, duplicate pubkey, corrupt keystore, plaintext-mnemonic
filename, world-readable keystore, stale file, manifest round-trip + tamper,
empty directory.

MIT licensed.
