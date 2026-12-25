# rp-backup-check

Offline, read-only checker for a Rocket Pool Smart Node backup directory.
It answers one question before disaster day: **is my backup complete,
intact, and safe to restore from?**

Standard-library Python only. No network, no wallet connection, no
dependencies to install.

## Safety rules by design

- Never asks for a node mnemonic or any password; never decrypts a keystore.
- Password/secret files are checked for existence and permissions only —
  their contents are not read.
- Keystore JSON is parsed only for structural fields (pubkey, crypto
  presence); encrypted payloads and secret contents never appear in reports,
  so a report is safe to share when asking for support.
- A file whose name suggests plaintext secret material (mnemonic / seed /
  private key) is reported as an error: a node mnemonic belongs offline
  (paper/metal), never in a digital backup.

## What it checks

| Check | Level | Why it matters |
|---|---|---|
| Keystore JSON does not parse | ERROR | Corrupt/truncated backup, discovered now instead of during recovery |
| Pubkey missing or not 48-byte hex | ERROR | Not a structurally valid EIP-2335 validator keystore |
| Crypto/ciphertext section missing | ERROR | Keystore cannot be restored |
| Duplicate validator pubkey in two files | ERROR | Loading both copies risks double-signing |
| Filename suggests plaintext mnemonic/seed/private key | ERROR | Secrets belong offline, never in a digital backup |
| World-readable keystore or password file | WARN | Restrict permissions (`chmod 600`) |
| File older than `--stale-days` (default 90) | WARN | Backup may no longer match the live node |
| Empty backup directory | ERROR | Nothing to restore from |
| Manifest checksum mismatch / missing file | ERROR | File changed or corrupted since the backup was made |

## Usage

```bash
python3 rp_backup_check.py /path/to/backup
python3 rp_backup_check.py /path/to/backup --json
python3 rp_backup_check.py /path/to/backup --stale-days 30

# When you make the backup, record checksums:
python3 rp_backup_check.py /path/to/backup --write-manifest manifest.json
# Later, verify nothing has rotted or been tampered with:
python3 rp_backup_check.py /path/to/backup --verify-manifest manifest.json
```

Exit code: `1` if any error-level finding, `0` otherwise (warnings
allowed), `2` if the argument is not a directory. That makes it usable
in a cron job or a quarterly backup drill script.

## Example reports

Synthetic fixtures only — no real keys. Full files in `examples/`.

Clean backup:

```
$ python3 rp_backup_check.py clean-backup/
scanned 2 files, 2 keystores, 2 unique validator pubkeys; 0 errors, 0 warnings
exit code: 0
```

Failing backup (duplicate key, corrupt keystore, plaintext-mnemonic
filename, world-readable keystore):

```
$ python3 rp_backup_check.py failing-backup/
[ERROR] mnemonic-backup.txt: file name suggests plaintext secret material; a node mnemonic belongs offline (paper/metal), never in a digital backup
[WARN] validator_keys/keystore-1.json: keystore is world-readable; restrict permissions (chmod 600)
[ERROR] validator_keys/keystore-broken.json: keystore JSON does not parse (corrupt backup?)
[ERROR] validator_keys/keystore-copy.json: duplicate validator pubkey also in validator_keys/keystore-1.json (duplicate keys risk double-signing if both are loaded)
scanned 4 files, 3 keystores, 1 unique validator pubkeys; 3 errors, 1 warnings
exit code: 1
```

## Which recovery path applies to you?

See `RECOVERY-CHECKLIST.md`. Short version: if your node wallet was
created with the Smart Node, the 24-word mnemonic is the recovery path.
If you generated validator keys externally, you additionally need those
private keystore files — they cannot be recovered from the node wallet.
Always follow the official Rocket Pool backup/recovery documentation for
the actual restore procedure; this tool only validates the backup, it
does not perform recovery.

## Tests

8 tests in `tests/test_rp_backup_check.py` (synthetic fixtures only):
clean backup, duplicate pubkey, corrupt keystore, plaintext-mnemonic
filename, world-readable keystore, stale file, manifest round-trip +
tamper detection, empty directory.

```bash
python3 -m unittest discover -s tests -v
```

## Status and limitations

Prototype submitted with a Rocket Pool GMC Round 44 grant application
(post #16 in the Round 44 application thread). Known limitations of the
prototype, addressed in the proposed milestones: keystore detection is
by filename/path hints, there is no HTML report yet, no config/settings
inventory, and guides are English-only so far. It does not check
on-chain configuration and does not monitor a live node — other tools
cover that.

MIT licensed.
