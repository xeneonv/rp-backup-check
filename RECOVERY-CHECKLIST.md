# Recovery-path checklist (draft for repo)

Work out which path applies **before** you need it. This checklist does
not replace the official Rocket Pool documentation — follow the official
"Backing Up Your Node" and wallet recovery guides for the actual
procedure, because procedures can change.

## Path A — Node wallet created with the Smart Node

- [ ] The 24-word mnemonic is written down offline (paper/metal), never
      stored as a file, photo, or cloud note.
- [ ] You know where the offline copy is and who else could access it.
- [ ] `rp-backup-check` on your backup directory reports 0 errors.
- [ ] You have re-checked the backup in the last quarter
      (`--verify-manifest` against the manifest from backup day).

## Path B — Validator keys generated externally

Everything in Path A, plus:

- [ ] Every validator's private keystore file is in the backup —
      these cannot be recovered from the node wallet mnemonic.
- [ ] The keystore password is stored separately from the keystores
      themselves (a backup containing both, unencrypted, is a single
      point of total compromise).
- [ ] No validator pubkey appears twice in the backup
      (`rp-backup-check` flags duplicates as errors: loading both
      copies risks double-signing).
- [ ] Keystore files are not world-readable (`chmod 600`).

## Either path

- [ ] At least one backup copy is physically separate from the node
      machine (different device/location), so one disk failure or
      theft cannot take both.
- [ ] You have done a dry-run check with synthetic/fixture data so the
      first time you read a report is not during a real incident.
- [ ] If you ask for support, share the `rp-backup-check` report —
      it contains no secret material by design — never the backup
      itself, a mnemonic, or a password.
