#!/usr/bin/env python3
"""rp-backup-check: offline Rocket Pool Smart Node backup-readiness validator.

Read-only, standard library only, no network. It never asks for a mnemonic
or password, never decrypts a keystore, and never prints secret material:
password/secret files are checked for existence and permissions only and
their contents are not read. Keystore JSON is parsed only for structural
fields (pubkey / crypto presence); the encrypted payload is not output.
"""
import argparse
import hashlib
import json
import os
import stat
import sys
import time
from pathlib import Path

SENSITIVE_NAME_HINTS = ("mnemonic", "seed", "private-key", "private_key", "privkey")
KEYSTORE_HINTS = ("keystore", "validator_keys", "validators")
STALE_DAYS_DEFAULT = 90


def sha256_of(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def is_world_readable(path: Path) -> bool:
    return bool(path.stat().st_mode & stat.S_IROTH)


def looks_like_keystore(path: Path) -> bool:
    name = path.name.lower()
    if path.suffix.lower() != ".json":
        return False
    return any(hint in str(path.parent).lower() or hint in name for hint in KEYSTORE_HINTS)


def check_keystore(path: Path, findings: list) -> str | None:
    """Return normalised pubkey if structurally valid, else None."""
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        findings.append(("ERROR", path, "keystore JSON does not parse (corrupt backup?)"))
        return None
    pubkey = str(data.get("pubkey", "")).lower().removeprefix("0x")
    crypto = data.get("crypto") or data.get("Crypto")
    if len(pubkey) != 96 or any(c not in "0123456789abcdef" for c in pubkey):
        findings.append(("ERROR", path, "keystore pubkey missing or not 48-byte hex"))
        return None
    if not isinstance(crypto, dict) or "ciphertext" not in crypto:
        findings.append(("ERROR", path, "keystore crypto/ciphertext section missing"))
        return None
    return pubkey


def scan(root: Path, stale_days: int = STALE_DAYS_DEFAULT, now: float | None = None):
    now = time.time() if now is None else now
    findings = []  # (level, path, message)
    pubkeys = {}
    files = [p for p in sorted(root.rglob("*")) if p.is_file()]
    if not files:
        findings.append(("ERROR", root, "backup directory is empty"))
    keystore_count = 0
    for path in files:
        rel = path.relative_to(root)
        name = path.name.lower()
        if any(hint in name for hint in SENSITIVE_NAME_HINTS):
            findings.append((
                "ERROR", rel,
                "file name suggests plaintext secret material; a node mnemonic "
                "belongs offline (paper/metal), never in a digital backup",
            ))
        if looks_like_keystore(path):
            keystore_count += 1
            pubkey = check_keystore(path, findings)
            if pubkey:
                if pubkey in pubkeys:
                    findings.append((
                        "ERROR", rel,
                        f"duplicate validator pubkey also in {pubkeys[pubkey]} "
                        "(duplicate keys risk double-signing if both are loaded)",
                    ))
                else:
                    pubkeys[pubkey] = rel
            if is_world_readable(path):
                findings.append(("WARN", rel, "keystore is world-readable; restrict permissions (chmod 600)"))
        if "password" in name or "secret" in name:
            # Existence/permissions only: contents are deliberately not read.
            if is_world_readable(path):
                findings.append(("WARN", rel, "password/secret file is world-readable; restrict permissions (chmod 600)"))
        age_days = (now - path.stat().st_mtime) / 86400
        if age_days > stale_days:
            findings.append(("WARN", rel, f"file is {age_days:.0f} days old (>{stale_days}); backup may be stale"))
    summary = {
        "files_scanned": len(files),
        "keystores_found": keystore_count,
        "unique_validator_pubkeys": len(pubkeys),
        "errors": sum(1 for f in findings if f[0] == "ERROR"),
        "warnings": sum(1 for f in findings if f[0] == "WARN"),
    }
    return summary, findings


def write_manifest(root: Path, manifest_path: Path) -> int:
    entries = {}
    for path in sorted(root.rglob("*")):
        if path.is_file() and path.resolve() != manifest_path.resolve():
            entries[str(path.relative_to(root))] = sha256_of(path)
    manifest_path.write_text(json.dumps(entries, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return len(entries)


def verify_manifest(root: Path, manifest_path: Path):
    entries = json.loads(manifest_path.read_text(encoding="utf-8"))
    findings = []
    for rel, expected in sorted(entries.items()):
        path = root / rel
        if not path.is_file():
            findings.append(("ERROR", Path(rel), "file in manifest is missing from backup"))
        elif sha256_of(path) != expected:
            findings.append(("ERROR", Path(rel), "checksum mismatch vs manifest (file changed or corrupted)"))
    return findings


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("backup_dir", type=Path)
    ap.add_argument("--stale-days", type=int, default=STALE_DAYS_DEFAULT)
    ap.add_argument("--json", action="store_true", help="emit JSON report")
    ap.add_argument("--write-manifest", type=Path, help="write sha256 manifest to this path")
    ap.add_argument("--verify-manifest", type=Path, help="verify backup against this manifest")
    args = ap.parse_args(argv)
    if not args.backup_dir.is_dir():
        print(f"error: {args.backup_dir} is not a directory", file=sys.stderr)
        return 2
    summary, findings = scan(args.backup_dir, stale_days=args.stale_days)
    if args.verify_manifest:
        findings += verify_manifest(args.backup_dir, args.verify_manifest)
        summary["errors"] = sum(1 for f in findings if f[0] == "ERROR")
        summary["warnings"] = sum(1 for f in findings if f[0] == "WARN")
    if args.write_manifest:
        summary["manifest_entries"] = write_manifest(args.backup_dir, args.write_manifest)
    if args.json:
        print(json.dumps({
            "summary": summary,
            "findings": [{"level": lvl, "path": str(p), "message": msg} for lvl, p, msg in findings],
        }, indent=2))
    else:
        for lvl, p, msg in findings:
            print(f"[{lvl}] {p}: {msg}")
        print(
            f"scanned {summary['files_scanned']} files, "
            f"{summary['keystores_found']} keystores, "
            f"{summary['unique_validator_pubkeys']} unique validator pubkeys; "
            f"{summary['errors']} errors, {summary['warnings']} warnings"
        )
    return 1 if summary["errors"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
