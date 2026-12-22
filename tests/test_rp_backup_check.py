import json
import os
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
import rp_backup_check as rbc

PUBKEY_A = "ab" * 48
PUBKEY_B = "cd" * 48


def make_keystore(dirpath: Path, name: str, pubkey: str, mode=0o600):
    dirpath.mkdir(parents=True, exist_ok=True)
    p = dirpath / name
    p.write_text(json.dumps({
        "pubkey": pubkey,
        "crypto": {"ciphertext": "00", "cipher": "aes-128-ctr"},
        "version": 4,
    }))
    os.chmod(p, mode)
    return p


def test_clean_backup(tmp_path):
    make_keystore(tmp_path / "validators", "keystore-1.json", PUBKEY_A)
    make_keystore(tmp_path / "validators", "keystore-2.json", PUBKEY_B)
    summary, findings = rbc.scan(tmp_path)
    assert summary["keystores_found"] == 2
    assert summary["unique_validator_pubkeys"] == 2
    assert summary["errors"] == 0


def test_duplicate_pubkey_is_error(tmp_path):
    make_keystore(tmp_path / "validators", "keystore-1.json", PUBKEY_A)
    make_keystore(tmp_path / "validators", "keystore-2.json", PUBKEY_A)
    summary, findings = rbc.scan(tmp_path)
    assert summary["errors"] == 1
    assert "duplicate" in findings[0][2]


def test_corrupt_keystore_is_error(tmp_path):
    d = tmp_path / "validators"
    d.mkdir()
    (d / "keystore-bad.json").write_text("{not json")
    summary, _ = rbc.scan(tmp_path)
    assert summary["errors"] == 1


def test_plaintext_mnemonic_file_is_error(tmp_path):
    (tmp_path / "mnemonic.txt").write_text("placeholder")
    summary, findings = rbc.scan(tmp_path)
    assert summary["errors"] == 1
    # secret contents must never appear in findings
    assert "placeholder" not in str(findings)


def test_world_readable_keystore_warns(tmp_path):
    make_keystore(tmp_path / "validators", "keystore-1.json", PUBKEY_A, mode=0o644)
    summary, _ = rbc.scan(tmp_path)
    assert summary["warnings"] >= 1
    assert summary["errors"] == 0


def test_stale_file_warns(tmp_path):
    p = make_keystore(tmp_path / "validators", "keystore-1.json", PUBKEY_A)
    old = time.time() - 200 * 86400
    os.utime(p, (old, old))
    summary, _ = rbc.scan(tmp_path, stale_days=90)
    assert summary["warnings"] >= 1


def test_manifest_roundtrip_and_tamper(tmp_path):
    make_keystore(tmp_path / "validators", "keystore-1.json", PUBKEY_A)
    manifest = tmp_path.parent / "manifest.json"
    assert rbc.write_manifest(tmp_path, manifest) == 1
    assert rbc.verify_manifest(tmp_path, manifest) == []
    (tmp_path / "validators" / "keystore-1.json").write_text("{}")
    findings = rbc.verify_manifest(tmp_path, manifest)
    assert len(findings) == 1 and findings[0][0] == "ERROR"


def test_empty_dir_is_error(tmp_path):
    summary, _ = rbc.scan(tmp_path)
    assert summary["errors"] == 1
