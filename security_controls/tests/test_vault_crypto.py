"""Tests for AES-256-GCM secret-vault envelope, scrypt KDF, AAD binding, and 0600 I/O."""

from __future__ import annotations

import base64
import hmac
import json
import os
import stat
from pathlib import Path

import pytest

from security_controls import vault_crypto as vc

MASTER_PW = "synthetic-master-passphrase-for-test"
SECRET_VAL = b"synthetic-api-credential-value"


def test_encrypt_decrypt_round_trip_and_fresh_nonces():
    env1 = vc.encrypt_secret("stripe_key", SECRET_VAL, MASTER_PW)
    env2 = vc.encrypt_secret("stripe_key", SECRET_VAL, MASTER_PW)
    assert env1.nonce_b64 != env2.nonce_b64
    assert env1.salt_b64 != env2.salt_b64
    assert len(base64.b64decode(env1.nonce_b64)) == vc.NONCE_BYTES
    assert len(base64.b64decode(env1.salt_b64)) == vc.SALT_BYTES
    assert SECRET_VAL.decode() not in repr(env1)
    assert SECRET_VAL.decode() not in json.dumps(env1.to_dict())
    assert vc.decrypt_secret(env1, MASTER_PW, expected_key_name="stripe_key") == SECRET_VAL


def test_wrong_passphrase_and_tampering_rejected():
    env = vc.encrypt_secret("db_password", SECRET_VAL, MASTER_PW)
    with pytest.raises(vc.VaultDecryptionError):
        vc.decrypt_secret(env, "wrong-passphrase")

    # Tamper ciphertext byte
    ct = bytearray(base64.b64decode(env.ciphertext_b64))
    ct[0] ^= 0xFF
    tampered = vc.EncryptedEnvelope.from_dict(
        {**env.to_dict(), "ciphertext": base64.b64encode(bytes(ct)).decode("ascii")}
    )
    with pytest.raises(vc.VaultDecryptionError):
        vc.decrypt_secret(tampered, MASTER_PW)

    # Tamper nonce
    nonce = bytearray(base64.b64decode(env.nonce_b64))
    nonce[0] ^= 0x01
    bad_nonce = vc.EncryptedEnvelope.from_dict(
        {**env.to_dict(), "nonce": base64.b64encode(bytes(nonce)).decode("ascii")}
    )
    with pytest.raises(vc.VaultDecryptionError):
        vc.decrypt_secret(bad_nonce, MASTER_PW)


def test_aad_binding_prevents_key_or_schema_transplant():
    env = vc.encrypt_secret("key_alpha", SECRET_VAL, MASTER_PW)
    # Re-labeling key_name without re-encrypting fails GCM authentication tag check.
    transplanted = vc.EncryptedEnvelope.from_dict({**env.to_dict(), "key_name": "key_beta"})
    with pytest.raises(vc.VaultDecryptionError):
        vc.decrypt_secret(transplanted, MASTER_PW)

    with pytest.raises(vc.VaultDecryptionError):
        vc.decrypt_secret(env, MASTER_PW, expected_key_name="key_beta")

    with pytest.raises(vc.VaultFormatError):
        vc.EncryptedEnvelope.from_dict({**env.to_dict(), "schema_version": 99})


def test_passphrase_verifier_uses_constant_time_comparison(monkeypatch):
    verifier = vc.create_passphrase_verifier(MASTER_PW)
    calls = []
    real_compare = hmac.compare_digest

    def spy_compare(a, b):
        calls.append(True)
        return real_compare(a, b)

    monkeypatch.setattr(vc.hmac, "compare_digest", spy_compare)
    assert vc.verify_passphrase(MASTER_PW, verifier) is True
    assert vc.verify_passphrase("wrong-passphrase", verifier) is False
    assert len(calls) == 2

    round_tripped = vc.PassphraseVerifier.from_dict(
        json.loads(json.dumps(verifier.to_dict()))
    )
    assert vc.verify_passphrase(MASTER_PW, round_tripped) is True


def test_scrypt_cost_floor_and_invalid_inputs():
    with pytest.raises(ValueError):
        vc.encrypt_secret("k", SECRET_VAL, MASTER_PW, n=1024)
    with pytest.raises(ValueError):
        vc.encrypt_secret("bad/key", SECRET_VAL, MASTER_PW)
    with pytest.raises(ValueError):
        vc.encrypt_secret("k", "", MASTER_PW)
    with pytest.raises(ValueError):
        vc.encrypt_secret("k", SECRET_VAL, "")


def test_atomic_0600_vault_file_round_trip_and_symlink_or_perm_refusal(tmp_path: Path):
    vault_path = tmp_path / "vault.json"
    env = vc.encrypt_secret("token_a", SECRET_VAL, MASTER_PW)
    vc.write_vault_file(vault_path, {"token_a": env})

    assert stat.S_IMODE(vault_path.stat().st_mode) == 0o600
    loaded = vc.read_vault_file(vault_path)
    assert vc.decrypt_secret(loaded["token_a"], MASTER_PW) == SECRET_VAL

    # Group/world readable vault file is refused fail-closed.
    os.chmod(vault_path, 0o644)
    with pytest.raises(vc.VaultPathError, match="permissions"):
        vc.read_vault_file(vault_path)
    os.chmod(vault_path, 0o600)

    # Symlink target is refused for both read and write without touching real target.
    real_target = tmp_path / "real.txt"
    real_target.write_text("untouched", encoding="utf-8")
    link = tmp_path / "link.json"
    link.symlink_to(real_target)
    with pytest.raises(vc.VaultPathError, match="symlink"):
        vc.write_vault_file(link, {"token_a": env})
    with pytest.raises(vc.VaultPathError, match="symlink"):
        vc.read_vault_file(link)
    assert real_target.read_text(encoding="utf-8") == "untouched"

    # Symlink parent directory is also refused.
    link_dir = tmp_path / "link_dir"
    link_dir.symlink_to(tmp_path)
    with pytest.raises(vc.VaultPathError, match="symlink"):
        vc.write_vault_file(link_dir / "nested.json", {"token_a": env})
    with pytest.raises(vc.VaultPathError, match="symlink"):
        vc.read_vault_file(link_dir / "vault.json")


def test_vault_file_rejects_duplicate_json_keys_and_key_mismatch(tmp_path: Path):
    vault_path = tmp_path / "dup.json"
    env = vc.encrypt_secret("token_a", SECRET_VAL, MASTER_PW)
    vc.write_vault_file(vault_path, {"token_a": env})
    raw = vault_path.read_text(encoding="utf-8")
    dup_raw = raw.replace('"entries":', '"entries": {}, "entries":')
    vault_path.write_text(dup_raw, encoding="utf-8")
    with pytest.raises(vc.VaultFormatError, match="duplicate"):
        vc.read_vault_file(vault_path)

    mismatch = {"schema_version": 1, "entries": {"wrong_key": env.to_dict()}}
    vault_path.write_text(json.dumps(mismatch), encoding="utf-8")
    with pytest.raises(vc.VaultFormatError, match="mismatch"):
        vc.read_vault_file(vault_path)


def test_b64_decode_and_constant_time_equal_edge_cases():
    class SubStr(str):
        pass

    assert vc.constant_time_equal("abc", "abc") is True
    assert vc.constant_time_equal(b"abc", b"abc") is True
    assert vc.constant_time_equal("abc", b"abc") is False
    assert vc.constant_time_equal(SubStr("abc"), "abc") is False
    assert vc.constant_time_equal(SubStr("abc"), SubStr("abc")) is True

    with pytest.raises(vc.VaultFormatError, match="invalid base64"):
        vc._b64_decode("not!valid!b64", label="salt")
    with pytest.raises(vc.VaultFormatError, match="invalid base64"):
        vc._b64_decode("é", label="salt")
