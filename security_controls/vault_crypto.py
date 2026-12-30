"""Authenticated secret-vault envelope using AES-256-GCM, scrypt KDF, and AAD binding.

Security invariants:
- Key derivation uses ``scrypt`` with a per-secret 128-bit CSPRNG salt and
  strict lower bounds on cost parameters (``n >= 2**14``, ``r >= 8``, ``p >= 1``).
- Encryption uses ``AES-256-GCM`` (``cryptography.hazmat.primitives.ciphers.aead.AESGCM``)
  with fresh CSPRNG 96-bit nonces and Associated Authenticated Data (AAD) binding
  ``schema_version`` and ``key_name`` so ciphertext cannot be transplanted
  across keys or schemas.
- Secret values and passphrases are never echoed in exceptions or ``repr()``;
  passphrase checks compare derived verifiers in constant time via
  ``hmac.compare_digest``.
- Persistent vault I/O refuses symlinks on the file or parent directories,
  writes atomically with ``fsync`` + ``os.replace``, enforces ``0600`` mode, and
  rejects group/world-accessible vault files on read.
"""

from __future__ import annotations

import base64
import binascii
import hmac
import json
import os
import re
import secrets
import stat
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

SCHEMA_VERSION = 1
CIPHER_NAME = "AES-256-GCM"
KDF_NAME = "scrypt"
SALT_BYTES = 16
NONCE_BYTES = 12
KEY_BYTES = 32
DEFAULT_SCRYPT_N = 1 << 14
DEFAULT_SCRYPT_R = 8
DEFAULT_SCRYPT_P = 1
_MIN_SCRYPT_N = 1 << 14
_MAX_SCRYPT_N = 1 << 20
_KEY_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


class VaultError(Exception):
    """Base error for vault cryptography and storage failures."""


class VaultDecryptionError(VaultError):
    """Raised when ciphertext authentication, AAD, or passphrase verification fails."""


class VaultFormatError(VaultError):
    """Raised when a serialized envelope or vault file is malformed."""


class VaultPathError(VaultError):
    """Raised when a vault path violates symlink, regularity, or permission policy."""


def _unique_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out = dict(pairs)
    if len(out) != len(pairs):
        raise VaultFormatError("duplicate JSON object key")
    return out


def _reject_constant(_token: str) -> Any:
    raise VaultFormatError("non-finite JSON constant")


def _validate_key_name(key_name: str) -> str:
    if not isinstance(key_name, str) or not _KEY_NAME_RE.fullmatch(key_name):
        raise ValueError("invalid opaque key_name")
    return key_name


def _validate_secret_bytes(data: bytes | str, label: str) -> bytes:
    if isinstance(data, str):
        raw = data.encode("utf-8")
    elif isinstance(data, bytes):
        raw = data
    else:
        raise ValueError(f"{label} must be bytes or str")
    if not raw:
        raise ValueError(f"{label} must be non-empty")
    return raw


def _validate_scrypt_params(n: int, r: int, p: int) -> tuple[int, int, int]:
    for val, name in ((n, "n"), (r, "r"), (p, "p")):
        if type(val) is not int or val < 1:
            raise ValueError(f"invalid scrypt parameter {name}")
    if n & (n - 1) != 0 or not _MIN_SCRYPT_N <= n <= _MAX_SCRYPT_N:
        raise ValueError("scrypt n must be a power of 2 within policy bounds")
    if r < 8 or r > 64 or p > 16:
        raise ValueError("scrypt r/p out of policy bounds")
    return n, r, p


def _b64_encode(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _b64_decode(text: object, expected_len: int | None = None, *, label: str) -> bytes:
    if not isinstance(text, str) or not text:
        raise VaultFormatError(f"missing {label}")
    try:
        raw = base64.b64decode(text.encode("ascii"), validate=True)
    except (binascii.Error, ValueError) as exc:
        raise VaultFormatError(f"invalid base64 in {label}") from exc
    if expected_len is not None and len(raw) != expected_len:
        raise VaultFormatError(f"unexpected byte length for {label}")
    return raw


def build_aad(key_name: str, schema_version: int = SCHEMA_VERSION) -> bytes:
    """Construct canonical AAD binding schema version and opaque key name."""
    _validate_key_name(key_name)
    if type(schema_version) is not int or schema_version != SCHEMA_VERSION:
        raise VaultFormatError("unsupported schema_version")
    return json.dumps(
        {"key": key_name, "schema": schema_version},
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")


def derive_key(
    passphrase: bytes | str,
    salt: bytes,
    *,
    n: int = DEFAULT_SCRYPT_N,
    r: int = DEFAULT_SCRYPT_R,
    p: int = DEFAULT_SCRYPT_P,
) -> bytes:
    """Derive a 256-bit key using scrypt."""
    pw = _validate_secret_bytes(passphrase, "passphrase")
    if not isinstance(salt, bytes) or len(salt) != SALT_BYTES:
        raise ValueError(f"salt must be {SALT_BYTES} bytes")
    _validate_scrypt_params(n, r, p)
    kdf = Scrypt(salt=salt, length=KEY_BYTES, n=n, r=r, p=p)
    return kdf.derive(pw)


def constant_time_equal(left: bytes | str, right: bytes | str) -> bool:
    """Constant-time equality check returning False on mismatched types."""
    if type(left) is not type(right):
        return False
    if isinstance(left, str) and isinstance(right, str):
        return hmac.compare_digest(left.encode("utf-8"), right.encode("utf-8"))
    if isinstance(left, bytes) and isinstance(right, bytes):
        return hmac.compare_digest(left, right)
    return False


@dataclass(frozen=True)
class PassphraseVerifier:
    """Salted scrypt verifier supporting constant-time passphrase validation."""

    schema_version: int
    kdf: str
    n: int
    r: int
    p: int
    salt_b64: str
    digest_b64: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "kdf": self.kdf,
            "n": self.n,
            "r": self.r,
            "p": self.p,
            "salt": self.salt_b64,
            "digest": self.digest_b64,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> PassphraseVerifier:
        if not isinstance(data, dict):
            raise VaultFormatError("verifier must be a JSON object")
        expected = {"schema_version", "kdf", "n", "r", "p", "salt", "digest"}
        if set(data.keys()) != expected:
            raise VaultFormatError("unexpected verifier fields")
        if data["schema_version"] != SCHEMA_VERSION or data["kdf"] != KDF_NAME:
            raise VaultFormatError("unsupported verifier schema or KDF")
        n, r, p = _validate_scrypt_params(data["n"], data["r"], data["p"])
        salt = _b64_decode(data["salt"], SALT_BYTES, label="salt")
        digest = _b64_decode(data["digest"], KEY_BYTES, label="digest")
        return cls(
            schema_version=SCHEMA_VERSION,
            kdf=KDF_NAME,
            n=n,
            r=r,
            p=p,
            salt_b64=_b64_encode(salt),
            digest_b64=_b64_encode(digest),
        )


def create_passphrase_verifier(
    passphrase: bytes | str,
    *,
    n: int = DEFAULT_SCRYPT_N,
    r: int = DEFAULT_SCRYPT_R,
    p: int = DEFAULT_SCRYPT_P,
) -> PassphraseVerifier:
    """Create a salted scrypt passphrase verifier without storing the passphrase."""
    salt = secrets.token_bytes(SALT_BYTES)
    derived = derive_key(passphrase, salt, n=n, r=r, p=p)
    digest = hmac.digest(derived, b"vault-passphrase-verifier-v1", "sha256")
    return PassphraseVerifier(
        schema_version=SCHEMA_VERSION,
        kdf=KDF_NAME,
        n=n,
        r=r,
        p=p,
        salt_b64=_b64_encode(salt),
        digest_b64=_b64_encode(digest),
    )


def verify_passphrase(passphrase: bytes | str, verifier: PassphraseVerifier) -> bool:
    """Verify a passphrase against ``verifier`` in constant time."""
    salt = _b64_decode(verifier.salt_b64, SALT_BYTES, label="salt")
    expected = _b64_decode(verifier.digest_b64, KEY_BYTES, label="digest")
    derived = derive_key(passphrase, salt, n=verifier.n, r=verifier.r, p=verifier.p)
    actual = hmac.digest(derived, b"vault-passphrase-verifier-v1", "sha256")
    return constant_time_equal(actual, expected)


@dataclass(frozen=True)
class EncryptedEnvelope:
    """Authenticated AES-256-GCM envelope bound to ``schema_version`` and ``key_name``."""

    schema_version: int
    cipher: str
    kdf: str
    n: int
    r: int
    p: int
    key_name: str
    salt_b64: str
    nonce_b64: str
    ciphertext_b64: str

    def __repr__(self) -> str:
        return (
            f"EncryptedEnvelope(schema_version={self.schema_version}, "
            f"cipher={self.cipher!r}, key_name={self.key_name!r})"
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "cipher": self.cipher,
            "kdf": self.kdf,
            "n": self.n,
            "r": self.r,
            "p": self.p,
            "key_name": self.key_name,
            "salt": self.salt_b64,
            "nonce": self.nonce_b64,
            "ciphertext": self.ciphertext_b64,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> EncryptedEnvelope:
        if not isinstance(data, dict):
            raise VaultFormatError("envelope must be a JSON object")
        expected = {
            "schema_version",
            "cipher",
            "kdf",
            "n",
            "r",
            "p",
            "key_name",
            "salt",
            "nonce",
            "ciphertext",
        }
        if set(data.keys()) != expected:
            raise VaultFormatError("unexpected envelope fields")
        if (
            data["schema_version"] != SCHEMA_VERSION
            or data["cipher"] != CIPHER_NAME
            or data["kdf"] != KDF_NAME
        ):
            raise VaultFormatError("unsupported envelope version, cipher, or KDF")
        n, r, p = _validate_scrypt_params(data["n"], data["r"], data["p"])
        key_name = _validate_key_name(data["key_name"])
        salt = _b64_decode(data["salt"], SALT_BYTES, label="salt")
        nonce = _b64_decode(data["nonce"], NONCE_BYTES, label="nonce")
        ct = _b64_decode(data["ciphertext"], label="ciphertext")
        if len(ct) < 16:
            raise VaultFormatError("truncated AES-GCM tag")
        return cls(
            schema_version=SCHEMA_VERSION,
            cipher=CIPHER_NAME,
            kdf=KDF_NAME,
            n=n,
            r=r,
            p=p,
            key_name=key_name,
            salt_b64=_b64_encode(salt),
            nonce_b64=_b64_encode(nonce),
            ciphertext_b64=_b64_encode(ct),
        )


def encrypt_secret(
    key_name: str,
    plaintext: bytes | str,
    passphrase: bytes | str,
    *,
    n: int = DEFAULT_SCRYPT_N,
    r: int = DEFAULT_SCRYPT_R,
    p: int = DEFAULT_SCRYPT_P,
) -> EncryptedEnvelope:
    """Encrypt ``plaintext`` under ``passphrase`` with schema+key AAD binding."""
    _validate_key_name(key_name)
    pt = _validate_secret_bytes(plaintext, "plaintext")
    salt = secrets.token_bytes(SALT_BYTES)
    nonce = secrets.token_bytes(NONCE_BYTES)
    key = derive_key(passphrase, salt, n=n, r=r, p=p)
    aad = build_aad(key_name, SCHEMA_VERSION)
    ciphertext = AESGCM(key).encrypt(nonce, pt, aad)
    return EncryptedEnvelope(
        schema_version=SCHEMA_VERSION,
        cipher=CIPHER_NAME,
        kdf=KDF_NAME,
        n=n,
        r=r,
        p=p,
        key_name=key_name,
        salt_b64=_b64_encode(salt),
        nonce_b64=_b64_encode(nonce),
        ciphertext_b64=_b64_encode(ciphertext),
    )


def decrypt_secret(
    envelope: EncryptedEnvelope,
    passphrase: bytes | str,
    *,
    expected_key_name: str | None = None,
) -> bytes:
    """Verify AAD and decrypt ``envelope``; raises ``VaultDecryptionError`` on mismatch."""
    if not isinstance(envelope, EncryptedEnvelope):
        raise VaultFormatError("expected EncryptedEnvelope")
    if expected_key_name is not None and not constant_time_equal(
        envelope.key_name, _validate_key_name(expected_key_name)
    ):
        raise VaultDecryptionError("envelope key_name does not match expected key")
    salt = _b64_decode(envelope.salt_b64, SALT_BYTES, label="salt")
    nonce = _b64_decode(envelope.nonce_b64, NONCE_BYTES, label="nonce")
    ciphertext = _b64_decode(envelope.ciphertext_b64, label="ciphertext")
    key = derive_key(
        passphrase, salt, n=envelope.n, r=envelope.r, p=envelope.p
    )
    aad = build_aad(envelope.key_name, envelope.schema_version)
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, aad)
    except InvalidTag as exc:
        raise VaultDecryptionError("authentication tag mismatch") from exc


def _check_safe_path(path: Path) -> None:
    if any(p.is_symlink() for p in (path, *path.parents)):
        raise VaultPathError("refusing symlink in vault path")
    try:
        st = path.lstat()
    except FileNotFoundError:
        return
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise VaultPathError("vault target is not a regular file")


def write_vault_file(path: str | Path, entries: dict[str, EncryptedEnvelope]) -> None:
    """Atomically write an encrypted vault JSON file with strict ``0600`` mode."""
    target = Path(path)
    _check_safe_path(target)
    if not target.parent.is_dir():
        raise VaultPathError("vault parent directory does not exist")
    payload = {
        "schema_version": SCHEMA_VERSION,
        "entries": {
            _validate_key_name(k): v.to_dict() for k, v in sorted(entries.items())
        },
    }
    encoded = json.dumps(payload, indent=2, sort_keys=True) + "\n"
    fd, tmp_name = tempfile.mkstemp(
        prefix=f".{target.name}.", suffix=".tmp", dir=str(target.parent)
    )
    try:
        os.chmod(tmp_name, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(encoded)
            fh.flush()
            os.fsync(fh.fileno())
        os.chmod(tmp_name, 0o600)
        os.replace(tmp_name, target)
    except BaseException:
        Path(tmp_name).unlink(missing_ok=True)
        raise


def read_vault_file(path: str | Path) -> dict[str, EncryptedEnvelope]:
    """Read and validate an encrypted vault JSON file, refusing symlinks or weak perms."""
    target = Path(path)
    if any(p.is_symlink() for p in (target, *target.parents)):
        raise VaultPathError("refusing symlink in vault path")
    try:
        fd = os.open(target, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as exc:
        if getattr(exc, "errno", None) == getattr(os, "ELOOP", 40):
            raise VaultPathError("refusing symlink in vault path") from exc
        raise VaultPathError(f"cannot open vault file safely ({type(exc).__name__})") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise VaultPathError("vault file is not a regular file")
        if stat.S_IMODE(st.st_mode) & 0o077 != 0:
            raise VaultPathError("vault file permissions must not allow group/other access")
        with os.fdopen(fd, "r", encoding="utf-8") as fh:
            fd = -1
            raw = fh.read()
    finally:
        if fd != -1:
            os.close(fd)

    try:
        data = json.loads(
            raw, object_pairs_hook=_unique_pairs, parse_constant=_reject_constant
        )
    except VaultFormatError:
        raise
    except (ValueError, UnicodeDecodeError, RecursionError) as exc:
        raise VaultFormatError("invalid vault JSON") from exc

    if not isinstance(data, dict) or set(data.keys()) != {"schema_version", "entries"}:
        raise VaultFormatError("invalid vault top-level structure")
    if data["schema_version"] != SCHEMA_VERSION or not isinstance(data["entries"], dict):
        raise VaultFormatError("unsupported vault schema_version")
    out: dict[str, EncryptedEnvelope] = {}
    for k, v in data["entries"].items():
        env = EncryptedEnvelope.from_dict(v)
        if k != env.key_name:
            raise VaultFormatError("entry key mismatch with envelope key_name")
        out[k] = env
    return out
