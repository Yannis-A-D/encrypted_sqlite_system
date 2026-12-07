"""
pqc.py — Post-Quantum Hybrid Key Encapsulation Mechanism (ML-KEM + X25519).

Implements NIST FIPS 203 ML-KEM (ML-KEM-1024 / ML-KEM-768) combined with classical
X25519 ECDH using an HKDF-SHA-512 combiner (NIST SP 800-56C Rev. 2 / X-Wing style).
"""

from __future__ import annotations

import os
import hmac
import struct
import base64
import hashlib
from dataclasses import dataclass
from typing import Any

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat

try:
    from cryptography.hazmat.primitives.asymmetric import mlkem as _mlkem

    _HAS_MLKEM = hasattr(_mlkem, "MLKEM1024PrivateKey") and hasattr(_mlkem, "MLKEM768PrivateKey")
except Exception:
    _mlkem = None  # type: ignore[assignment]
    _HAS_MLKEM = False


DEFAULT_PQ_SCHEME = "HYBRID-X25519-ML-KEM-1024"

SUPPORTED_PQ_SCHEMES: dict[str, dict[str, Any]] = {
    "HYBRID-X25519-ML-KEM-1024": {
        "scheme_id": 0x01,
        "mlkem_variant": "ML-KEM-1024",
        "is_hybrid": True,
        "mlkem_pub_len": 1568,
        "mlkem_ct_len": 1568,
        "mlkem_seed_len": 64,
        "x25519_pub_len": 32,
        "x25519_priv_len": 32,
        "x25519_ct_len": 32,
    },
    "HYBRID-X25519-ML-KEM-768": {
        "scheme_id": 0x02,
        "mlkem_variant": "ML-KEM-768",
        "is_hybrid": True,
        "mlkem_pub_len": 1184,
        "mlkem_ct_len": 1088,
        "mlkem_seed_len": 64,
        "x25519_pub_len": 32,
        "x25519_priv_len": 32,
        "x25519_ct_len": 32,
    },
    "ML-KEM-1024": {
        "scheme_id": 0x03,
        "mlkem_variant": "ML-KEM-1024",
        "is_hybrid": False,
        "mlkem_pub_len": 1568,
        "mlkem_ct_len": 1568,
        "mlkem_seed_len": 64,
        "x25519_pub_len": 0,
        "x25519_priv_len": 0,
        "x25519_ct_len": 0,
    },
    "ML-KEM-768": {
        "scheme_id": 0x04,
        "mlkem_variant": "ML-KEM-768",
        "is_hybrid": False,
        "mlkem_pub_len": 1184,
        "mlkem_ct_len": 1088,
        "mlkem_seed_len": 64,
        "x25519_pub_len": 0,
        "x25519_priv_len": 0,
        "x25519_ct_len": 0,
    },
}

_SCHEME_ID_TO_NAME: dict[int, str] = {
    meta["scheme_id"]: name for name, meta in SUPPORTED_PQ_SCHEMES.items()
}

_PUB_MAGIC = b"PQP1"
_PRIV_MAGIC = b"PQS1"
_CT_MAGIC = b"PQCT1"
_PUB_TOKEN_PREFIX = "PQPUB1:"
_PRIV_TOKEN_PREFIX = "PQPRIV1:"
_PRIV_ENC_TOKEN_PREFIX = "PQPRIVENC1:"

_HEADER_STRUCT = struct.Struct(">BHH")


def is_pq_supported() -> bool:
    """Return True if native FIPS 203 ML-KEM primitives are available."""
    return _HAS_MLKEM


def _require_mlkem():
    if not _HAS_MLKEM or _mlkem is None:
        raise RuntimeError(
            "Native FIPS 203 ML-KEM support requires cryptography>=48.0.0 with OpenSSL 3.5+/AWS-LC."
        )
    return _mlkem


def _normalize_scheme(scheme: str) -> str:
    if not isinstance(scheme, str):
        raise ValueError("PQ scheme must be a string.")
    normalized = scheme.strip().upper()
    if normalized not in SUPPORTED_PQ_SCHEMES:
        raise ValueError(
            f"Unsupported PQ scheme: {scheme!r}. Supported: {', '.join(SUPPORTED_PQ_SCHEMES)}"
        )
    return normalized


def _get_mlkem_classes(mlkem_variant: str) -> tuple[Any, Any]:
    mlkem = _require_mlkem()
    if mlkem_variant == "ML-KEM-1024":
        return mlkem.MLKEM1024PrivateKey, mlkem.MLKEM1024PublicKey
    if mlkem_variant == "ML-KEM-768":
        return mlkem.MLKEM768PrivateKey, mlkem.MLKEM768PublicKey
    raise ValueError(f"Unsupported ML-KEM variant: {mlkem_variant}")


def _b64_decode_padded(b64_part: str) -> bytes:
    pad = "=" * ((4 - len(b64_part) % 4) % 4)
    return base64.urlsafe_b64decode(b64_part + pad)


@dataclass(frozen=True)
class PQPublicKey:
    """Post-quantum (or hybrid X25519 + ML-KEM) public encapsulation key."""

    scheme: str
    mlkem_public_bytes: bytes
    x25519_public_bytes: bytes = b""

    def __post_init__(self):
        norm = _normalize_scheme(self.scheme)
        object.__setattr__(self, "scheme", norm)
        meta = SUPPORTED_PQ_SCHEMES[norm]
        if not isinstance(self.mlkem_public_bytes, (bytes, bytearray)):
            raise TypeError("mlkem_public_bytes must be bytes.")
        if not isinstance(self.x25519_public_bytes, (bytes, bytearray)):
            raise TypeError("x25519_public_bytes must be bytes.")
        mlkem_b = bytes(self.mlkem_public_bytes)
        x25519_b = bytes(self.x25519_public_bytes)
        object.__setattr__(self, "mlkem_public_bytes", mlkem_b)
        object.__setattr__(self, "x25519_public_bytes", x25519_b)

        if len(mlkem_b) != meta["mlkem_pub_len"]:
            raise ValueError(
                f"Invalid ML-KEM public key length for {norm}: expected {meta['mlkem_pub_len']}, got {len(mlkem_b)}."
            )
        if len(x25519_b) != meta["x25519_pub_len"]:
            raise ValueError(
                f"Invalid X25519 public key length for {norm}: expected {meta['x25519_pub_len']}, got {len(x25519_b)}."
            )

    def to_bytes(self) -> bytes:
        meta = SUPPORTED_PQ_SCHEMES[self.scheme]
        header = _PUB_MAGIC + _HEADER_STRUCT.pack(
            meta["scheme_id"], len(self.mlkem_public_bytes), len(self.x25519_public_bytes)
        )
        return header + self.mlkem_public_bytes + self.x25519_public_bytes

    def to_string(self) -> str:
        return _PUB_TOKEN_PREFIX + base64.urlsafe_b64encode(self.to_bytes()).decode("ascii")

    def fingerprint(self) -> str:
        return hashlib.sha512(self.to_bytes()).hexdigest()[:16]

    def __repr__(self) -> str:
        return f"PQPublicKey(scheme={self.scheme!r}, fingerprint={self.fingerprint()!r})"

    @classmethod
    def from_bytes(cls, data: bytes) -> "PQPublicKey":
        if not isinstance(data, (bytes, bytearray)) or not data.startswith(_PUB_MAGIC):
            raise ValueError("Invalid PQPublicKey binary header.")
        offset = len(_PUB_MAGIC)
        if len(data) < offset + _HEADER_STRUCT.size:
            raise ValueError("Truncated PQPublicKey header.")
        scheme_id, ml_len, x_len = _HEADER_STRUCT.unpack_from(data, offset)
        offset += _HEADER_STRUCT.size
        scheme = _SCHEME_ID_TO_NAME.get(scheme_id)
        if scheme is None:
            raise ValueError(f"Unknown PQ scheme id: {scheme_id}")
        if len(data) != offset + ml_len + x_len:
            raise ValueError("Invalid PQPublicKey payload length.")
        ml_pub = bytes(data[offset : offset + ml_len])
        x_pub = bytes(data[offset + ml_len :])
        return cls(scheme=scheme, mlkem_public_bytes=ml_pub, x25519_public_bytes=x_pub)

    @classmethod
    def from_string(cls, text: str) -> "PQPublicKey":
        if not isinstance(text, str) or not text.startswith(_PUB_TOKEN_PREFIX):
            raise ValueError("Invalid PQPublicKey string token.")
        raw = _b64_decode_padded(text[len(_PUB_TOKEN_PREFIX) :])
        return cls.from_bytes(raw)

    @classmethod
    def parse(cls, key: "PQPublicKey | str | bytes") -> "PQPublicKey":
        if isinstance(key, PQPublicKey):
            return key
        if isinstance(key, str):
            return cls.from_string(key.strip())
        if isinstance(key, (bytes, bytearray)):
            raw = bytes(key)
            if raw.startswith(_PUB_TOKEN_PREFIX.encode("ascii")):
                return cls.from_string(raw.decode("ascii"))
            return cls.from_bytes(raw)
        raise TypeError("Expected PQPublicKey, PQPUB1: string, or encoded bytes.")


class PQPrivateKey:
    """Post-quantum (or hybrid X25519 + ML-KEM) private decapsulation key."""

    __slots__ = ("scheme", "mlkem_seed", "x25519_private_bytes")

    def __init__(self, scheme: str, mlkem_seed: bytes, x25519_private_bytes: bytes = b""):
        norm = _normalize_scheme(scheme)
        meta = SUPPORTED_PQ_SCHEMES[norm]
        if not isinstance(mlkem_seed, (bytes, bytearray)):
            raise TypeError("mlkem_seed must be bytes.")
        if not isinstance(x25519_private_bytes, (bytes, bytearray)):
            raise TypeError("x25519_private_bytes must be bytes.")
        seed_b = bytes(mlkem_seed)
        x_b = bytes(x25519_private_bytes)
        if len(seed_b) != meta["mlkem_seed_len"]:
            raise ValueError(
                f"Invalid ML-KEM seed length for {norm}: expected {meta['mlkem_seed_len']}, got {len(seed_b)}."
            )
        if len(x_b) != meta["x25519_priv_len"]:
            raise ValueError(
                f"Invalid X25519 private key length for {norm}: expected {meta['x25519_priv_len']}, got {len(x_b)}."
            )
        self.scheme: str = norm
        self.mlkem_seed: bytes = seed_b
        self.x25519_private_bytes: bytes = x_b

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, PQPrivateKey):
            return NotImplemented
        return (
            self.scheme == other.scheme
            and hmac.compare_digest(self.mlkem_seed, other.mlkem_seed)
            and hmac.compare_digest(self.x25519_private_bytes, other.x25519_private_bytes)
        )

    def __repr__(self) -> str:
        return f"PQPrivateKey(scheme={self.scheme!r}, fingerprint={self.public_key().fingerprint()!r})"

    def public_key(self) -> PQPublicKey:
        meta = SUPPORTED_PQ_SCHEMES[self.scheme]
        sk_cls, _ = _get_mlkem_classes(meta["mlkem_variant"])
        ml_sk = sk_cls.from_seed_bytes(self.mlkem_seed)
        ml_pub = ml_sk.public_key().public_bytes_raw()
        if meta["is_hybrid"]:
            x_sk = X25519PrivateKey.from_private_bytes(self.x25519_private_bytes)
            x_pub = x_sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        else:
            x_pub = b""
        return PQPublicKey(
            scheme=self.scheme,
            mlkem_public_bytes=ml_pub,
            x25519_public_bytes=x_pub,
        )

    def to_bytes(self) -> bytes:
        meta = SUPPORTED_PQ_SCHEMES[self.scheme]
        header = _PRIV_MAGIC + _HEADER_STRUCT.pack(
            meta["scheme_id"], len(self.mlkem_seed), len(self.x25519_private_bytes)
        )
        return header + self.mlkem_seed + self.x25519_private_bytes

    def to_string(self) -> str:
        return _PRIV_TOKEN_PREFIX + base64.urlsafe_b64encode(self.to_bytes()).decode("ascii")

    def export_encrypted(self, passphrase: str) -> str:
        """Encrypt the private key seed under a passphrase using Argon2id/PBKDF2 + AES-256-GCM."""
        if not passphrase:
            raise ValueError("Passphrase must be non-empty.")
        from .database import _HAS_ARGON2, derive_key_from_passphrase, get_active_kdf_algorithm

        requested_algo = get_active_kdf_algorithm()
        if requested_algo == "ARGON2ID" and _HAS_ARGON2:
            actual_algo = "ARGON2ID"
            algo_code = 0x01
        else:
            actual_algo = "PBKDF2"
            algo_code = 0x02

        salt = os.urandom(16)
        kdf_key, _ = derive_key_from_passphrase(passphrase, salt=salt, algorithm=actual_algo)
        nonce = os.urandom(12)
        aad = b"pq-privkey-export-v1:" + actual_algo.encode("ascii")
        ct = AESGCM(kdf_key).encrypt(nonce, self.to_bytes(), associated_data=aad)
        blob = bytes([algo_code]) + salt + nonce + ct
        return _PRIV_ENC_TOKEN_PREFIX + base64.urlsafe_b64encode(blob).decode("ascii")

    @classmethod
    def from_encrypted(cls, token: str, passphrase: str) -> "PQPrivateKey":
        """Decrypt an encrypted PQPRIVENC1: private key token using the passphrase."""
        if not isinstance(token, str) or not token.startswith(_PRIV_ENC_TOKEN_PREFIX):
            raise ValueError("Invalid encrypted PQPrivateKey token.")
        if not passphrase:
            raise ValueError("Passphrase is required to decrypt PQPrivateKey.")
        from .database import derive_key_from_passphrase

        blob = _b64_decode_padded(token[len(_PRIV_ENC_TOKEN_PREFIX) :])
        if len(blob) < 1 + 16 + 12 + 16:
            raise ValueError("Truncated encrypted PQPrivateKey token.")
        algo_code = blob[0]
        if algo_code == 0x01:
            algo = "ARGON2ID"
        elif algo_code == 0x02:
            algo = "PBKDF2"
        else:
            raise ValueError(f"Unsupported KDF algorithm code in encrypted PQ key: {algo_code}")
        salt = blob[1:17]
        nonce = blob[17:29]
        ct = blob[29:]
        kdf_key, _ = derive_key_from_passphrase(passphrase, salt=salt, algorithm=algo)
        aad = b"pq-privkey-export-v1:" + algo.encode("ascii")
        raw = AESGCM(kdf_key).decrypt(nonce, ct, associated_data=aad)
        return cls.from_bytes(raw)

    @classmethod
    def from_bytes(cls, data: bytes) -> "PQPrivateKey":
        if not isinstance(data, (bytes, bytearray)) or not data.startswith(_PRIV_MAGIC):
            raise ValueError("Invalid PQPrivateKey binary header.")
        offset = len(_PRIV_MAGIC)
        if len(data) < offset + _HEADER_STRUCT.size:
            raise ValueError("Truncated PQPrivateKey header.")
        scheme_id, ml_len, x_len = _HEADER_STRUCT.unpack_from(data, offset)
        offset += _HEADER_STRUCT.size
        scheme = _SCHEME_ID_TO_NAME.get(scheme_id)
        if scheme is None:
            raise ValueError(f"Unknown PQ scheme id: {scheme_id}")
        if len(data) != offset + ml_len + x_len:
            raise ValueError("Invalid PQPrivateKey payload length.")
        ml_seed = bytes(data[offset : offset + ml_len])
        x_priv = bytes(data[offset + ml_len :])
        return cls(scheme=scheme, mlkem_seed=ml_seed, x25519_private_bytes=x_priv)

    @classmethod
    def from_string(cls, text: str) -> "PQPrivateKey":
        if not isinstance(text, str) or not text.startswith(_PRIV_TOKEN_PREFIX):
            raise ValueError("Invalid PQPrivateKey string token.")
        raw = _b64_decode_padded(text[len(_PRIV_TOKEN_PREFIX) :])
        return cls.from_bytes(raw)

    @classmethod
    def parse(
        cls,
        key: "PQPrivateKey | str | bytes",
        passphrase: str | None = None,
    ) -> "PQPrivateKey":
        if isinstance(key, PQPrivateKey):
            return key
        if isinstance(key, str):
            stripped = key.strip()
            if stripped.startswith(_PRIV_ENC_TOKEN_PREFIX):
                if passphrase is None:
                    raise ValueError("Passphrase required for PQPRIVENC1: encrypted key.")
                return cls.from_encrypted(stripped, passphrase)
            return cls.from_string(stripped)
        if isinstance(key, (bytes, bytearray)):
            raw = bytes(key)
            if raw.startswith(_PRIV_ENC_TOKEN_PREFIX.encode("ascii")):
                if passphrase is None:
                    raise ValueError("Passphrase required for PQPRIVENC1: encrypted key.")
                return cls.from_encrypted(raw.decode("ascii"), passphrase)
            if raw.startswith(_PRIV_TOKEN_PREFIX.encode("ascii")):
                return cls.from_string(raw.decode("ascii"))
            return cls.from_bytes(raw)
        raise TypeError("Expected PQPrivateKey, PQPRIV1:/PQPRIVENC1: string, or encoded bytes.")


def generate_pq_keypair(scheme: str = DEFAULT_PQ_SCHEME) -> tuple[PQPrivateKey, PQPublicKey]:
    """Generate a post-quantum (or hybrid X25519 + ML-KEM) keypair."""
    norm = _normalize_scheme(scheme)
    meta = SUPPORTED_PQ_SCHEMES[norm]
    sk_cls, _ = _get_mlkem_classes(meta["mlkem_variant"])
    ml_sk = sk_cls.generate()
    ml_seed = ml_sk.private_bytes_raw()
    if meta["is_hybrid"]:
        x_sk = X25519PrivateKey.generate()
        x_priv_bytes = x_sk.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
    else:
        x_priv_bytes = b""
    priv = PQPrivateKey(scheme=norm, mlkem_seed=ml_seed, x25519_private_bytes=x_priv_bytes)
    return priv, priv.public_key()


def encapsulate(
    public_key: PQPublicKey | str | bytes,
    context: bytes = b"",
) -> tuple[bytes, bytes]:
    """
    Encapsulate a fresh 32-byte shared secret for `public_key`.
    Returns `(shared_secret_32, kem_ciphertext)`.
    """
    pub = PQPublicKey.parse(public_key)
    meta = SUPPORTED_PQ_SCHEMES[pub.scheme]
    _, pk_cls = _get_mlkem_classes(meta["mlkem_variant"])
    ml_pk = pk_cls.from_public_bytes(pub.mlkem_public_bytes)
    mlkem_ss, mlkem_ct = ml_pk.encapsulate()

    if meta["is_hybrid"]:
        recipient_x_pub = X25519PublicKey.from_public_bytes(pub.x25519_public_bytes)
        eph_x_sk = X25519PrivateKey.generate()
        eph_x_pub = eph_x_sk.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        x25519_ss = eph_x_sk.exchange(recipient_x_pub)
        if x25519_ss == b"\x00" * 32:
            raise ValueError("Invalid X25519 low-order shared secret.")

        ikm = mlkem_ss + x25519_ss
        salt = (
            b"encrypted-sqlite-pq-kem-v1:"
            + pub.scheme.encode("ascii")
            + b":"
            + mlkem_ct
            + eph_x_pub
            + pub.mlkem_public_bytes
            + pub.x25519_public_bytes
        )
        info = b"pq-hybrid-kem-shared-secret-v1:" + context
        shared_secret = HKDF(
            algorithm=hashes.SHA512(),
            length=32,
            salt=salt,
            info=info,
        ).derive(ikm)
        kem_ciphertext = (
            _CT_MAGIC
            + _HEADER_STRUCT.pack(meta["scheme_id"], len(mlkem_ct), len(eph_x_pub))
            + mlkem_ct
            + eph_x_pub
        )
        return shared_secret, kem_ciphertext

    ikm = mlkem_ss
    salt = (
        b"encrypted-sqlite-pq-kem-v1:"
        + pub.scheme.encode("ascii")
        + b":"
        + mlkem_ct
        + pub.mlkem_public_bytes
    )
    info = b"pq-kem-shared-secret-v1:" + context
    shared_secret = HKDF(
        algorithm=hashes.SHA512(),
        length=32,
        salt=salt,
        info=info,
    ).derive(ikm)
    kem_ciphertext = (
        _CT_MAGIC
        + _HEADER_STRUCT.pack(meta["scheme_id"], len(mlkem_ct), 0)
        + mlkem_ct
    )
    return shared_secret, kem_ciphertext


def decapsulate(
    private_key: PQPrivateKey | str | bytes,
    kem_ciphertext: bytes,
    context: bytes = b"",
) -> bytes:
    """
    Decapsulate `kem_ciphertext` using `private_key` to recover the 32-byte shared secret.
    """
    priv = PQPrivateKey.parse(private_key)
    meta = SUPPORTED_PQ_SCHEMES[priv.scheme]

    if not isinstance(kem_ciphertext, (bytes, bytearray)) or not kem_ciphertext.startswith(_CT_MAGIC):
        raise ValueError("Invalid PQ KEM ciphertext header.")
    offset = len(_CT_MAGIC)
    if len(kem_ciphertext) < offset + _HEADER_STRUCT.size:
        raise ValueError("Truncated PQ KEM ciphertext header.")
    scheme_id, ml_ct_len, x_ct_len = _HEADER_STRUCT.unpack_from(kem_ciphertext, offset)
    offset += _HEADER_STRUCT.size

    ct_scheme = _SCHEME_ID_TO_NAME.get(scheme_id)
    if ct_scheme != priv.scheme:
        raise ValueError(
            f"PQ KEM scheme mismatch: ciphertext uses {ct_scheme!r}, private key uses {priv.scheme!r}."
        )
    if ml_ct_len != meta["mlkem_ct_len"] or x_ct_len != meta["x25519_ct_len"]:
        raise ValueError("Invalid PQ KEM ciphertext component lengths.")
    if len(kem_ciphertext) != offset + ml_ct_len + x_ct_len:
        raise ValueError("Invalid PQ KEM ciphertext total length.")

    mlkem_ct = bytes(kem_ciphertext[offset : offset + ml_ct_len])
    eph_x_pub_bytes = bytes(kem_ciphertext[offset + ml_ct_len :])

    sk_cls, _ = _get_mlkem_classes(meta["mlkem_variant"])
    ml_sk = sk_cls.from_seed_bytes(priv.mlkem_seed)
    mlkem_ss = ml_sk.decapsulate(mlkem_ct)

    pub = priv.public_key()
    if meta["is_hybrid"]:
        x_sk = X25519PrivateKey.from_private_bytes(priv.x25519_private_bytes)
        eph_x_pub = X25519PublicKey.from_public_bytes(eph_x_pub_bytes)
        x25519_ss = x_sk.exchange(eph_x_pub)
        if x25519_ss == b"\x00" * 32:
            raise ValueError("Invalid X25519 low-order shared secret.")

        ikm = mlkem_ss + x25519_ss
        salt = (
            b"encrypted-sqlite-pq-kem-v1:"
            + priv.scheme.encode("ascii")
            + b":"
            + mlkem_ct
            + eph_x_pub_bytes
            + pub.mlkem_public_bytes
            + pub.x25519_public_bytes
        )
        info = b"pq-hybrid-kem-shared-secret-v1:" + context
        return HKDF(
            algorithm=hashes.SHA512(),
            length=32,
            salt=salt,
            info=info,
        ).derive(ikm)

    ikm = mlkem_ss
    salt = (
        b"encrypted-sqlite-pq-kem-v1:"
        + priv.scheme.encode("ascii")
        + b":"
        + mlkem_ct
        + pub.mlkem_public_bytes
    )
    info = b"pq-kem-shared-secret-v1:" + context
    return HKDF(
        algorithm=hashes.SHA512(),
        length=32,
        salt=salt,
        info=info,
    ).derive(ikm)
