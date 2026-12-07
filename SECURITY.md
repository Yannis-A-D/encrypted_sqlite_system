# 🛡️ Security Policy

## Supported Versions

| Version | Supported          |
| ------- | ------------------ |
| 2.0.x   | :white_check_mark: |
| 1.0.x   | :white_check_mark: |

## 🔒 Cryptographic Architecture & Standards

This package implements defense-in-depth authenticated encryption and key isolation:

- **Authenticated Encryption at Rest (AEAD)**:
  - **AES-256-GCM** (default, 96-bit CSPRNG nonces, 128-bit authentication tags)
  - **ChaCha20-Poly1305** (96-bit CSPRNG nonces, 128-bit Poly1305 tags)
  - **AES-128-CBC + HMAC-SHA256 (Fernet)** (supported for legacy compatibility)
  - All AEAD records bind the document key name as **Additional Authenticated Data (AAD)** to prevent cross-row ciphertext swapping.
- **HKDF-SHA256 Key Domain Separation**:
  - Distinct 256-bit subkeys are derived via `HKDF-SHA256` for each cipher (`aes-256-gcm-v2`, `chacha20-poly1305-v2`, `fernet-aes-128-v2`), blind-index HMAC (`sqlite-blind-indexing`), Synthetic-IV key-name encryption (`sqlite-key-siv-*`), and GDPR pseudonymization (`sqlite-gdpr-pseudonymization`).
- **Memory-Hard Passphrase KDF**:
  - Supports **Argon2id** (`argon2-cffi`, 64 MiB memory cost) with automatic fallback to **PBKDF2-HMAC-SHA256** (600,000 iterations).
- **OS-Native Master Key Protection**:
  - Integrates with **Windows DPAPI** (`CryptProtectData`), **macOS Keychain / Linux Secret Service** (`keyring`), and `0600` restricted file fallbacks via `KeyManager`.
- **Optional Deterministic Key-Name Encryption (`ENCK1:`)**:
  - Encrypts SQLite primary keys using Synthetic-IV AES-256-GCM (`ENCRYPT_KEYS=true`) so key names are hidden on disk while preserving O(1) B-tree lookups.
- **Zero-Knowledge Distributed L1 & Streaming Cloud Backups**:
  - `RedisL1Adapter` encrypts cached entries (`ENC1:`) with key-bound AAD before transmitting over the network.
  - Cloud snapshots use constant-memory framed AEAD streaming (`ENCSNAP1:CHK1:`) with sequence-number and finality AAD binding against chunk reordering and truncation.
- **Decompression & Path Traversal Protections**:
  - Bounded Zstandard and Zlib decompression (`MAX_DECOMPRESSED_SIZE_MB`, default 256 MiB) mitigates decompression bombs, and strict `Path.is_relative_to` checks block path traversal.
- **Post-Quantum Hybrid KEM Envelope Encryption (`DEKWPQ1:` & `ENCSNAP2:PQ1:`)**:
  - Combines NIST **FIPS 203 ML-KEM** (`ML-KEM-1024` / `ML-KEM-768`) with classical **X25519** using an **HKDF-SHA-512** combiner (`HYBRID-X25519-ML-KEM-1024` default, NIST Level 5 / CNSA 2.0 alignment plus classical defense-in-depth).
  - Wraps 256-bit vault DEKs in `vault_key_slots` under `DEKWPQ1:` envelopes (`wrap_dek_pq` / `unwrap_dek_pq`) bound to `slot_id`, scheme, and KEM ciphertext hash, enabling public-key-only slot additions and O(1) PQ KEK rotation.
  - Supports **encrypt-only** streaming cloud backups (`ENCSNAP2:PQ1:`) where backup producers only hold `PQPublicKey` and only holders of `PQPrivateKey` can restore.
  - Opt-in **`pq_strict=True`** mode enforces PQ key unlock and 256-bit AEAD (`AES-256-GCM` / `ChaCha20-Poly1305`), blocking 128-bit Fernet and symmetric-only unlock paths.

## 🚨 Reporting a Vulnerability

If you discover a security vulnerability or cryptographic flaw, please **do NOT open a public GitHub issue**.

Instead, please report security vulnerabilities responsibly by:
1. Opening a **Private Security Advisory** on GitHub: [Report a Vulnerability](https://github.com/Yannis-A-D/encrypted_sqlite_system/security/advisories/new)
2. Or contacting the maintainer directly.

We take security seriously and will acknowledge receipt within 48 hours with a resolution timeline.
