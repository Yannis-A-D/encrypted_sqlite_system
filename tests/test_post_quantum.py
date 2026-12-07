"""
test_post_quantum.py — Comprehensive tests for Post-Quantum Hybrid KEM encryption
(ML-KEM-1024/768 + X25519), DEKWPQ1: vault key slots, pq_strict mode, vault migration,
ENCSNAP2:PQ1: encrypt-only streaming cloud backups, KeyManager PQ storage, and CLI keygen.
"""

import io
import os
import sqlite3
import tempfile
from pathlib import Path
from types import SimpleNamespace

import pytest
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from encrypted_sqlite import (
    CloudSyncEngine,
    DEFAULT_PQ_SCHEME,
    EncryptedSQLite,
    KeyManager,
    PQPrivateKey,
    PQPublicKey,
    RotationReport,
    SUPPORTED_PQ_SCHEMES,
    decapsulate,
    decrypt_snapshot_file_pq,
    encapsulate,
    encrypt_snapshot_file_pq,
    generate_pq_keypair,
    is_pq_supported,
    is_pq_wrapped,
    unwrap_dek_pq,
    wrap_dek_pq,
)
from encrypted_sqlite.pqc import _CT_MAGIC, _HEADER_STRUCT
from src.cli import cmd_keygen
from src.cloud_sync import decrypt_snapshot_file, encrypt_snapshot_file


def test_is_pq_supported():
    assert is_pq_supported() is True
    assert DEFAULT_PQ_SCHEME == "HYBRID-X25519-ML-KEM-1024"


@pytest.mark.parametrize("scheme", list(SUPPORTED_PQ_SCHEMES.keys()))
def test_all_pq_schemes_keygen_serialization_and_kem(scheme):
    priv, pub = generate_pq_keypair(scheme)
    assert priv.scheme == scheme
    assert pub.scheme == scheme
    assert priv.public_key() == pub

    # Safe repr never leaks secret seed or key bytes
    priv_repr = repr(priv)
    assert "mlkem_seed" not in priv_repr
    assert priv.mlkem_seed.hex() not in priv_repr
    assert pub.fingerprint() in priv_repr

    # String & binary roundtrips
    pub_str = pub.to_string()
    assert pub_str.startswith("PQPUB1:")
    assert PQPublicKey.from_string(pub_str) == pub
    assert PQPublicKey.from_bytes(pub.to_bytes()) == pub
    assert PQPublicKey.parse(pub_str) == pub

    priv_str = priv.to_string()
    assert priv_str.startswith("PQPRIV1:")
    assert PQPrivateKey.from_string(priv_str) == priv
    assert PQPrivateKey.from_bytes(priv.to_bytes()) == priv
    assert PQPrivateKey.parse(priv_str) == priv

    # Passphrase-protected export/import
    enc_tok = priv.export_encrypted("quantum-passphrase-2026!")
    assert enc_tok.startswith("PQPRIVENC1:")
    assert PQPrivateKey.from_encrypted(enc_tok, "quantum-passphrase-2026!") == priv
    assert PQPrivateKey.parse(enc_tok, passphrase="quantum-passphrase-2026!") == priv
    with pytest.raises(Exception):
        PQPrivateKey.from_encrypted(enc_tok, "wrong-passphrase")

    # Encapsulate / decapsulate roundtrip
    ss1, kem_ct = encapsulate(pub, context=b"unit-test-ctx")
    assert len(ss1) == 32
    ss2 = decapsulate(priv, kem_ct, context=b"unit-test-ctx")
    assert ss1 == ss2

    # Context mismatch produces distinct secret
    ss_wrong_ctx = decapsulate(priv, kem_ct, context=b"other-ctx")
    assert ss_wrong_ctx != ss1


def test_kem_tampering_and_scheme_mismatch():
    priv_a, pub_a = generate_pq_keypair("HYBRID-X25519-ML-KEM-1024")
    priv_b, _ = generate_pq_keypair("HYBRID-X25519-ML-KEM-1024")
    priv_768, _ = generate_pq_keypair("HYBRID-X25519-ML-KEM-768")

    ss, kem_ct = encapsulate(pub_a, context=b"ctx")

    # Wrong private key yields different shared secret (ML-KEM implicit rejection + different X25519 DH)
    assert decapsulate(priv_b, kem_ct, context=b"ctx") != ss

    # Scheme mismatch raises ValueError
    with pytest.raises(ValueError, match="scheme mismatch"):
        decapsulate(priv_768, kem_ct, context=b"ctx")

    # Bit-flip inside ML-KEM ciphertext yields different shared secret
    hdr_end = len(_CT_MAGIC) + _HEADER_STRUCT.size
    flipped_ml = bytearray(kem_ct)
    flipped_ml[hdr_end + 10] ^= 0x01
    assert decapsulate(priv_a, bytes(flipped_ml), context=b"ctx") != ss

    # Bit-flip inside ephemeral X25519 public key yields different shared secret
    flipped_x = bytearray(kem_ct)
    flipped_x[-1] ^= 0x01
    assert decapsulate(priv_a, bytes(flipped_x), context=b"ctx") != ss


def test_wrap_and_unwrap_dek_pq_aad_and_tamper():
    priv, pub = generate_pq_keypair()
    other_priv, _ = generate_pq_keypair()
    dek = AESGCM.generate_key(bit_length=256)

    wrapped = wrap_dek_pq(dek, pub, slot_id="primary")
    assert is_pq_wrapped(wrapped)
    assert unwrap_dek_pq(wrapped, priv, slot_id="primary") == dek

    # Wrong slot_id AAD fails
    with pytest.raises(InvalidTag):
        unwrap_dek_pq(wrapped, priv, slot_id="recovery")

    # Wrong private key fails
    with pytest.raises(InvalidTag):
        unwrap_dek_pq(wrapped, other_priv, slot_id="primary")

    # Tampered AES-GCM ciphertext fails
    tampered = bytearray(wrapped)
    tampered[-1] ^= 0xFF
    with pytest.raises(InvalidTag):
        unwrap_dek_pq(bytes(tampered), priv, slot_id="primary")


def test_engine_pq_vault_create_reopen_and_multi_recipient(tmp_path):
    db_file = tmp_path / "pq_vault.db"
    priv, _ = generate_pq_keypair()
    rec_priv, rec_pub = generate_pq_keypair("HYBRID-X25519-ML-KEM-768")

    with EncryptedSQLite(db_path=db_file, pq_private_key=priv, encrypt_keys=True) as db:
        db.set("secret:alpha", {"token": "pq-ok", "level": 5})
        st = db.stats()
        assert st.pq_enabled is True
        assert st.pq_scheme == "HYBRID-X25519-ML-KEM-1024"
        assert st.envelope_enabled is True

        # Add second recipient slot using ONLY their public key
        slot_meta = db.add_pq_slot("auditor", rec_pub.to_string())
        assert slot_meta["slot_id"] == "auditor"
        assert slot_meta["scheme"] == "HYBRID-X25519-ML-KEM-768"

        slots = db.list_key_slots()
        assert all(s["is_pq"] is True for s in slots)
        assert {s["slot_id"] for s in slots} == {"primary", "auditor"}

    # Reopen with primary PQ private key
    with EncryptedSQLite(db_path=db_file, pq_private_key=priv.to_string(), encrypt_keys=True) as db2:
        assert db2.get("secret:alpha") == {"token": "pq-ok", "level": 5}

    # Reopen with recipient's PQ private key
    with EncryptedSQLite(db_path=db_file, pq_private_key=rec_priv, encrypt_keys=True) as db3:
        assert db3.get("secret:alpha") == {"token": "pq-ok", "level": 5}


def test_mixed_pq_and_passphrase_slots(tmp_path):
    db_file = tmp_path / "mixed_slots.db"
    priv, _ = generate_pq_keypair()
    sym_key = AESGCM.generate_key(bit_length=256)
    recovery_phrase = "correct-horse-pq-recovery-2026!"

    with EncryptedSQLite(db_path=db_file, pq_private_key=priv) as db:
        db.set("doc:1", {"val": 42})
        db.add_recovery_slot("offline_pass", recovery_passphrase=recovery_phrase)
        db.add_recovery_slot("backup_sym", recovery_key=sym_key)
        slots = {s["slot_id"]: s for s in db.list_key_slots()}
        assert slots["primary"]["is_pq"] is True
        assert slots["offline_pass"]["is_pq"] is False
        assert slots["backup_sym"]["is_pq"] is False

    # Unlock via recovery passphrase (must cleanly skip PQ slot without choking on kdf_algo)
    with EncryptedSQLite(db_path=db_file, passphrase=recovery_phrase) as db_pass:
        assert db_pass.get("doc:1") == {"val": 42}
        assert db_pass.pq_enabled is True

    # Unlock via backup symmetric key
    with EncryptedSQLite(db_path=db_file, key=sym_key) as db_sym:
        assert db_sym.get("doc:1") == {"val": 42}
        assert db_sym.pq_enabled is True


def test_pq_o1_rotation_and_deep_rekey(tmp_path):
    db_file = tmp_path / "pq_rotate.db"
    priv1, _ = generate_pq_keypair()
    priv2, pub2 = generate_pq_keypair()
    priv3, pub3 = generate_pq_keypair()

    with EncryptedSQLite(db_path=db_file, pq_private_key=priv1) as db:
        db.set("k1", {"msg": "hello"})
        db.set("k2", {"msg": "world"})
        conn = db.get_connection()
        blobs_before = {r["key"]: r["value"] for r in conn.execute("SELECT key, value FROM kv_store").fetchall()}

        # O(1) rotation via rotate_pq_kek / rotate_key
        rep = db.rotate_pq_kek(pub2)
        assert isinstance(rep, RotationReport)
        assert rep.mode == "pq_kek_envelope_o1"
        assert rep.rotated_count == 0
        blobs_after_o1 = {r["key"]: r["value"] for r in conn.execute("SELECT key, value FROM kv_store").fetchall()}
        assert blobs_before == blobs_after_o1

    # Old key rejected, new key succeeds
    with pytest.raises(ValueError, match="Unable to unlock vault DEK"):
        EncryptedSQLite(db_path=db_file, pq_private_key=priv1)

    with EncryptedSQLite(db_path=db_file, pq_private_key=priv2) as db2:
        assert db2.get("k1") == {"msg": "hello"}
        conn = db2.get_connection()
        blobs_before_deep = {r["key"]: r["value"] for r in conn.execute("SELECT key, value FROM kv_store").fetchall()}

        # Deep DEK re-key via rotate_key(pub3, deep_rekey=True)
        rep_deep = db2.rotate_key(pub3, deep_rekey=True)
        assert rep_deep.mode == "deep_dek_rekey"
        assert rep_deep.rotated_count == 2
        blobs_after_deep = {r["key"]: r["value"] for r in conn.execute("SELECT key, value FROM kv_store").fetchall()}
        for k in blobs_before_deep:
            assert blobs_after_deep[k] != blobs_before_deep[k]

    with pytest.raises(ValueError, match="Unable to unlock vault DEK"):
        EncryptedSQLite(db_path=db_file, pq_private_key=priv2)

    with EncryptedSQLite(db_path=db_file, pq_private_key=priv3) as db3:
        assert db3.get("k1") == {"msg": "hello"}
        assert db3.get("k2") == {"msg": "world"}


def test_pq_strict_mode_constraints_and_auto_keymanager(tmp_path, monkeypatch):
    monkeypatch.delenv("PQ_PRIVATE_KEY", raising=False)

    with pytest.raises(ValueError, match="AES-128-FERNET is prohibited"):
        EncryptedSQLite(db_path=tmp_path / "bad1.db", algorithm="AES-128-FERNET", pq_strict=True)

    with pytest.raises(ValueError, match="requires envelope_encryption=True"):
        EncryptedSQLite(db_path=tmp_path / "bad2.db", envelope_encryption=False, pq_strict=True)

    with pytest.raises(ValueError, match="symmetric-only unlock is disabled"):
        EncryptedSQLite(db_path=tmp_path / "bad3.db", key=AESGCM.generate_key(256), pq_strict=True)

    with pytest.raises(ValueError, match="symmetric-only unlock is disabled"):
        EncryptedSQLite(db_path=tmp_path / "bad4.db", passphrase="secret", pq_strict=True)

    # Auto-managed PQ keypair via KeyManager when opened with pq_strict=True and no explicit key
    auto_db_path = tmp_path / "auto_strict.db"
    with EncryptedSQLite(db_path=auto_db_path, pq_strict=True) as db:
        db.set("auto_k", {"strict": True})
        st = db.stats()
        assert st.pq_enabled is True
        assert st.pq_strict is True
        assert st.pq_scheme == DEFAULT_PQ_SCHEME

    # Reopen seamlessly using KeyManager-persisted PQ keypair
    with EncryptedSQLite(db_path=auto_db_path, pq_strict=True) as db2:
        assert db2.get("auto_k") == {"strict": True}
        # Verify strict mode refuses legacy Fernet blob decryption
        with pytest.raises(ValueError, match="pq_strict"):
            db2.decrypt_and_unpack(b"F128:fake_fernet_blob")

    KeyManager.delete_pq_keypair(username=f"db:{auto_db_path.stem}:pq", storage_dir=tmp_path)


def test_migrate_legacy_fernet_and_o1_envelope_to_pq(tmp_path):
    # 1. Legacy AES-128-FERNET non-envelope vault -> full PQ migration
    fernet_db = tmp_path / "legacy_fernet.db"
    sym_key = AESGCM.generate_key(bit_length=256)
    pq_priv, pq_pub = generate_pq_keypair()

    with EncryptedSQLite(
        db_path=fernet_db,
        key=sym_key,
        algorithm="AES-128-FERNET",
        envelope_encryption=False,
        encrypt_keys=True,
    ) as db:
        db.set("legacy_1", {"user": "alice"})
        db.set("legacy_2", {"user": "bob"})

        report = db.migrate_to_pq(pq_pub, remove_legacy_slots=True, deep_rekey=False)
        assert report.status == "ok"
        assert report.mode == "pq_migration_deep"
        assert report.rotated_count == 2
        assert db.algorithm == "AES-256-GCM"
        assert db.pq_enabled is True
        assert len(db.list_key_slots()) == 1
        assert db.list_key_slots()[0]["is_pq"] is True

    # Old symmetric key can no longer unlock
    with pytest.raises(ValueError, match="Unable to unlock vault DEK"):
        EncryptedSQLite(db_path=fernet_db, key=sym_key)

    # New PQ key opens in strict PQ mode
    with EncryptedSQLite(db_path=fernet_db, pq_private_key=pq_priv, encrypt_keys=True, pq_strict=True) as db_pq:
        assert db_pq.get("legacy_1") == {"user": "alice"}
        assert db_pq.get("legacy_2") == {"user": "bob"}
        assert db_pq.verify_integrity().status == "clean"

    # 2. Existing AES-256-GCM envelope vault -> O(1) migration keeping legacy slot
    env_db = tmp_path / "existing_env.db"
    with EncryptedSQLite(db_path=env_db, key=sym_key) as db_e:
        db_e.set("item", {"n": 99})
        conn = db_e.get_connection()
        blob_before = conn.execute("SELECT value FROM kv_store").fetchone()["value"]

        rep_o1 = db_e.migrate_to_pq(pq_pub, slot_id="pq_primary", remove_legacy_slots=False, deep_rekey=False)
        assert rep_o1.mode == "pq_migration_o1"
        assert rep_o1.rotated_count == 0
        blob_after = conn.execute("SELECT value FROM kv_store").fetchone()["value"]
        assert blob_before == blob_after

    with EncryptedSQLite(db_path=env_db, pq_private_key=pq_priv) as db_pq2:
        assert db_pq2.get("item") == {"n": 99}


def test_pq_streaming_snapshot_and_cloud_sync(tmp_path):
    priv, pub = generate_pq_keypair()
    other_priv, _ = generate_pq_keypair()

    src_file = tmp_path / "source_payload.bin"
    enc_file = tmp_path / "snapshot.db.enc"
    dec_file = tmp_path / "restored.bin"

    # Multi-chunk payload (> 10 KiB with chunk_size=4096)
    original_data = os.urandom(10500)
    src_file.write_bytes(original_data)

    # Encrypt using ONLY pq_public_key
    encrypt_snapshot_file_pq(src_file, enc_file, pq_public_key=pub, chunk_size=4096)

    # Classical decrypt_snapshot_file must reject PQ snapshot explicitly
    with pytest.raises(ValueError, match="ENCSNAP2:PQ1:"):
        decrypt_snapshot_file(enc_file, dec_file, raw_key=AESGCM.generate_key(256))

    # Wrong PQ key fails
    with pytest.raises(InvalidTag):
        decrypt_snapshot_file_pq(enc_file, dec_file, pq_private_key=other_priv)
    assert not dec_file.exists()

    # Correct PQ key decrypts multi-chunk archive accurately
    decrypt_snapshot_file_pq(enc_file, dec_file, pq_private_key=priv)
    assert dec_file.read_bytes() == original_data

    # Tampered chunk fails without leaving partial output
    tampered_file = tmp_path / "tampered.enc"
    raw_enc = bytearray(enc_file.read_bytes())
    raw_enc[-5] ^= 0xFF
    tampered_file.write_bytes(bytes(raw_enc))
    out_bad = tmp_path / "bad_out.bin"
    with pytest.raises(InvalidTag):
        decrypt_snapshot_file_pq(tampered_file, out_bad, pq_private_key=priv)
    assert not out_bad.exists()

    # Truncated snapshot (missing final chunk) fails
    truncated_file = tmp_path / "truncated.enc"
    truncated_file.write_bytes(enc_file.read_bytes()[:-100])
    with pytest.raises(ValueError, match="Truncated"):
        decrypt_snapshot_file_pq(truncated_file, out_bad, pq_private_key=priv)
    assert not out_bad.exists()

    # Trailing bytes after final chunk fail
    trailing_file = tmp_path / "trailing.enc"
    trailing_file.write_bytes(enc_file.read_bytes() + b"\x00")
    with pytest.raises(ValueError, match="Unexpected trailing data"):
        decrypt_snapshot_file_pq(trailing_file, out_bad, pq_private_key=priv)
    assert not out_bad.exists()


def test_cloud_sync_engine_pq_and_legacy_restore(tmp_path):
    priv, pub = generate_pq_keypair()
    db_file = tmp_path / "cloud_vault.db"

    # In-memory S3 mock
    bucket_store: dict[str, bytes] = {}

    class MockS3:
        def put_object(self, Bucket, Key, Body, Metadata=None):
            bucket_store[Key] = Body.read()

        def upload_fileobj(self, Fileobj, Bucket, Key, ExtraArgs=None):
            bucket_store[Key] = Fileobj.read()

        def list_objects_v2(self, Bucket, Prefix=""):
            return {
                "Contents": [
                    {"Key": k, "Size": len(v), "LastModified": "2026-12-07"}
                    for k, v in bucket_store.items()
                    if k.startswith(Prefix)
                ]
            }

        def download_fileobj(self, Bucket, Key, Fileobj):
            Fileobj.write(bucket_store[Key])

        def delete_object(self, Bucket, Key):
            bucket_store.pop(Key, None)

    mock_s3 = MockS3()

    with EncryptedSQLite(db_path=db_file, pq_private_key=priv) as db:
        db.set("cloud_doc", {"status": "pq-backed-up"})

        # Backup using ONLY public key (no private key passed to sync)
        sync_producer = CloudSyncEngine(bucket_name="pq-bucket", engine=db, pq_public_key=pub.to_string())
        res = sync_producer.sync_to_cloud(client=mock_s3)
        assert res["status"] == "success"
        assert res["encrypted"] is True
        assert res["pq_encrypted"] is True
        assert res["pq_scheme"] == DEFAULT_PQ_SCHEME
        remote_key = res["remote_key"]

        # Mutate DB locally, then restore from PQ backup using private key
        db.set("cloud_doc", {"status": "overwritten"})
        sync_consumer = CloudSyncEngine(bucket_name="pq-bucket", engine=db, pq_private_key=priv)
        assert sync_consumer.restore_from_cloud(remote_key, client=mock_s3) is True
        assert db.get("cloud_doc") == {"status": "pq-backed-up"}

    # Verify legacy ENCSNAP1:CHK1: snapshot still works alongside PQ
    sym_key = AESGCM.generate_key(bit_length=256)
    plain_snap = tmp_path / "plain.db"
    conn = sqlite3.connect(str(plain_snap))
    conn.execute("CREATE TABLE t (x INT);")
    conn.execute("INSERT INTO t VALUES (7);")
    conn.commit()
    conn.close()

    legacy_enc = tmp_path / "legacy.db.enc"
    legacy_dec = tmp_path / "legacy_dec.db"
    encrypt_snapshot_file(plain_snap, legacy_enc, raw_key=sym_key)
    decrypt_snapshot_file(legacy_enc, legacy_dec, raw_key=sym_key)
    assert legacy_dec.read_bytes() == plain_snap.read_bytes()


def test_key_manager_pq_keypair_roundtrip():
    test_dir = Path(tempfile.mkdtemp())
    try:
        priv, _ = generate_pq_keypair()
        backend = KeyManager.save_pq_keypair(priv, username="unit_pq_user", storage_dir=test_dir)
        assert backend

        loaded = KeyManager.get_pq_keypair(username="unit_pq_user", storage_dir=test_dir)
        assert loaded == priv

        assert KeyManager.delete_pq_keypair(username="unit_pq_user", storage_dir=test_dir) is True
        assert KeyManager.get_pq_keypair(username="unit_pq_user", storage_dir=test_dir) is None
    finally:
        import shutil
        shutil.rmtree(test_dir, ignore_errors=True)


def test_cli_keygen_pq(capsys):
    args = SimpleNamespace(pq=True, scheme="HYBRID-X25519-ML-KEM-1024")
    cmd_keygen(args)
    out = capsys.readouterr().out
    assert "PQ_PRIVATE_KEY=PQPRIV1:" in out
    assert "PQ_PUBLIC_KEY=PQPUB1:" in out
    assert "HYBRID-X25519-ML-KEM-1024" in out
