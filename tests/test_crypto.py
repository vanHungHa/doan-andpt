"""
Unit tests for crypto module: KeyManager, DPAPI, AES Key Wrap, FileCipher chunked encryption,
nonce derivation, and tamper detection.
"""
import os
import tempfile
import pytest

from unittest import mock
import win32crypt
from crypto.key_manager import KeyManager, KeyManagerError, VaultLockedError, validate_password_policy
from crypto.file_cipher import FileCipher, TamperedDataError, InvalidFileFormatError


def test_key_wrap_unwrap():
    kek = os.urandom(32)
    dek = os.urandom(32)

    wrapped = KeyManager.wrap_dek(kek, dek)
    assert len(wrapped) == 40
    assert wrapped != dek

    unwrapped = KeyManager.unwrap_dek(kek, wrapped)
    assert unwrapped == dek


def test_key_wrap_invalid():
    kek = os.urandom(32)
    dek = os.urandom(32)
    wrapped = KeyManager.wrap_dek(kek, dek)

    # Tamper with wrapped bytes
    tampered_wrapped = bytearray(wrapped)
    tampered_wrapped[0] ^= 0xFF

    with pytest.raises(KeyManagerError):
        KeyManager.unwrap_dek(kek, bytes(tampered_wrapped))


def test_dpapi_vault_initialization_and_unlock():
    with tempfile.TemporaryDirectory() as tmpdir:
        key_store = os.path.join(tmpdir, "vault.keys")
        km = KeyManager(key_store)

        assert not km.is_initialized()
        assert not km.is_unlocked

        # Initialize with Fallback Password
        km.initialize_vault(master_pin="SecretPwd12!")
        assert km.is_initialized()
        assert km.has_password_configured()
        assert km.is_unlocked
        assert len(km.kek) == 32
        assert len(km.bio_key) == 32
        assert len(km.db_key_hex) == 64

        # Lock
        km.lock()
        assert not km.is_unlocked
        with pytest.raises(VaultLockedError):
            _ = km.kek

        # Unlock with DPAPI
        success = km.unlock_with_dpapi()
        assert success is True
        assert km.is_unlocked

        # Lock and unlock with Password
        km.lock()
        assert not km.is_unlocked
        assert km.verify_and_unlock_with_password("WrongPwd1!") is False
        assert not km.is_unlocked

        assert km.verify_and_unlock_with_password("SecretPwd12!") is True
        assert km.is_unlocked


def test_file_cipher_encryption_and_decryption():
    kek = os.urandom(32)

    with tempfile.TemporaryDirectory() as tmpdir:
        src_file = os.path.join(tmpdir, "test_sample.jpg")
        enc_file = os.path.join(tmpdir, "test_sample.enc")
        dec_file = os.path.join(tmpdir, "test_decrypted.jpg")

        # 3.5 MB file to test multiple 1MB chunks
        original_data = os.urandom(3500000)
        with open(src_file, "wb") as f:
            f.write(original_data)

        # Encrypt with small chunk size for multi-chunk verification
        enc_size, ext = FileCipher.encrypt_file(
            src_file, enc_file, kek, chunk_size=1024 * 512
        )
        assert os.path.exists(enc_file)
        assert enc_size > len(original_data)
        assert ext == ".jpg"

        # Check header
        header = FileCipher.read_header(enc_file)
        assert header["magic"] == b"PVLT"
        assert header["version"] == 1
        assert header["original_ext"] == ".jpg"
        assert header["total_chunks"] == 7

        # Decrypt to file
        FileCipher.decrypt_to_file(enc_file, kek, dec_file)
        assert os.path.exists(dec_file)

        with open(dec_file, "rb") as f:
            decrypted_data = f.read()

        assert decrypted_data == original_data

        # Decrypt to memory
        mem_data = FileCipher.decrypt_to_memory(enc_file, kek)
        assert mem_data == original_data


def test_file_cipher_tamper_detection():
    kek = os.urandom(32)

    with tempfile.TemporaryDirectory() as tmpdir:
        src_file = os.path.join(tmpdir, "orig.bin")
        enc_file = os.path.join(tmpdir, "orig.enc")
        dec_file = os.path.join(tmpdir, "dec.bin")

        with open(src_file, "wb") as f:
            f.write(b"TOP SECRET CONFIDENTIAL CONTENT")

        FileCipher.encrypt_file(src_file, enc_file, kek)

        # Tamper 1: Modify a byte in the ciphertext payload
        with open(enc_file, "r+b") as f:
            f.seek(FileCipher.HEADER_SIZE + 25)  # somewhere in chunk 0 payload
            val = f.read(1)[0]
            f.seek(-1, os.SEEK_CUR)
            f.write(bytes([val ^ 0x01]))

        with pytest.raises(TamperedDataError):
            FileCipher.decrypt_to_file(enc_file, kek, dec_file)


def test_file_cipher_wrong_kek():
    kek1 = os.urandom(32)
    kek2 = os.urandom(32)

    with tempfile.TemporaryDirectory() as tmpdir:
        src_file = os.path.join(tmpdir, "data.txt")
        enc_file = os.path.join(tmpdir, "data.enc")
        dec_file = os.path.join(tmpdir, "out.txt")

        with open(src_file, "wb") as f:
            f.write(b"Hello secure world")

        FileCipher.encrypt_file(src_file, enc_file, kek1)

        # Attempt to decrypt with wrong KEK -> should fail at DEK unwrap
        with pytest.raises(KeyManagerError):
            FileCipher.decrypt_to_file(enc_file, kek2, dec_file)


def test_validate_password_policy():
    """Verify standard complexity rules: 8-15 chars, upper, lower, digit, special, no spaces."""
    invalid_cases = [
        "",                  # empty
        "Ab1!xyz",           # 7 chars (too short)
        "Abcdef12!@#45678",  # 16 chars (too long)
        "abcdef12!",         # missing uppercase
        "ABCDEF12!",         # missing lowercase
        "Abcdefgh!",         # missing digit
        "Abcdef12",          # missing special character
        "Abcd 123!",         # contains whitespace
    ]
    for pwd in invalid_cases:
        ok, msg = validate_password_policy(pwd)
        assert not ok, f"Expected invalid for {pwd!r}"
        assert msg

    valid_cases = [
        "Vault2026!",        # 10 chars
        "P@ssw0rd",          # 8 chars (lower bound)
        "A1!bcdefghijk9$",   # 15 chars (upper bound)
    ]
    for pwd in valid_cases:
        ok, msg = validate_password_policy(pwd)
        assert ok, f"Expected valid for {pwd!r}, got error: {msg}"
        assert msg == ""


def test_dual_slot_v3_password_unlock_without_dpapi():
    """Verify that Fallback Password can unlock V3 key envelope even when DPAPI completely fails."""
    with tempfile.TemporaryDirectory() as tmpdir:
        key_store = os.path.join(tmpdir, "vault.keys")
        km = KeyManager(key_store)

        # Initialize writes V3 envelope
        km.initialize_vault(master_pin="EmergPwd99!")
        assert km.has_password_configured()
        original_kek = km.kek
        km.lock()

        with open(key_store, "rb") as f:
            assert f.read(8) == KeyManager.KEY_FILE_MAGIC_V3

        # Simulate foreign machine or DPAPI failure
        with mock.patch("win32crypt.CryptUnprotectData", side_effect=Exception("DPAPI inaccessible")):
            # DPAPI unlock fails
            with pytest.raises(KeyManagerError):
                km.unlock_with_dpapi()

            # Password unlock MUST succeed without DPAPI
            assert km.verify_and_unlock_with_password("WrongPwd1!") is False
            assert not km.is_unlocked

            assert km.verify_and_unlock_with_password("EmergPwd99!") is True
            assert km.is_unlocked
            assert km.kek == original_kek


def test_v1_to_v2_migration_and_compatibility():
    """Verify that legacy V1 keystores can still unlock via DPAPI & PIN, and auto-upgrade to V2."""
    import struct
    import hmac
    import hashlib

    with tempfile.TemporaryDirectory() as tmpdir:
        key_store = os.path.join(tmpdir, "vault_v1.keys")
        km = KeyManager(key_store)

        # Craft a valid legacy V1 key envelope
        mk = os.urandom(32)
        pin_salt = os.urandom(16)
        pin_hash = hashlib.pbkdf2_hmac("sha256", b"LegacyPin123!", pin_salt, 200_000)
        mk_tag = hmac.new(pin_hash, mk, hashlib.sha256).digest()
        payload = mk + pin_salt + pin_hash + mk_tag

        dpapi_blob = win32crypt.CryptProtectData(
            payload, "PrivateVaultMasterKey", None, None, None, 0
        )
        with open(key_store, "wb") as f:
            f.write(KeyManager.KEY_FILE_MAGIC_V1)
            f.write(struct.pack(">I", len(dpapi_blob)))
            f.write(dpapi_blob)

        assert km.is_initialized()
        assert not km.has_password_configured()

        # Test DPAPI unlock on V1
        assert km.unlock_with_dpapi() is True
        assert km.is_unlocked
        km.lock()

        # Test legacy PIN unlock on V1 and check auto-upgrade
        with open(key_store, "rb") as f:
            assert f.read(8) == KeyManager.KEY_FILE_MAGIC_V1

        assert km.verify_and_unlock_with_password("WrongPin") is False
        assert km.verify_and_unlock_with_password("LegacyPin123!") is True
        assert km.is_unlocked

        # Check that file has now been upgraded to V2 (still requires V3 password creation)
        with open(key_store, "rb") as f:
            assert f.read(8) == KeyManager.KEY_FILE_MAGIC_V2
        assert not km.has_password_configured()


def test_legacy_v2_upgrade_to_v3_password_preserves_kek():
    """Verify upgrading a legacy V2 PIN keystore to V3 password keeps the exact Master Key."""
    with tempfile.TemporaryDirectory() as tmpdir:
        key_store = os.path.join(tmpdir, "vault.keys")
        km = KeyManager(key_store)

        mk = os.urandom(32)
        payload = km._build_dual_slot_payload(
            mk=mk,
            secret="123456",
            magic=KeyManager.KEY_FILE_MAGIC_V2,
            aad=b"PVLT_PIN_V2",
            verifier_msg=b"PVLT_PIN_VERIFIER",
        )
        km._atomic_write_key_store(payload)

        assert km.is_initialized()
        assert not km.has_password_configured()

        # Capture original KEK via DPAPI
        assert km.unlock_with_dpapi() is True
        original_kek = km.kek
        km.lock()

        # Reject weak password
        with pytest.raises(KeyManagerError):
            km.set_fallback_password("123456")

        # Upgrade to compliant V3 password
        km.set_fallback_password("NewPass2026!")
        assert km.has_password_configured()
        assert not km.is_unlocked

        # Legacy PIN no longer unlocks; new password unlocks with identical KEK
        assert km.verify_and_unlock_with_password("123456") is False
        assert km.verify_and_unlock_with_password("NewPass2026!") is True
        assert km.kek == original_kek
        km.lock()

        # Also works when DPAPI fails using current_secret
        with mock.patch("win32crypt.CryptUnprotectData", side_effect=Exception("DPAPI inaccessible")):
            km.set_fallback_password("AnotherPwd2!", current_secret="NewPass2026!")
            assert km.verify_and_unlock_with_password("NewPass2026!") is False
            assert km.verify_and_unlock_with_password("AnotherPwd2!") is True
            assert km.kek == original_kek


def test_change_fallback_password_verification_and_kek_preservation():
    """Verify change_fallback_password requires valid current password and keeps session intact."""
    with tempfile.TemporaryDirectory() as tmpdir:
        km = KeyManager(os.path.join(tmpdir, "vault.keys"))
        km.initialize_vault("InitialPwd1!")
        original_kek = km.kek

        # Wrong current password fails and keeps vault unlocked
        with pytest.raises(KeyManagerError):
            km.change_fallback_password("WrongPwd1!", "UpdatedPwd2!")
        assert km.is_unlocked

        # Weak new password fails
        with pytest.raises(KeyManagerError):
            km.change_fallback_password("InitialPwd1!", "weak")

        # Same password rejected
        with pytest.raises(KeyManagerError):
            km.change_fallback_password("InitialPwd1!", "InitialPwd1!")

        # Valid change preserves KEK and active unlocked state
        km.change_fallback_password("InitialPwd1!", "UpdatedPwd2!")
        assert km.is_unlocked
        assert km.kek == original_kek

        km.lock()
        assert km.verify_and_unlock_with_password("InitialPwd1!") is False
        assert km.verify_and_unlock_with_password("UpdatedPwd2!") is True
        assert km.kek == original_kek



