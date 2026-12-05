"""
Cryptographic Key Management Module.
Implements Windows DPAPI protection, HKDF subkey derivation,
RFC 3394 AES Key Wrap, and emergency fallback Password protection.
"""
from __future__ import annotations

import os
import hashlib
import hmac
import struct
from typing import Optional, Dict, Tuple

import win32crypt
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.keywrap import aes_key_wrap, aes_key_unwrap, InvalidUnwrap

from crypto.secure_memory import zero_memory


PASSWORD_MIN_LEN = 8
PASSWORD_MAX_LEN = 15


def validate_password_policy(password: str) -> Tuple[bool, str]:
    """
    Validates fallback password against standard complexity policy:
    - Length between 8 and 15 characters
    - No whitespace
    - At least 1 uppercase letter, 1 lowercase letter, 1 digit, and 1 special character
    """
    if not password:
        return False, "Vui lòng nhập mật khẩu."
    if any(ch.isspace() for ch in password):
        return False, "Mật khẩu không được chứa khoảng trắng."
    if not (PASSWORD_MIN_LEN <= len(password) <= PASSWORD_MAX_LEN):
        return False, f"Mật khẩu phải có độ dài từ {PASSWORD_MIN_LEN} đến {PASSWORD_MAX_LEN} ký tự."
    if not any(ch.isupper() for ch in password):
        return False, "Mật khẩu phải chứa ít nhất 1 chữ cái viết hoa (A-Z)."
    if not any(ch.islower() for ch in password):
        return False, "Mật khẩu phải chứa ít nhất 1 chữ cái viết thường (a-z)."
    if not any(ch.isdigit() for ch in password):
        return False, "Mật khẩu phải chứa ít nhất 1 chữ số (0-9)."
    if not any(not ch.isalnum() and not ch.isspace() for ch in password):
        return False, "Mật khẩu phải chứa ít nhất 1 ký tự đặc biệt (ví dụ: !@#$%^&*)."
    return True, ""


class KeyManagerError(Exception):
    """Base exception for KeyManager errors."""
    pass


class VaultLockedError(KeyManagerError):
    """Raised when an operation requires an unlocked vault."""
    pass


class KeyManager:
    """
    Manages the Master Key (MK), Key Encryption Key (KEK), Database Key,
    and Biometric Key lifecycle with Dual-Slot protection (DPAPI + Fallback Password)
    and secure memory zeroing.
    """
    KEY_FILE_MAGIC_V1 = b"PVLTKEY\x01"
    KEY_FILE_MAGIC_V2 = b"PVLTKEY\x02"
    KEY_FILE_MAGIC_V3 = b"PVLTKEY\x03"
    KEY_FILE_MAGIC = KEY_FILE_MAGIC_V3

    def __init__(self, key_store_path: str):
        self.key_store_path = key_store_path
        self._master_key: Optional[bytearray] = None
        self._kek: Optional[bytearray] = None
        self._db_key: Optional[bytearray] = None
        self._bio_key: Optional[bytearray] = None
        self._is_unlocked: bool = False

    @property
    def is_unlocked(self) -> bool:
        return self._is_unlocked

    @property
    def kek(self) -> bytes:
        if not self._is_unlocked or self._kek is None:
            raise VaultLockedError("Vault is locked. KEK is not available in memory.")
        return bytes(self._kek)

    @property
    def db_key_hex(self) -> str:
        if not self._is_unlocked or self._db_key is None:
            raise VaultLockedError("Vault is locked. Database key is not available.")
        return bytes(self._db_key).hex()

    @property
    def bio_key(self) -> bytes:
        if not self._is_unlocked or self._bio_key is None:
            raise VaultLockedError("Vault is locked. Biometric key is not available.")
        return bytes(self._bio_key)

    def is_initialized(self) -> bool:
        """Check if a vault key store already exists on disk."""
        return os.path.isfile(self.key_store_path)

    def has_password_configured(self) -> bool:
        """
        Checks whether a modern Password-based V3 key envelope is configured.
        Returns False if the key store does not exist or uses legacy V1/V2 PIN format.
        """
        if not self.is_initialized():
            return False
        try:
            with open(self.key_store_path, "rb") as f:
                magic = f.read(8)
            return magic == self.KEY_FILE_MAGIC_V3
        except Exception:
            return False

    def _build_dual_slot_payload(
        self,
        mk: bytes,
        secret: str,
        magic: bytes,
        aad: bytes,
        verifier_msg: bytes,
    ) -> bytes:
        """Builds a Dual-Slot (DPAPI + PBKDF2/AES-256-GCM) key store envelope."""
        dpapi_blob = win32crypt.CryptProtectData(
            mk,
            "PrivateVaultMasterKey",
            None,
            None,
            None,
            0,
        )
        salt = os.urandom(16)
        kek = self.hash_password(secret, salt)
        iv = os.urandom(12)
        aesgcm = AESGCM(kek)
        enc_mk = aesgcm.encrypt(iv, mk, aad)
        verifier = hmac.new(kek, verifier_msg, hashlib.sha256).digest()

        return (
            magic
            + struct.pack(">I", len(dpapi_blob))
            + dpapi_blob
            + salt
            + iv
            + struct.pack(">I", len(enc_mk))
            + enc_mk
            + verifier
        )

    def _atomic_write_key_store(self, payload: bytes) -> None:
        temp_path = f"{self.key_store_path}.tmp"
        with open(temp_path, "wb") as f:
            f.write(payload)
        os.replace(temp_path, self.key_store_path)

    def initialize_vault(self, master_pin: str) -> None:
        """
        Creates a new 256-bit Master Key, wraps it with DPAPI (Slot 1)
        and PBKDF2/AES-256-GCM (Slot 2 for fallback password recovery), saving
        the V3 Dual-Slot envelope into the key store file.
        """
        if self.is_initialized():
            raise KeyManagerError("Vault keys already initialized.")

        mk = os.urandom(32)
        payload = self._build_dual_slot_payload(
            mk=mk,
            secret=master_pin,
            magic=self.KEY_FILE_MAGIC_V3,
            aad=b"PVLT_PWD_V3",
            verifier_msg=b"PVLT_PWD_VERIFIER",
        )
        self._atomic_write_key_store(payload)
        self._load_keys(mk)

    def set_fallback_password(
        self,
        new_password: str,
        current_secret: Optional[str] = None,
    ) -> None:
        """
        Sets or upgrades the vault's fallback secret to a policy-compliant V3 Password
        without altering the underlying Master Key, database, or encrypted media files.
        """
        if not self.is_initialized():
            raise KeyManagerError("Vault is not initialized.")

        valid, err = validate_password_policy(new_password)
        if not valid:
            raise KeyManagerError(err)

        was_unlocked = self._is_unlocked
        try:
            if not was_unlocked:
                unlocked = False
                try:
                    unlocked = self.unlock_with_dpapi()
                except KeyManagerError:
                    unlocked = False

                if not unlocked and current_secret is not None:
                    unlocked = self.verify_and_unlock_with_password(current_secret)

                if not unlocked or self._master_key is None:
                    raise KeyManagerError(
                        "Không thể mở khóa Master Key để tạo mật khẩu mới. Vui lòng nhập mật khẩu/PIN cũ hoặc kiểm tra DPAPI."
                    )

            mk = bytes(self._master_key)
            payload = self._build_dual_slot_payload(
                mk=mk,
                secret=new_password,
                magic=self.KEY_FILE_MAGIC_V3,
                aad=b"PVLT_PWD_V3",
                verifier_msg=b"PVLT_PWD_VERIFIER",
            )
            self._atomic_write_key_store(payload)
        finally:
            if not was_unlocked:
                self.lock()

    def unlock_with_dpapi(self) -> bool:
        """
        Unlocks the vault using DPAPI (called after successful facial biometric verification).
        Supports V1, V2, and V3 key stores.
        """
        if not self.is_initialized():
            raise KeyManagerError("Vault is not initialized.")

        try:
            with open(self.key_store_path, "rb") as f:
                magic = f.read(8)
                if magic in (self.KEY_FILE_MAGIC_V2, self.KEY_FILE_MAGIC_V3):
                    blob_len = struct.unpack(">I", f.read(4))[0]
                    dpapi_blob = f.read(blob_len)
                    _, decrypted_mk = win32crypt.CryptUnprotectData(
                        dpapi_blob, None, None, None, 0
                    )
                    if len(decrypted_mk) != 32:
                        raise KeyManagerError("Corrupted DPAPI Master Key payload.")
                    mk = decrypted_mk

                elif magic == self.KEY_FILE_MAGIC_V1:
                    blob_len = struct.unpack(">I", f.read(4))[0]
                    dpapi_blob = f.read(blob_len)
                    _, decrypted_payload = win32crypt.CryptUnprotectData(
                        dpapi_blob, None, None, None, 0
                    )
                    if len(decrypted_payload) < 112:
                        raise KeyManagerError("Corrupted V1 DPAPI decrypted payload.")
                    mk = decrypted_payload[0:32]
                    pin_hash = decrypted_payload[48:80]
                    mk_tag = decrypted_payload[80:112]
                    expected_tag = hmac.new(pin_hash, mk, hashlib.sha256).digest()
                    if not hmac.compare_digest(mk_tag, expected_tag):
                        raise KeyManagerError("Master key integrity check failed.")
                else:
                    raise KeyManagerError("Invalid or corrupted key store file header.")

            self._load_keys(mk)
            return True
        except Exception as e:
            self.lock()
            raise KeyManagerError(f"Failed to unlock vault via DPAPI: {str(e)}") from e

    def _extract_mk_with_password(self, entered_password: str) -> tuple[Optional[bytes], bytes]:
        """
        Verifies entered_password against the key store and returns (mk, magic) without
        mutating unlocked session state, or (None, b"") if password is incorrect.
        """
        with open(self.key_store_path, "rb") as f:
            magic = f.read(8)

        if magic in (self.KEY_FILE_MAGIC_V2, self.KEY_FILE_MAGIC_V3):
            with open(self.key_store_path, "rb") as f:
                f.seek(8)
                blob_len = struct.unpack(">I", f.read(4))[0]
                f.seek(blob_len, os.SEEK_CUR)  # Skip DPAPI blob, Slot 2 is independent!
                salt = f.read(16)
                iv = f.read(12)
                enc_len = struct.unpack(">I", f.read(4))[0]
                enc_mk = f.read(enc_len)
                verifier = f.read(32)

            verifier_msg = b"PVLT_PWD_VERIFIER" if magic == self.KEY_FILE_MAGIC_V3 else b"PVLT_PIN_VERIFIER"
            aad = b"PVLT_PWD_V3" if magic == self.KEY_FILE_MAGIC_V3 else b"PVLT_PIN_V2"

            kek = self.hash_password(entered_password, salt)
            expected_verifier = hmac.new(kek, verifier_msg, hashlib.sha256).digest()
            if not hmac.compare_digest(verifier, expected_verifier):
                return None, magic

            aesgcm = AESGCM(kek)
            try:
                mk = aesgcm.decrypt(iv, enc_mk, aad)
            except Exception:
                return None, magic

            if len(mk) != 32:
                return None, magic
            return mk, magic

        elif magic == self.KEY_FILE_MAGIC_V1:
            with open(self.key_store_path, "rb") as f:
                f.seek(8)
                blob_len = struct.unpack(">I", f.read(4))[0]
                dpapi_blob = f.read(blob_len)

            _, decrypted_payload = win32crypt.CryptUnprotectData(
                dpapi_blob, None, None, None, 0
            )
            mk = decrypted_payload[0:32]
            pin_salt = decrypted_payload[32:48]
            stored_pin_hash = decrypted_payload[48:80]
            mk_tag = decrypted_payload[80:112]

            computed_hash = self.hash_password(entered_password, pin_salt)
            if not hmac.compare_digest(stored_pin_hash, computed_hash):
                return None, magic

            expected_tag = hmac.new(computed_hash, mk, hashlib.sha256).digest()
            if not hmac.compare_digest(mk_tag, expected_tag):
                raise KeyManagerError("Master key integrity mismatch.")

            return mk, magic

        else:
            raise KeyManagerError("Invalid or corrupted key store file header.")

    def verify_password(self, entered_password: str) -> bool:
        """
        Checks whether entered_password matches the stored vault secret
        without modifying the current lock/unlock session state.
        """
        if not self.is_initialized():
            raise KeyManagerError("Vault is not initialized.")
        try:
            mk, _ = self._extract_mk_with_password(entered_password)
            return mk is not None
        except KeyManagerError:
            raise
        except Exception:
            return False

    def change_fallback_password(self, current_password: str, new_password: str) -> None:
        """
        Verifies current_password and updates the vault's fallback secret to new_password
        while preserving the Master Key, database, and encrypted media.
        """
        if not self.is_initialized():
            raise KeyManagerError("Vault is not initialized.")

        if not self.verify_password(current_password):
            raise KeyManagerError("Mật khẩu hiện tại không chính xác!")

        valid, err = validate_password_policy(new_password)
        if not valid:
            raise KeyManagerError(err)

        if new_password == current_password:
            raise KeyManagerError("Mật khẩu mới phải khác mật khẩu hiện tại.")

        self.set_fallback_password(new_password, current_secret=current_password)

    def verify_and_unlock_with_password(self, entered_password: str) -> bool:
        """
        Fallback unlock using Master Password (or legacy PIN).
        Supports V3 (Password), V2 (legacy PIN), and V1 (legacy DPAPI-coupled PIN).
        """
        if not self.is_initialized():
            raise KeyManagerError("Vault is not initialized.")

        try:
            mk, magic = self._extract_mk_with_password(entered_password)
            if mk is None:
                return False

            self._load_keys(mk)
            if magic == self.KEY_FILE_MAGIC_V1:
                try:
                    self._upgrade_v1_to_v2(mk, entered_password)
                except Exception:
                    pass
            return True

        except KeyManagerError:
            raise
        except Exception:
            return False

    def verify_and_unlock_with_pin(self, entered_pin: str) -> bool:
        """Backward-compatible alias for verify_and_unlock_with_password."""
        return self.verify_and_unlock_with_password(entered_pin)

    def _upgrade_v1_to_v2(self, mk: bytes, master_pin: str) -> None:
        """Transparently rewrites legacy V1 key file into V2 Dual-Slot format."""
        payload = self._build_dual_slot_payload(
            mk=mk,
            secret=master_pin,
            magic=self.KEY_FILE_MAGIC_V2,
            aad=b"PVLT_PIN_V2",
            verifier_msg=b"PVLT_PIN_VERIFIER",
        )
        self._atomic_write_key_store(payload)

    def _load_keys(self, mk: bytes) -> None:
        """Derive subkeys from Master Key and store as mutable bytearrays."""
        # 1. KEK for file DEK wrapping
        kek_bytes = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=None,
            info=b"private_vault_kek_v1",
        ).derive(mk)

        # 2. Database Key for SQLCipher
        db_key_bytes = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=None,
            info=b"private_vault_sqlcipher_v1",
        ).derive(mk)

        # 3. Biometric Key for encrypting face templates
        bio_key_bytes = HKDF(
            algorithm=hashes.SHA256(),
            length=32,
            salt=None,
            info=b"private_vault_biometrics_v1",
        ).derive(mk)

        # Store in mutable bytearrays
        self._master_key = bytearray(mk)
        self._kek = bytearray(kek_bytes)
        self._db_key = bytearray(db_key_bytes)
        self._bio_key = bytearray(bio_key_bytes)
        self._is_unlocked = True

    def lock(self) -> None:
        """Zeros out all keys from memory and locks the vault."""
        if self._master_key is not None:
            zero_memory(self._master_key)
            self._master_key = None

        if self._kek is not None:
            zero_memory(self._kek)
            self._kek = None

        if self._db_key is not None:
            zero_memory(self._db_key)
            self._db_key = None

        if self._bio_key is not None:
            zero_memory(self._bio_key)
            self._bio_key = None

        self._is_unlocked = False

    @staticmethod
    def wrap_dek(kek: bytes, dek: bytes) -> bytes:
        """Wraps a 32-byte DEK using AES Key Wrap (RFC 3394). Result is 40 bytes."""
        if len(dek) != 32:
            raise ValueError("DEK must be exactly 32 bytes (256 bits).")
        return aes_key_wrap(kek, dek)

    @staticmethod
    def unwrap_dek(kek: bytes, wrapped_dek: bytes) -> bytes:
        """Unwraps a 40-byte wrapped DEK using AES Key Wrap (RFC 3394)."""
        try:
            return aes_key_unwrap(kek, wrapped_dek)
        except InvalidUnwrap as e:
            raise KeyManagerError("Failed to unwrap DEK: invalid key wrap or corrupted data.") from e

    @staticmethod
    def hash_password(password: str, salt: bytes) -> bytes:
        """Derives a secure 256-bit key/hash from the fallback Password using PBKDF2-HMAC-SHA256."""
        return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 200_000)

    @staticmethod
    def hash_pin(pin: str, salt: bytes) -> bytes:
        """Backward-compatible alias for hash_password."""
        return KeyManager.hash_password(pin, salt)

