"""
Cryptographic Key Management Module.
Implements Windows DPAPI protection, HKDF subkey derivation,
RFC 3394 AES Key Wrap, and emergency Master PIN protection.
"""
from __future__ import annotations

import os
import hashlib
import hmac
import struct
from typing import Optional, Dict

import win32crypt
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.keywrap import aes_key_wrap, aes_key_unwrap, InvalidUnwrap

from crypto.secure_memory import zero_memory


class KeyManagerError(Exception):
    """Base exception for KeyManager errors."""
    pass


class VaultLockedError(KeyManagerError):
    """Raised when an operation requires an unlocked vault."""
    pass


class KeyManager:
    """
    Manages the Master Key (MK), Key Encryption Key (KEK), Database Key,
    and Biometric Key lifecycle with DPAPI wrapping and memory zeroing.
    """
    KEY_FILE_MAGIC = b"PVLTKEY\x01"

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

    def initialize_vault(self, master_pin: str) -> None:
        """
        Creates a new 256-bit Master Key, wraps it with DPAPI,
        and saves it to the key store.
        """
        if self.is_initialized():
            raise KeyManagerError("Vault keys already initialized.")

        # 1. Generate 32 bytes (256 bits) secure Master Key
        mk = os.urandom(32)
        
        # 2. Derive PIN salt and hash for fallback verification
        pin_salt = os.urandom(16)
        pin_hash = self.hash_pin(master_pin, pin_salt)

        # 3. Create envelope: [MK (32B)] + [PIN Salt (16B)] + [PIN Hash (32B)]
        # Plus an HMAC tag of MK using PIN hash to verify integrity
        mk_tag = hmac.new(pin_hash, mk, hashlib.sha256).digest()
        payload = mk + pin_salt + pin_hash + mk_tag

        # 4. Wrap with Windows DPAPI (CryptProtectData)
        # Using machine/user bound DPAPI
        dpapi_blob = win32crypt.CryptProtectData(
            payload,
            "PrivateVaultMasterKey",
            None,  # optional entropy
            None,
            None,
            0      # CRYPTPROTECT_UI_FORBIDDEN = 0x1 (optional, default 0)
        )

        # 5. Atomic write to key store file
        temp_path = f"{self.key_store_path}.tmp"
        with open(temp_path, "wb") as f:
            f.write(self.KEY_FILE_MAGIC)
            f.write(struct.pack(">I", len(dpapi_blob)))
            f.write(dpapi_blob)

        if os.path.exists(self.key_store_path):
            os.remove(self.key_store_path)
        os.replace(temp_path, self.key_store_path)

        # 6. Unlock session with the freshly created MK
        self._load_keys(mk)

    def unlock_with_dpapi(self) -> bool:
        """
        Unlocks the vault using DPAPI (called after successful facial biometric verification).
        """
        if not self.is_initialized():
            raise KeyManagerError("Vault is not initialized.")

        try:
            with open(self.key_store_path, "rb") as f:
                magic = f.read(len(self.KEY_FILE_MAGIC))
                if magic != self.KEY_FILE_MAGIC:
                    raise KeyManagerError("Invalid or corrupted key store file header.")
                blob_len = struct.unpack(">I", f.read(4))[0]
                dpapi_blob = f.read(blob_len)

            # Unprotect via Windows DPAPI
            description, decrypted_payload = win32crypt.CryptUnprotectData(
                dpapi_blob, None, None, None, 0
            )

            # Decrypted payload layout:
            # [0:32] MK
            # [32:48] PIN Salt
            # [48:80] PIN Hash
            # [80:112] MK Tag
            if len(decrypted_payload) < 112:
                raise KeyManagerError("Corrupted DPAPI decrypted payload.")

            mk = decrypted_payload[0:32]
            pin_hash = decrypted_payload[48:80]
            mk_tag = decrypted_payload[80:112]

            expected_tag = hmac.new(pin_hash, mk, hashlib.sha256).digest()
            if not hmac.compare_digest(mk_tag, expected_tag):
                raise KeyManagerError("Master key integrity check failed.")

            self._load_keys(mk)
            return True
        except Exception as e:
            self.lock()
            raise KeyManagerError(f"Failed to unlock vault via DPAPI: {str(e)}") from e

    def verify_and_unlock_with_pin(self, entered_pin: str) -> bool:
        """
        Emergency fallback unlock using Master PIN.
        """
        if not self.is_initialized():
            raise KeyManagerError("Vault is not initialized.")

        try:
            with open(self.key_store_path, "rb") as f:
                magic = f.read(len(self.KEY_FILE_MAGIC))
                if magic != self.KEY_FILE_MAGIC:
                    raise KeyManagerError("Invalid or corrupted key store file header.")
                blob_len = struct.unpack(">I", f.read(4))[0]
                dpapi_blob = f.read(blob_len)

            _, decrypted_payload = win32crypt.CryptUnprotectData(
                dpapi_blob, None, None, None, 0
            )

            mk = decrypted_payload[0:32]
            pin_salt = decrypted_payload[32:48]
            stored_pin_hash = decrypted_payload[48:80]
            mk_tag = decrypted_payload[80:112]

            computed_hash = self.hash_pin(entered_pin, pin_salt)
            if not hmac.compare_digest(stored_pin_hash, computed_hash):
                return False

            expected_tag = hmac.new(computed_hash, mk, hashlib.sha256).digest()
            if not hmac.compare_digest(mk_tag, expected_tag):
                raise KeyManagerError("Master key integrity mismatch.")

            self._load_keys(mk)
            return True
        except KeyManagerError:
            raise
        except Exception as e:
            return False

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
    def hash_pin(pin: str, salt: bytes) -> bytes:
        """Derives a secure 256-bit hash of the Master PIN using PBKDF2-HMAC-SHA256."""
        return hashlib.pbkdf2_hmac("sha256", pin.encode("utf-8"), salt, 200_000)

