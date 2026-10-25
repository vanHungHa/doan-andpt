"""
Authenticated Chunked File Cipher using AES-256-GCM.
Supports large video streaming without loading the entire file into RAM,
per-file unique DEK, RFC 3394 Key Wrap, and cryptographic anti-tamper verification.
"""
from __future__ import annotations

import os
import struct
from typing import Generator, Tuple, Optional
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag

from crypto.key_manager import KeyManager, KeyManagerError


class CryptoError(Exception):
    """Base exception for file cipher errors."""
    pass


class TamperedDataError(CryptoError):
    """Raised when authentication tag verification fails (data tampering detected)."""
    pass


class InvalidFileFormatError(CryptoError):
    """Raised when file magic or header structure is invalid."""
    pass


class FileCipher:
    """
    Implements streaming AES-256-GCM encryption and decryption.
    """
    MAGIC = b"PVLT"
    VERSION = 1
    DEFAULT_CHUNK_SIZE = 1024 * 1024  # 1 MB chunk size
    HEADER_STRUCT_FMT = ">4sHI40s12s16sQ"
    HEADER_SIZE = struct.calcsize(HEADER_STRUCT_FMT)  # 86 bytes

    @classmethod
    def encrypt_file(
        cls,
        src_path: str,
        dest_path: str,
        kek: bytes,
        chunk_size: int = DEFAULT_CHUNK_SIZE,
    ) -> Tuple[int, str]:
        """
        Encrypts src_path into dest_path with a newly generated per-file DEK.
        Returns (encrypted_file_size, original_extension).
        """
        if not os.path.isfile(src_path):
            raise FileNotFoundError(f"Source file not found: {src_path}")

        file_size = os.path.getsize(src_path)
        # 1. Generate unique 256-bit DEK and 12-byte Base IV
        dek = os.urandom(32)
        base_iv = os.urandom(12)

        # 2. Wrap DEK with KEK using RFC 3394
        wrapped_dek = KeyManager.wrap_dek(kek, dek)

        # 3. Calculate total chunks
        if file_size == 0:
            total_chunks = 1
        else:
            total_chunks = (file_size + chunk_size - 1) // chunk_size

        # 4. Extract original extension
        _, ext = os.path.splitext(src_path)
        ext_padded = ext.encode("utf-8")[:16].ljust(16, b"\x00")

        # 5. Pack header
        header = struct.pack(
            cls.HEADER_STRUCT_FMT,
            cls.MAGIC,
            cls.VERSION,
            chunk_size,
            wrapped_dek,
            base_iv,
            ext_padded,
            total_chunks,
        )

        aesgcm = AESGCM(dek)
        iv_prefix = base_iv[:4]
        iv_suffix_int = struct.unpack(">Q", base_iv[4:])[0]

        temp_dest = f"{dest_path}.tmp"
        try:
            with open(src_path, "rb") as fin, open(temp_dest, "wb") as fout:
                fout.write(header)

                for chunk_idx in range(total_chunks):
                    chunk_data = fin.read(chunk_size)
                    # Nonce derivation: base_iv prefix (4B) + (base_iv suffix XOR chunk_idx) (8B)
                    chunk_iv = iv_prefix + struct.pack(">Q", iv_suffix_int ^ chunk_idx)
                    # AAD cryptographically binds magic, version, and chunk index
                    aad = cls.MAGIC + struct.pack(">HQ", cls.VERSION, chunk_idx)

                    # AESGCM.encrypt returns ciphertext + 16-byte tag appended
                    encrypted = aesgcm.encrypt(chunk_iv, chunk_data, aad)
                    ciphertext = encrypted[:-16]
                    tag = encrypted[-16:]

                    # Write chunk length (4B), tag (16B), and ciphertext
                    fout.write(struct.pack(">I", len(ciphertext)))
                    fout.write(tag)
                    fout.write(ciphertext)

            if os.path.exists(dest_path):
                os.remove(dest_path)
            os.replace(temp_dest, dest_path)

            return os.path.getsize(dest_path), ext.lower()

        finally:
            if os.path.exists(temp_dest):
                try:
                    os.remove(temp_dest)
                except OSError:
                    pass

    @classmethod
    def read_header(cls, enc_path: str) -> dict:
        """Parses and returns header metadata from an encrypted vault file."""
        with open(enc_path, "rb") as f:
            header_bytes = f.read(cls.HEADER_SIZE)
            if len(header_bytes) < cls.HEADER_SIZE:
                raise InvalidFileFormatError("File is smaller than header size.")

            magic, version, chunk_size, wrapped_dek, base_iv, ext_padded, total_chunks = struct.unpack(
                cls.HEADER_STRUCT_FMT, header_bytes
            )

            if magic != cls.MAGIC:
                raise InvalidFileFormatError(f"Invalid magic: {magic}")
            if version != cls.VERSION:
                raise InvalidFileFormatError(f"Unsupported vault version: {version}")

            ext = ext_padded.split(b"\x00")[0].decode("utf-8", errors="ignore")

            return {
                "magic": magic,
                "version": version,
                "chunk_size": chunk_size,
                "wrapped_dek": wrapped_dek,
                "base_iv": base_iv,
                "original_ext": ext,
                "total_chunks": total_chunks,
            }

    @classmethod
    def stream_decrypt_chunks(
        cls, enc_path: str, kek: bytes
    ) -> Generator[bytes, None, None]:
        """
        Streams decrypted plaintext chunks one-by-one with integrity verification.
        Memory footprint is limited to ~1 chunk size.
        """
        if not os.path.isfile(enc_path):
            raise FileNotFoundError(f"Encrypted file not found: {enc_path}")

        with open(enc_path, "rb") as f:
            header_bytes = f.read(cls.HEADER_SIZE)
            if len(header_bytes) < cls.HEADER_SIZE:
                raise InvalidFileFormatError("Corrupted file header.")

            magic, version, chunk_size, wrapped_dek, base_iv, _, total_chunks = struct.unpack(
                cls.HEADER_STRUCT_FMT, header_bytes
            )

            if magic != cls.MAGIC or version != cls.VERSION:
                raise InvalidFileFormatError("Invalid file header or version.")

            # Unwrap DEK
            dek = KeyManager.unwrap_dek(kek, wrapped_dek)
            aesgcm = AESGCM(dek)

            iv_prefix = base_iv[:4]
            iv_suffix_int = struct.unpack(">Q", base_iv[4:])[0]

            for chunk_idx in range(total_chunks):
                len_bytes = f.read(4)
                if len(len_bytes) < 4:
                    raise TamperedDataError(f"Truncated chunk header at index {chunk_idx}.")

                c_len = struct.unpack(">I", len_bytes)[0]
                tag = f.read(16)
                if len(tag) < 16:
                    raise TamperedDataError(f"Missing GCM tag at chunk index {chunk_idx}.")

                ciphertext = f.read(c_len)
                if len(ciphertext) < c_len:
                    raise TamperedDataError(f"Truncated ciphertext at chunk index {chunk_idx}.")

                chunk_iv = iv_prefix + struct.pack(">Q", iv_suffix_int ^ chunk_idx)
                aad = cls.MAGIC + struct.pack(">HQ", cls.VERSION, chunk_idx)

                # Decrypt and authenticate
                try:
                    plaintext = aesgcm.decrypt(chunk_iv, ciphertext + tag, aad)
                except InvalidTag as e:
                    raise TamperedDataError(
                        f"Authentication tag verification failed for chunk {chunk_idx}! "
                        "The file has been modified or corrupted."
                    ) from e

                yield plaintext

    @classmethod
    def decrypt_to_file(cls, enc_path: str, kek: bytes, dest_path: str) -> None:
        """Decrypts an entire file to disk with atomic write and verification."""
        temp_dest = f"{dest_path}.tmp_dec"
        try:
            with open(temp_dest, "wb") as fout:
                for chunk in cls.stream_decrypt_chunks(enc_path, kek):
                    fout.write(chunk)

            if os.path.exists(dest_path):
                os.remove(dest_path)
            os.replace(temp_dest, dest_path)
        finally:
            if os.path.exists(temp_dest):
                try:
                    os.remove(temp_dest)
                except OSError:
                    pass

    @classmethod
    def decrypt_to_memory(cls, enc_path: str, kek: bytes) -> bytes:
        """Decrypts a smaller file (e.g. image or thumbnail) directly into memory."""
        chunks = []
        for chunk in cls.stream_decrypt_chunks(enc_path, kek):
            chunks.append(chunk)
        return b"".join(chunks)

