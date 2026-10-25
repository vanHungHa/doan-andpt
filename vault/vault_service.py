"""
Vault Service Layer.
Coordinates file ingestion, integrity verification, export with anti-tamper validation,
album organization, and atomic disk operations.
"""
from __future__ import annotations

import os
import uuid
import hashlib
import mimetypes
from typing import Optional, List, Dict, Tuple, Any

from crypto.file_cipher import FileCipher, TamperedDataError, CryptoError
from crypto.key_manager import KeyManager, VaultLockedError
from database.db_manager import DBManager
from database.repositories import (
    MediaItem,
    Album,
    MediaRepository,
    AlbumRepository,
    AuditLogRepository,
    SettingsRepository,
)
from media.thumbnail import ThumbnailService


SUPPORTED_IMAGE_EXTS = {".jpg", ".jpeg", ".png", ".bmp", ".webp", ".gif"}
SUPPORTED_VIDEO_EXTS = {".mp4", ".mkv", ".avi", ".mov", ".wmv", ".webm"}
SUPPORTED_EXTENSIONS = SUPPORTED_IMAGE_EXTS | SUPPORTED_VIDEO_EXTS


class VaultServiceError(Exception):
    """Base exception for vault service errors."""
    pass


class UnsupportedFileTypeError(VaultServiceError):
    """Raised when user attempts to import an unsupported file format."""
    pass


class IntegrityVerificationError(VaultServiceError):
    """Raised when decrypted data does not match recorded checksum."""
    pass


class VaultService:
    """
    Main business logic service for vault operations.
    """
    def __init__(self, vault_root_dir: str, key_manager: KeyManager, db_manager: DBManager):
        self.vault_root_dir = vault_root_dir
        self.key_manager = key_manager
        self.db_manager = db_manager

        self.files_dir = os.path.join(self.vault_root_dir, "files")
        os.makedirs(self.files_dir, exist_ok=True)

        self.media_repo = MediaRepository(self.db_manager)
        self.album_repo = AlbumRepository(self.db_manager)
        self.audit_repo = AuditLogRepository(self.db_manager)
        self.settings_repo = SettingsRepository(self.db_manager)

    def import_file(
        self,
        src_path: str,
        album_id: Optional[int] = None,
        delete_original: bool = False,
    ) -> MediaItem:
        """
        Encrypts and ingests a file into the private vault with integrity verification.
        """
        if not self.key_manager.is_unlocked:
            raise VaultLockedError("Cannot import files while vault is locked.")

        if not os.path.isfile(src_path):
            raise FileNotFoundError(f"Source file does not exist: {src_path}")

        filename = os.path.basename(src_path)
        _, ext = os.path.splitext(filename)
        ext = ext.lower()

        if ext not in SUPPORTED_EXTENSIONS:
            raise UnsupportedFileTypeError(
                f"Định dạng tệp '{ext}' không được hỗ trợ. "
                f"Hỗ trợ: {', '.join(sorted(SUPPORTED_EXTENSIONS))}"
            )

        file_size = os.path.getsize(src_path)
        mime_type, _ = mimetypes.guess_type(src_path)
        if not mime_type:
            mime_type = "video/mp4" if ext in SUPPORTED_VIDEO_EXTS else "image/jpeg"

        # 1. Compute SHA-256 of original file for audit & post-import verification
        hasher = hashlib.sha256()
        with open(src_path, "rb") as f:
            while chunk := f.read(65536):
                hasher.update(chunk)
        checksum_sha256 = hasher.hexdigest()

        # 2. Generate UUID and encrypted file target path
        file_uuid = uuid.uuid4().hex
        enc_filename = f"{file_uuid}.enc"
        enc_dest_path = os.path.join(self.files_dir, enc_filename)

        # 3. Generate thumbnail & extract video duration
        thumb_bytes = None
        duration_sec = 0.0

        if ext in SUPPORTED_IMAGE_EXTS:
            thumb_bytes = ThumbnailService.generate_from_image(src_path)
        elif ext in SUPPORTED_VIDEO_EXTS:
            thumb_bytes, duration_sec = ThumbnailService.generate_from_video(src_path)

        # Encrypt thumbnail
        enc_thumb = None
        if thumb_bytes:
            enc_thumb = ThumbnailService.encrypt_thumbnail(thumb_bytes, self.key_manager.kek)

        # 4. Encrypt main file
        FileCipher.encrypt_file(src_path, enc_dest_path, self.key_manager.kek)

        # 5. Verify integrity of encrypted file by test-decrypting first chunk
        try:
            for _ in FileCipher.stream_decrypt_chunks(enc_dest_path, self.key_manager.kek):
                break  # verified valid header, DEK unwrap, and chunk 0 tag!
        except Exception as e:
            # Cleanup broken encrypted file
            if os.path.exists(enc_dest_path):
                os.remove(enc_dest_path)
            raise IntegrityVerificationError(f"Pre-flight decryption check failed: {str(e)}") from e

        # 6. Insert database entry
        self.media_repo.add_media(
            file_uuid=file_uuid,
            display_name=filename,
            original_ext=ext,
            mime_type=mime_type,
            file_size=file_size,
            encrypted_filename=enc_filename,
            encrypted_thumbnail=enc_thumb,
            album_id=album_id,
            duration_sec=duration_sec,
            checksum_sha256=checksum_sha256,
        )

        self.audit_repo.log("FILE_IMPORT", "SUCCESS", f"Imported: {filename} ({file_size} bytes)")

        # 7. Safe delete original if requested
        if delete_original:
            try:
                os.remove(src_path)
            except OSError:
                pass

        return self.media_repo.get_by_uuid(file_uuid)

    def export_file(self, file_uuid: str, dest_dir: str) -> str:
        """
        Decrypts and exports a file from the vault to the target directory.
        Returns the absolute exported file path.
        """
        if not self.key_manager.is_unlocked:
            raise VaultLockedError("Cannot export files while vault is locked.")

        item = self.media_repo.get_by_uuid(file_uuid)
        if not item:
            raise VaultServiceError(f"Media item {file_uuid} not found in vault.")

        enc_path = os.path.join(self.files_dir, item.encrypted_filename)
        if not os.path.isfile(enc_path):
            raise FileNotFoundError(f"Encrypted vault file missing: {item.encrypted_filename}")

        os.makedirs(dest_dir, exist_ok=True)
        dest_path = os.path.join(dest_dir, item.display_name)

        # Avoid clobbering existing files by appending counter
        base_name, ext = os.path.splitext(item.display_name)
        counter = 1
        while os.path.exists(dest_path):
            dest_path = os.path.join(dest_dir, f"{base_name} ({counter}){ext}")
            counter += 1

        # Decrypt chunk by chunk
        FileCipher.decrypt_to_file(enc_path, self.key_manager.kek, dest_path)

        # Verify exported file checksum
        hasher = hashlib.sha256()
        with open(dest_path, "rb") as f:
            while chunk := f.read(65536):
                hasher.update(chunk)
        exported_checksum = hasher.hexdigest()

        if exported_checksum != item.checksum_sha256:
            # Tampering or corruption!
            try:
                os.remove(dest_path)
            except OSError:
                pass
            raise IntegrityVerificationError(
                "Exported file checksum mismatch! Data may be corrupted or modified."
            )

        self.audit_repo.log("FILE_EXPORT", "SUCCESS", f"Exported: {item.display_name}")
        return dest_path

    def delete_file(self, file_uuid: str) -> bool:
        """Permanently removes a file from the database and deletes its encrypted payload."""
        if not self.key_manager.is_unlocked:
            raise VaultLockedError("Cannot delete files while vault is locked.")

        item = self.media_repo.get_by_uuid(file_uuid)
        if not item:
            return False

        enc_path = os.path.join(self.files_dir, item.encrypted_filename)
        self.media_repo.delete_media(file_uuid)

        if os.path.exists(enc_path):
            try:
                # Wiping file header before unlinking
                with open(enc_path, "r+b") as f:
                    f.write(b"\x00" * min(4096, os.path.getsize(enc_path)))
            except Exception:
                pass
            try:
                os.remove(enc_path)
            except OSError:
                pass

        self.audit_repo.log("FILE_DELETE", "SUCCESS", f"Deleted: {item.display_name}")
        return True

    def get_thumbnail_bytes(self, item: MediaItem) -> Optional[bytes]:
        """Decrypts and returns thumbnail JPEG bytes for a media item."""
        if not self.key_manager.is_unlocked:
            return None
        if not item.encrypted_thumbnail:
            return None
        return ThumbnailService.decrypt_thumbnail(item.encrypted_thumbnail, self.key_manager.kek)

    def rename_file(self, file_uuid: str, new_name: str) -> bool:
        if not self.key_manager.is_unlocked:
            raise VaultLockedError("Vault is locked.")
        return self.media_repo.rename_media(file_uuid, new_name)

    def move_to_album(self, file_uuid: str, album_id: Optional[int]) -> bool:
        if not self.key_manager.is_unlocked:
            raise VaultLockedError("Vault is locked.")
        return self.media_repo.update_album(file_uuid, album_id)

