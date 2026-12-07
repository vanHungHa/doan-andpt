"""
Data Access Layer (Repositories) for Biometrics, Media, Albums, Settings, and Audit Logs.
"""
from __future__ import annotations

import os
import hashlib
import json
from typing import List, Optional, Dict, Any, Tuple
from dataclasses import dataclass
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from database.db_manager import DBManager, DatabaseError


@dataclass
class MediaItem:
    id: int
    file_uuid: str
    display_name: str
    original_ext: str
    mime_type: str
    file_size: int
    encrypted_filename: str
    encrypted_thumbnail: Optional[bytes]
    album_id: Optional[int]
    duration_sec: float
    imported_at: str
    checksum_sha256: str


@dataclass
class Album:
    id: int
    name: str
    description: Optional[str]
    created_at: str
    item_count: int = 0


class BiometricRepository:
    def __init__(self, db_manager: DBManager):
        self.db = db_manager

    def _encrypt_embedding_blob(self, embedding_bytes: bytes, bio_key: bytes) -> Tuple[bytes, str]:
        """Encrypts raw embedding with AES-256-GCM and computes integrity checksum."""
        iv = os.urandom(12)
        aesgcm = AESGCM(bio_key)
        ciphertext = aesgcm.encrypt(iv, embedding_bytes, b"BIOMETRIC_PROFILE_V1")
        encrypted_blob = iv + ciphertext
        checksum = hashlib.sha256(embedding_bytes).hexdigest()
        return encrypted_blob, checksum

    def save_embedding(self, user_label: str, embedding_bytes: bytes, bio_key: bytes) -> int:
        """
        Encrypts the 128-d raw embedding with AES-256-GCM using bio_key
        and persists to the database.
        """
        encrypted_blob, checksum = self._encrypt_embedding_blob(embedding_bytes, bio_key)

        conn = self.db.get_connection()
        cursor = conn.cursor()
        cursor.execute(
            """
            INSERT INTO biometric_profiles (user_label, encrypted_embedding, embedding_checksum)
            VALUES (?, ?, ?)
            """,
            (user_label, encrypted_blob, checksum),
        )
        conn.commit()
        return cursor.lastrowid

    def replace_embedding(self, user_label: str, embedding_bytes: bytes, bio_key: bytes) -> int:
        """
        Atomically replaces all enrolled biometric profiles with a new AES-256-GCM
        encrypted embedding in a single SQLCipher transaction.
        """
        encrypted_blob, checksum = self._encrypt_embedding_blob(embedding_bytes, bio_key)

        conn = self.db.get_connection()
        cursor = conn.cursor()
        cursor.execute("DELETE FROM biometric_profiles")
        cursor.execute(
            """
            INSERT INTO biometric_profiles (user_label, encrypted_embedding, embedding_checksum)
            VALUES (?, ?, ?)
            """,
            (user_label, encrypted_blob, checksum),
        )
        conn.commit()
        return cursor.lastrowid

    def load_all_embeddings(self, bio_key: bytes) -> List[Dict[str, Any]]:
        """
        Loads and decrypts all enrolled biometric embeddings.
        """
        conn = self.db.get_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT id, user_label, encrypted_embedding, embedding_checksum FROM biometric_profiles")
        rows = cursor.fetchall()

        profiles = []
        aesgcm = AESGCM(bio_key)

        for row in rows:
            profile_id, label, encrypted_blob, expected_checksum = row
            if len(encrypted_blob) < 12 + 16:
                continue

            iv = encrypted_blob[:12]
            ciphertext = encrypted_blob[12:]
            try:
                decrypted = aesgcm.decrypt(iv, ciphertext, b"BIOMETRIC_PROFILE_V1")
                if hashlib.sha256(decrypted).hexdigest() != expected_checksum:
                    continue  # checksum mismatch, ignore tampered entry
                profiles.append({
                    "id": profile_id,
                    "label": label,
                    "embedding_bytes": decrypted,
                })
            except Exception:
                continue  # Decryption failure

        return profiles

    def get_enrolled_encrypted_profiles(self) -> List[Dict[str, Any]]:
        """
        Loads enrolled profiles while KEEPING embeddings in their encrypted form
        (encrypted_embedding BLOB). Decryption is deferred strictly to the
        protected in-memory matching domain.
        """
        conn = self.db.get_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT id, user_label, encrypted_embedding, embedding_checksum FROM biometric_profiles")
        rows = cursor.fetchall()
        return [
            {
                "id": r[0],
                "label": r[1],
                "encrypted_embedding": r[2],
                "embedding_checksum": r[3],
            }
            for r in rows
        ]

    def has_enrolled_profiles(self) -> bool:
        conn = self.db.get_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT COUNT(*) FROM biometric_profiles")
        return cursor.fetchone()[0] > 0

    def delete_all_profiles(self) -> None:
        conn = self.db.get_connection()
        conn.execute("DELETE FROM biometric_profiles")
        conn.commit()


class MediaRepository:
    def __init__(self, db_manager: DBManager):
        self.db = db_manager

    def add_media(
        self,
        file_uuid: str,
        display_name: str,
        original_ext: str,
        mime_type: str,
        file_size: int,
        encrypted_filename: str,
        encrypted_thumbnail: Optional[bytes],
        album_id: Optional[int],
        duration_sec: float,
        checksum_sha256: str,
    ) -> int:
        conn = self.db.get_connection()
        cursor = conn.cursor()
        cursor.execute(
            """
            INSERT INTO media_items (
                file_uuid, display_name, original_ext, mime_type, file_size,
                encrypted_filename, encrypted_thumbnail, album_id, duration_sec, checksum_sha256
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                file_uuid, display_name, original_ext, mime_type, file_size,
                encrypted_filename, encrypted_thumbnail, album_id, duration_sec, checksum_sha256
            ),
        )
        conn.commit()
        return cursor.lastrowid

    def list_media(
        self,
        album_id: Optional[int] = None,
        search_query: Optional[str] = None,
        mime_filter: Optional[str] = None,  # 'image' or 'video'
        sort_by: str = "imported_at DESC",
    ) -> List[MediaItem]:
        conn = self.db.get_connection()
        cursor = conn.cursor()

        query = """
            SELECT id, file_uuid, display_name, original_ext, mime_type, file_size,
                   encrypted_filename, encrypted_thumbnail, album_id, duration_sec,
                   imported_at, checksum_sha256
            FROM media_items
            WHERE 1=1
        """
        params = []

        if album_id is not None:
            query += " AND album_id = ?"
            params.append(album_id)

        if search_query:
            query += " AND display_name LIKE ?"
            params.append(f"%{search_query.strip()}%")

        if mime_filter:
            query += " AND mime_type LIKE ?"
            params.append(f"{mime_filter}%")

        # Whitelist sorting to avoid SQL injection
        valid_sorts = {
            "imported_at DESC": "imported_at DESC",
            "imported_at ASC": "imported_at ASC",
            "display_name ASC": "display_name ASC",
            "display_name DESC": "display_name DESC",
            "file_size DESC": "file_size DESC",
            "file_size ASC": "file_size ASC",
        }
        order_clause = valid_sorts.get(sort_by, "imported_at DESC")
        query += f" ORDER BY {order_clause}"

        cursor.execute(query, params)
        rows = cursor.fetchall()

        return [
            MediaItem(
                id=r[0],
                file_uuid=r[1],
                display_name=r[2],
                original_ext=r[3],
                mime_type=r[4],
                file_size=r[5],
                encrypted_filename=r[6],
                encrypted_thumbnail=r[7],
                album_id=r[8],
                duration_sec=r[9],
                imported_at=r[10],
                checksum_sha256=r[11],
            )
            for r in rows
        ]

    def get_by_uuid(self, file_uuid: str) -> Optional[MediaItem]:
        conn = self.db.get_connection()
        cursor = conn.cursor()
        cursor.execute(
            """
            SELECT id, file_uuid, display_name, original_ext, mime_type, file_size,
                   encrypted_filename, encrypted_thumbnail, album_id, duration_sec,
                   imported_at, checksum_sha256
            FROM media_items
            WHERE file_uuid = ?
            """,
            (file_uuid,),
        )
        r = cursor.fetchone()
        if not r:
            return None
        return MediaItem(
            id=r[0], file_uuid=r[1], display_name=r[2], original_ext=r[3], mime_type=r[4],
            file_size=r[5], encrypted_filename=r[6], encrypted_thumbnail=r[7], album_id=r[8],
            duration_sec=r[9], imported_at=r[10], checksum_sha256=r[11],
        )

    def rename_media(self, file_uuid: str, new_display_name: str) -> bool:
        conn = self.db.get_connection()
        cursor = conn.cursor()
        cursor.execute("UPDATE media_items SET display_name = ? WHERE file_uuid = ?", (new_display_name, file_uuid))
        conn.commit()
        return cursor.rowcount > 0

    def update_album(self, file_uuid: str, album_id: Optional[int]) -> bool:
        conn = self.db.get_connection()
        cursor = conn.cursor()
        cursor.execute("UPDATE media_items SET album_id = ? WHERE file_uuid = ?", (album_id, file_uuid))
        conn.commit()
        return cursor.rowcount > 0

    def delete_media(self, file_uuid: str) -> Optional[str]:
        """Deletes database entry and returns the encrypted filename so it can be unlinked."""
        item = self.get_by_uuid(file_uuid)
        if not item:
            return None
        conn = self.db.get_connection()
        conn.execute("DELETE FROM media_items WHERE file_uuid = ?", (file_uuid,))
        conn.commit()
        return item.encrypted_filename


class AlbumRepository:
    def __init__(self, db_manager: DBManager):
        self.db = db_manager

    def create_album(self, name: str, description: Optional[str] = None) -> int:
        conn = self.db.get_connection()
        cursor = conn.cursor()
        cursor.execute("INSERT INTO albums (name, description) VALUES (?, ?)", (name, description))
        conn.commit()
        return cursor.lastrowid

    def list_albums(self) -> List[Album]:
        conn = self.db.get_connection()
        cursor = conn.cursor()
        cursor.execute("""
            SELECT a.id, a.name, a.description, a.created_at, COUNT(m.id) as item_count
            FROM albums a
            LEFT JOIN media_items m ON a.id = m.album_id
            GROUP BY a.id, a.name, a.description, a.created_at
            ORDER BY a.name ASC
        """)
        return [
            Album(id=r[0], name=r[1], description=r[2], created_at=r[3], item_count=r[4])
            for r in cursor.fetchall()
        ]

    def rename_album(self, album_id: int, new_name: str) -> bool:
        conn = self.db.get_connection()
        cursor = conn.cursor()
        cursor.execute("UPDATE albums SET name = ? WHERE id = ?", (new_name, album_id))
        conn.commit()
        return cursor.rowcount > 0

    def delete_album(self, album_id: int) -> bool:
        conn = self.db.get_connection()
        cursor = conn.cursor()
        cursor.execute("DELETE FROM albums WHERE id = ?", (album_id,))
        conn.commit()
        return cursor.rowcount > 0


class AuditLogRepository:
    def __init__(self, db_manager: DBManager):
        self.db = db_manager

    def log(self, event_type: str, status: str, details: Optional[str] = None) -> None:
        """Logs security/lifecycle event without storing passwords or secrets."""
        conn = self.db.get_connection()
        conn.execute(
            "INSERT INTO audit_logs (event_type, details, status) VALUES (?, ?, ?)",
            (event_type, details or "", status),
        )
        conn.commit()


class SettingsRepository:
    def __init__(self, db_manager: DBManager):
        self.db = db_manager

    def get_setting(self, key: str, default: str = "") -> str:
        conn = self.db.get_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT value FROM vault_settings WHERE key = ?", (key,))
        row = cursor.fetchone()
        return row[0] if row else default

    def set_setting(self, key: str, value: str) -> None:
        conn = self.db.get_connection()
        conn.execute(
            "INSERT INTO vault_settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            (key, value),
        )
        conn.commit()

