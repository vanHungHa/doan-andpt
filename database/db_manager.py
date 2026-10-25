"""
SQLCipher Database Manager for the Private Vault.
Provides connection pooling, schema initialization, and transactional operations
with complete full-database encryption.
"""
from __future__ import annotations

import os
import sqlcipher3
from typing import Optional


class DatabaseError(Exception):
    """Base exception for database errors."""
    pass


class DBManager:
    """
    Manages encrypted SQLite database connection via SQLCipher.
    """
    def __init__(self, db_path: str):
        self.db_path = db_path
        self._connection: Optional[sqlcipher3.Connection] = None
        self._db_key_hex: Optional[str] = None

    @property
    def is_connected(self) -> bool:
        return self._connection is not None

    def connect(self, db_key_hex: str) -> sqlcipher3.Connection:
        """
        Connects to the SQLCipher database and applies the cryptographic key.
        """
        self._db_key_hex = db_key_hex
        try:
            conn = sqlcipher3.connect(self.db_path, check_same_thread=False)
            # Apply key as hex PRAGMA key = "x'<hex>'"
            conn.execute(f"PRAGMA key = \"x'{db_key_hex}'\";")
            # Enforce foreign keys and WAL mode for high performance & crash safety
            conn.execute("PRAGMA foreign_keys = ON;")
            conn.execute("PRAGMA journal_mode = WAL;")

            # Quick verification query to validate key
            conn.execute("SELECT count(*) FROM sqlite_master;").fetchone()

            self._connection = conn
            self._initialize_schema()
            return self._connection
        except Exception as e:
            self.close()
            raise DatabaseError(f"Failed to open encrypted database: {str(e)}") from e

    def get_connection(self) -> sqlcipher3.Connection:
        """Returns the active database connection or raises an error if locked."""
        if self._connection is None:
            raise DatabaseError("Database is closed or locked. Master key required.")
        return self._connection

    def _initialize_schema(self) -> None:
        """Creates the required relational tables if they do not exist."""
        conn = self.get_connection()
        cursor = conn.cursor()

        cursor.executescript("""
        CREATE TABLE IF NOT EXISTS vault_settings (
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS biometric_profiles (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_label TEXT NOT NULL,
            encrypted_embedding BLOB NOT NULL,
            embedding_checksum TEXT NOT NULL,
            enrolled_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS albums (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name TEXT UNIQUE NOT NULL,
            description TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS media_items (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            file_uuid TEXT UNIQUE NOT NULL,
            display_name TEXT NOT NULL,
            original_ext TEXT NOT NULL,
            mime_type TEXT NOT NULL,
            file_size INTEGER NOT NULL,
            encrypted_filename TEXT NOT NULL,
            encrypted_thumbnail BLOB,
            album_id INTEGER REFERENCES albums(id) ON DELETE SET NULL,
            duration_sec REAL DEFAULT 0,
            imported_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            checksum_sha256 TEXT NOT NULL
        );

        CREATE TABLE IF NOT EXISTS audit_logs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            event_type TEXT NOT NULL,
            details TEXT,
            status TEXT NOT NULL
        );

        CREATE INDEX IF NOT EXISTS idx_media_uuid ON media_items(file_uuid);
        CREATE INDEX IF NOT EXISTS idx_media_album ON media_items(album_id);
        CREATE INDEX IF NOT EXISTS idx_audit_time ON audit_logs(timestamp);
        """)

        # Insert default album 'Tất cả' or default settings if not exists
        cursor.execute("INSERT OR IGNORE INTO vault_settings (key, value) VALUES ('auto_lock_minutes', '5');")
        cursor.execute("INSERT OR IGNORE INTO vault_settings (key, value) VALUES ('max_failed_attempts', '5');")
        cursor.execute("INSERT OR IGNORE INTO vault_settings (key, value) VALUES ('lockout_seconds', '30');")
        conn.commit()

    def close(self) -> None:
        """Closes the connection and clears reference."""
        if self._connection is not None:
            try:
                self._connection.close()
            except Exception:
                pass
            self._connection = None
        self._db_key_hex = None

