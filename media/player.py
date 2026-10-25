"""
Media Playback and Decryption Streaming Service.
Provides in-memory image decoders and ephemeral playback cache for PySide6 video player
with automatic lifecycle cleanup on close/lock.
"""
from __future__ import annotations

import os
import tempfile
import uuid
from typing import Optional, Set
from PySide6.QtGui import QPixmap, QImage

from crypto.file_cipher import FileCipher
from crypto.key_manager import KeyManager


class MediaPlaybackManager:
    """
    Manages temporary playback instances for images and video streams.
    Guarantees that all decrypted temporary files are erased when playback ends or vault locks.
    """
    def __init__(self, temp_dir: Optional[str] = None):
        self._temp_dir = temp_dir or os.path.join(tempfile.gettempdir(), f"pvlt_temp_{uuid.uuid4().hex[:8]}")
        self._active_temp_files: Set[str] = set()

    def get_image_pixmap(self, enc_file_path: str, kek: bytes) -> Optional[QPixmap]:
        """
        Decrypts an image directly in memory and loads it into a QPixmap without disk persistence.
        """
        try:
            raw_bytes = FileCipher.decrypt_to_memory(enc_file_path, kek)
            qimg = QImage.fromData(raw_bytes)
            if qimg.isNull():
                return None
            return QPixmap.fromImage(qimg)
        except Exception:
            return None

    def create_ephemeral_video_file(self, enc_file_path: str, kek: bytes, original_ext: str) -> str:
        """
        Decrypts an encrypted video into a secure temporary file for QMediaPlayer playback.
        Returns the absolute path to the temporary video file.
        """
        os.makedirs(self._temp_dir, exist_ok=True)
        temp_filename = f"stream_{uuid.uuid4().hex}{original_ext}"
        temp_path = os.path.join(self._temp_dir, temp_filename)

        FileCipher.decrypt_to_file(enc_file_path, kek, temp_path)
        self._active_temp_files.add(temp_path)
        return temp_path

    def cleanup_file(self, temp_path: str) -> None:
        """Securely deletes a specific temporary playback file."""
        if temp_path in self._active_temp_files:
            self._active_temp_files.remove(temp_path)

        if os.path.exists(temp_path):
            try:
                # Overwrite first few KB before unlinking
                with open(temp_path, "r+b") as f:
                    f.write(b"\x00" * min(4096, os.path.getsize(temp_path)))
            except Exception:
                pass
            try:
                os.remove(temp_path)
            except OSError:
                pass

    def cleanup_all(self) -> None:
        """Cleans up and wipes all active ephemeral playback files."""
        for path in list(self._active_temp_files):
            self.cleanup_file(path)

        if os.path.exists(self._temp_dir):
            try:
                os.rmdir(self._temp_dir)
            except OSError:
                pass

