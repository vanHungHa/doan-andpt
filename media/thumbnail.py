"""
Thumbnail generation and cryptographic protection module.
Extracts representative frames from images and videos, resizes to uniform dimensions,
and provides encrypted thumbnail caching.
"""
from __future__ import annotations

import os
import io
import cv2
import numpy as np
from PIL import Image
from typing import Optional, Tuple
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


class ThumbnailService:
    """
    Handles thumbnail generation and encryption for both images and videos.
    """
    THUMBNAIL_SIZE: Tuple[int, int] = (240, 240)

    @classmethod
    def generate_from_image(cls, image_bytes_or_path: bytes | str) -> Optional[bytes]:
        """Generates a compressed JPEG thumbnail from an image file or bytes."""
        try:
            if isinstance(image_bytes_or_path, str):
                pil_img = Image.open(image_bytes_or_path)
            else:
                pil_img = Image.open(io.BytesIO(image_bytes_or_path))

            # Convert RGBA / P mode to RGB
            if pil_img.mode in ("RGBA", "P"):
                pil_img = pil_img.convert("RGB")

            # High-quality thumbnail with aspect-ratio preservation
            pil_img.thumbnail(cls.THUMBNAIL_SIZE, Image.Resampling.LANCZOS)

            # Center crop or pad onto 240x240 dark canvas
            thumb_canvas = Image.new("RGB", cls.THUMBNAIL_SIZE, (25, 27, 32))
            offset_x = (cls.THUMBNAIL_SIZE[0] - pil_img.width) // 2
            offset_y = (cls.THUMBNAIL_SIZE[1] - pil_img.height) // 2
            thumb_canvas.paste(pil_img, (offset_x, offset_y))

            buf = io.BytesIO()
            thumb_canvas.save(buf, format="JPEG", quality=85)
            return buf.getvalue()
        except Exception:
            return None

    @classmethod
    def generate_from_video(cls, video_path: str) -> Tuple[Optional[bytes], float]:
        """
        Extracts a thumbnail from a video file and returns (thumbnail_jpeg_bytes, duration_seconds).
        """
        try:
            cap = cv2.VideoCapture(video_path)
            if not cap.isOpened():
                return None, 0.0

            fps = cap.get(cv2.CAP_PROP_FPS) or 24.0
            total_frames = cap.get(cv2.CAP_PROP_FRAME_COUNT)
            duration_sec = total_frames / fps if fps > 0 else 0.0

            # Seek to ~1 second or first frame
            target_frame = min(int(fps * 1.0), max(0, int(total_frames - 1)))
            cap.set(cv2.CAP_PROP_POS_FRAMES, target_frame)

            ret, frame = cap.read()
            cap.release()

            if not ret or frame is None:
                return None, duration_sec

            # Convert BGR (OpenCV) to RGB (PIL)
            frame_rgb = cv2.cvtColor(frame, cv2.COLOR_BGR2RGB)
            pil_img = Image.fromarray(frame_rgb)
            pil_img.thumbnail(cls.THUMBNAIL_SIZE, Image.Resampling.LANCZOS)

            thumb_canvas = Image.new("RGB", cls.THUMBNAIL_SIZE, (25, 27, 32))
            offset_x = (cls.THUMBNAIL_SIZE[0] - pil_img.width) // 2
            offset_y = (cls.THUMBNAIL_SIZE[1] - pil_img.height) // 2
            thumb_canvas.paste(pil_img, (offset_x, offset_y))

            buf = io.BytesIO()
            thumb_canvas.save(buf, format="JPEG", quality=85)
            return buf.getvalue(), duration_sec
        except Exception:
            return None, 0.0

    @staticmethod
    def encrypt_thumbnail(thumb_bytes: bytes, kek: bytes) -> bytes:
        """Encrypts thumbnail using AES-256-GCM so it can be safely stored in the database."""
        iv = os.urandom(12)
        aesgcm = AESGCM(kek)
        ciphertext = aesgcm.encrypt(iv, thumb_bytes, b"VAULT_THUMBNAIL_V1")
        return iv + ciphertext

    @staticmethod
    def decrypt_thumbnail(encrypted_blob: bytes, kek: bytes) -> Optional[bytes]:
        """Decrypts encrypted thumbnail bytes."""
        if not encrypted_blob or len(encrypted_blob) < 12 + 16:
            return None
        try:
            iv = encrypted_blob[:12]
            ciphertext = encrypted_blob[12:]
            aesgcm = AESGCM(kek)
            return aesgcm.decrypt(iv, ciphertext, b"VAULT_THUMBNAIL_V1")
        except Exception:
            return None

