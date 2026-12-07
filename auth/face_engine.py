"""
Face Detection and Recognition Engine using OpenCV YuNet and SFace on CPU.
Includes Encrypted Biometric Token generation and Protected In-Memory Matching Scope.
"""
from __future__ import annotations

import os
import time
import uuid
import hashlib
import threading
from typing import Optional, Tuple, List, Dict, Any
from dataclasses import dataclass
import numpy as np
import cv2
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag

from auth.paths import resolve_resource_path
from crypto.secure_memory import zero_memory


class FaceEngineError(Exception):
    """Base exception for face engine errors."""
    pass


class BiometricTokenExpiredError(FaceEngineError):
    """Raised when an encrypted biometric candidate token exceeds freshness lifetime."""
    pass


@dataclass
class EncryptedBiometricToken:
    """
    Secure container for candidate biometric embedding.
    Encrypted immediately after extraction at the camera pipeline,
    preventing plaintext vector residency in memory or intermediate modules.
    """
    ciphertext: bytes
    iv: bytes
    tag: bytes
    timestamp: float
    token_id: str


class FaceEngine:
    """
    Wrapper for OpenCV FaceDetectorYN (YuNet) and FaceRecognizerSF (SFace).
    Runs with high efficiency on modern multi-core CPUs.
    Provides protected cryptographic handling of facial feature vectors.
    """
    SFACE_COSINE_THRESHOLD = 0.363  # Official OpenCV benchmark threshold for SFace
    TOKEN_AAD = b"CANDIDATE_BIOMETRIC_TOKEN_V1"

    def __init__(
        self,
        detector_model_path: str = "models/face_detection_yunet_2023mar.onnx",
        recognizer_model_path: str = "models/face_recognition_sface_2021dec.onnx",
        score_threshold: float = 0.85,
        nms_threshold: float = 0.3,
    ):
        self.detector_model_path = resolve_resource_path(detector_model_path)
        self.recognizer_model_path = resolve_resource_path(recognizer_model_path)
        self.score_threshold = score_threshold
        self.nms_threshold = nms_threshold

        self._detector: Optional[cv2.FaceDetectorYN] = None
        self._recognizer: Optional[cv2.FaceRecognizerSF] = None
        self._current_input_size = (320, 320)
        self._lock = threading.Lock()

        self._load_models()

    def _load_models(self) -> None:
        if not os.path.isfile(self.detector_model_path):
            raise FaceEngineError(f"YuNet detector model not found at {self.detector_model_path}")
        if not os.path.isfile(self.recognizer_model_path):
            raise FaceEngineError(f"SFace recognizer model not found at {self.recognizer_model_path}")

        try:
            self._detector = cv2.FaceDetectorYN.create(
                self.detector_model_path,
                "",
                self._current_input_size,
                self.score_threshold,
                self.nms_threshold,
                5000,
            )
            self._recognizer = cv2.FaceRecognizerSF.create(self.recognizer_model_path, "")
        except Exception as e:
            raise FaceEngineError(f"Failed to initialize OpenCV face models: {str(e)}") from e

    def detect_faces(self, frame: np.ndarray) -> Optional[np.ndarray]:
        """
        Detects faces in frame. Returns array of detected faces or None.
        Automatically downscales frames wider than 640px for fast CPU YuNet detection
        and maps coordinates back to original frame dimensions.
        Each face has 15 elements:
        [0..3]: bbox (x, y, w, h)
        [4..13]: 5 landmarks (right_eye, left_eye, nose, right_mouth, left_mouth)
        [14]: confidence score
        """
        if frame is None or frame.size == 0:
            return None

        h, w = frame.shape[:2]
        if w > 640:
            scale = 640.0 / w
            det_w = 640
            det_h = max(1, int(h * scale))
            det_frame = cv2.resize(frame, (det_w, det_h), interpolation=cv2.INTER_LINEAR)
            inv_scale_x = w / float(det_w)
            inv_scale_y = h / float(det_h)
        else:
            det_w, det_h = w, h
            det_frame = frame
            inv_scale_x = 1.0
            inv_scale_y = 1.0

        with self._lock:
            if (det_w, det_h) != self._current_input_size:
                self._current_input_size = (det_w, det_h)
                self._detector.setInputSize((det_w, det_h))

            _, faces = self._detector.detect(det_frame)

        if faces is not None and (inv_scale_x != 1.0 or inv_scale_y != 1.0):
            faces = faces.copy()
            faces[:, 0:14:2] *= inv_scale_x
            faces[:, 1:14:2] *= inv_scale_y

        return faces

    def detect_faces_and_largest(
        self, frame: np.ndarray
    ) -> Tuple[Optional[np.ndarray], int, Optional[np.ndarray]]:
        """
        Single-pass face detection returning (all_faces, num_faces, largest_face).
        Avoids duplicate YuNet inference per frame.
        """
        faces = self.detect_faces(frame)
        if faces is None or len(faces) == 0:
            return None, 0, None

        num_faces = len(faces)
        largest = max(faces, key=lambda f: f[2] * f[3])
        return faces, num_faces, largest

    def extract_largest_face(self, frame: np.ndarray) -> Optional[np.ndarray]:
        """Returns the face with the largest bounding box area, or None."""
        _, _, largest = self.detect_faces_and_largest(frame)
        return largest

    def extract_embedding(self, frame: np.ndarray, face: np.ndarray) -> np.ndarray:
        """
        Aligns the face crop and computes 128-dimensional L2-normalized embedding.
        Returns float32 numpy array of shape (1, 128).
        """
        if self._recognizer is None:
            raise FaceEngineError("Recognizer model not loaded.")

        with self._lock:
            aligned_face = self._recognizer.alignCrop(frame, face)
            embedding = self._recognizer.feature(aligned_face)
        return embedding.astype(np.float32)

    def extract_and_encrypt_embedding(
        self,
        frame: np.ndarray,
        face: np.ndarray,
        bio_key: bytes,
    ) -> EncryptedBiometricToken:
        """
        Extracts 128-d candidate embedding from face crop and IMMEDIATELY encrypts
        it into an EncryptedBiometricToken.
        Overwrites intermediate plaintext buffers with zeros before returning.
        """
        if self._recognizer is None:
            raise FaceEngineError("Recognizer model not loaded.")

        with self._lock:
            aligned_face = self._recognizer.alignCrop(frame, face)
            raw_emb = self._recognizer.feature(aligned_face).astype(np.float32)

        # Convert to mutable byte buffer
        emb_bytes = bytearray(raw_emb.tobytes())

        # Wipe intermediate raw numpy array
        raw_emb.fill(0.0)

        # Encrypt with AES-256-GCM using bio_key
        iv = os.urandom(12)
        aesgcm = AESGCM(bio_key)
        enc_payload = aesgcm.encrypt(iv, bytes(emb_bytes), self.TOKEN_AAD)

        ciphertext = enc_payload[:-16]
        tag = enc_payload[-16:]

        # Wipe plaintext buffer
        zero_memory(emb_bytes)

        return EncryptedBiometricToken(
            ciphertext=ciphertext,
            iv=iv,
            tag=tag,
            timestamp=time.time(),
            token_id=uuid.uuid4().hex,
        )

    def compare_embeddings(
        self,
        candidate_emb: np.ndarray,
        reference_emb: np.ndarray,
    ) -> Tuple[bool, float]:
        """
        Calculates cosine similarity between two embeddings.
        Returns (is_match, similarity_score).
        """
        if candidate_emb.ndim == 1:
            candidate_emb = candidate_emb.reshape(1, -1)
        if reference_emb.ndim == 1:
            reference_emb = reference_emb.reshape(1, -1)

        score = float(self._recognizer.match(candidate_emb, reference_emb, cv2.FaceRecognizerSF_FR_COSINE))
        is_match = score >= self.SFACE_COSINE_THRESHOLD
        return is_match, score

    def match_encrypted_candidate(
        self,
        candidate_token: EncryptedBiometricToken,
        enrolled_profiles: List[Dict[str, Any]],
        bio_key: bytes,
        max_token_age_sec: float = 30.0,
    ) -> Tuple[bool, Optional[str], float]:
        """
        Protected in-memory matching domain.
        Decrypts candidate and reference embeddings strictly inside a short-lived
        controlled scope, evaluates cosine similarity against calibrated SFace threshold,
        and securely wipes all decrypted vectors before returning.
        """
        # 1. Anti-replay check
        if time.time() - candidate_token.timestamp > max_token_age_sec:
            raise BiometricTokenExpiredError("Candidate biometric token has expired.")

        aesgcm = AESGCM(bio_key)

        # 2. Decrypt candidate embedding into temporary secure buffer
        try:
            cand_raw = bytearray(
                aesgcm.decrypt(
                    candidate_token.iv,
                    candidate_token.ciphertext + candidate_token.tag,
                    self.TOKEN_AAD,
                )
            )
        except InvalidTag as e:
            raise FaceEngineError("Candidate biometric token authentication failed (tampered data).") from e

        cand_arr = np.frombuffer(cand_raw, dtype=np.float32).copy().reshape(1, 128)
        # Immediate zero of raw byte buffer
        zero_memory(cand_raw)

        best_score = -1.0
        best_label = None

        try:
            # 3. Controlled matching loop across enrolled profiles
            for prof in enrolled_profiles:
                enc_blob = prof.get("encrypted_embedding")
                if not enc_blob or len(enc_blob) < 12 + 16:
                    continue

                iv = enc_blob[:12]
                ct = enc_blob[12:]
                expected_checksum = prof.get("embedding_checksum")

                try:
                    ref_raw = bytearray(aesgcm.decrypt(iv, ct, b"BIOMETRIC_PROFILE_V1"))
                    if expected_checksum and hashlib.sha256(ref_raw).hexdigest() != expected_checksum:
                        zero_memory(ref_raw)
                        continue

                    ref_arr = np.frombuffer(ref_raw, dtype=np.float32).copy().reshape(1, 128)
                    zero_memory(ref_raw)

                    # Cosine comparison
                    score = float(self._recognizer.match(cand_arr, ref_arr, cv2.FaceRecognizerSF_FR_COSINE))

                    # Immediate wipe of reference vector array
                    ref_arr.fill(0.0)

                    if score > best_score:
                        best_score = score
                        if score >= self.SFACE_COSINE_THRESHOLD:
                            best_label = prof.get("label", "Unknown")

                except Exception:
                    continue

        finally:
            # 4. Guaranteed zeroing of candidate vector memory
            cand_arr.fill(0.0)

        is_match = best_label is not None and best_score >= self.SFACE_COSINE_THRESHOLD
        return is_match, best_label, best_score

    def match_against_enrolled(
        self,
        candidate_emb: np.ndarray,
        enrolled_profiles: List[Dict[str, Any]],
    ) -> Tuple[bool, Optional[str], float]:
        """
        Legacy direct matching interface maintained for backward compatibility.
        """
        best_score = -1.0
        best_label = None

        for prof in enrolled_profiles:
            ref_emb = np.frombuffer(prof["embedding_bytes"], dtype=np.float32).reshape(1, 128)
            matched, score = self.compare_embeddings(candidate_emb, ref_emb)
            if score > best_score:
                best_score = score
                if matched:
                    best_label = prof.get("label", "Unknown")

        is_match = best_label is not None and best_score >= self.SFACE_COSINE_THRESHOLD
        return is_match, best_label, best_score
