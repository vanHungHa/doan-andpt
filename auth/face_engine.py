"""
Face Detection and Recognition Engine using OpenCV YuNet and SFace on CPU.
Extracts 128-dimensional normalized embeddings and aligns facial landmarks.
"""
from __future__ import annotations

import os
from typing import Optional, Tuple, List, Dict, Any
import numpy as np
import cv2


class FaceEngineError(Exception):
    """Base exception for face engine errors."""
    pass


class FaceEngine:
    """
    Wrapper for OpenCV FaceDetectorYN (YuNet) and FaceRecognizerSF (SFace).
    Runs with high efficiency on modern multi-core CPUs.
    """
    SFACE_COSINE_THRESHOLD = 0.363  # Official OpenCV benchmark threshold for SFace

    def __init__(
        self,
        detector_model_path: str = "models/face_detection_yunet_2023mar.onnx",
        recognizer_model_path: str = "models/face_recognition_sface_2021dec.onnx",
        score_threshold: float = 0.85,
        nms_threshold: float = 0.3,
    ):
        self.detector_model_path = detector_model_path
        self.recognizer_model_path = recognizer_model_path
        self.score_threshold = score_threshold
        self.nms_threshold = nms_threshold

        self._detector: Optional[cv2.FaceDetectorYN] = None
        self._recognizer: Optional[cv2.FaceRecognizerSF] = None
        self._current_input_size = (320, 320)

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
        Each face has 15 elements:
        [0..3]: bbox (x, y, w, h)
        [4..13]: 5 landmarks (right_eye, left_eye, nose, right_mouth, left_mouth)
        [14]: confidence score
        """
        if frame is None or frame.size == 0:
            return None

        h, w = frame.shape[:2]
        if (w, h) != self._current_input_size:
            self._current_input_size = (w, h)
            self._detector.setInputSize((w, h))

        _, faces = self._detector.detect(frame)
        return faces

    def extract_largest_face(self, frame: np.ndarray) -> Optional[np.ndarray]:
        """Returns the face with the largest bounding box area, or None."""
        faces = self.detect_faces(frame)
        if faces is None or len(faces) == 0:
            return None

        # Sort by area w*h descending
        faces = sorted(faces, key=lambda f: f[2] * f[3], reverse=True)
        return faces[0]

    def extract_embedding(self, frame: np.ndarray, face: np.ndarray) -> np.ndarray:
        """
        Aligns the face crop and computes 128-dimensional L2-normalized embedding.
        Returns float32 numpy array of shape (1, 128).
        """
        if self._recognizer is None:
            raise FaceEngineError("Recognizer model not loaded.")

        aligned_face = self._recognizer.alignCrop(frame, face)
        embedding = self._recognizer.feature(aligned_face)
        return embedding.astype(np.float32)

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

        # Cosine similarity via SFace API or dot product of normalized vectors
        score = float(self._recognizer.match(candidate_emb, reference_emb, cv2.FaceRecognizerSF_FR_COSINE))
        is_match = score >= self.SFACE_COSINE_THRESHOLD
        return is_match, score

    def match_against_enrolled(
        self,
        candidate_emb: np.ndarray,
        enrolled_profiles: List[Dict[str, Any]],
    ) -> Tuple[bool, Optional[str], float]:
        """
        Matches candidate embedding against a list of enrolled profiles.
        Returns (matched, label, best_score).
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

