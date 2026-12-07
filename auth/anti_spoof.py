"""
AI Face Anti-Spoofing Module using MiniFASNetV2 via ONNX Runtime.
Performs passive presentation attack detection (photo print, screen replay, video)
with 2.7x face crop expansion and multi-frame temporal smoothing on CPU.
"""
from __future__ import annotations

import os
import enum
import threading
from typing import Optional, Tuple, Dict, Any, Sequence, Deque
from collections import deque
from dataclasses import dataclass
import numpy as np
import cv2

try:
    import onnxruntime as ort
    HAS_ORT = True
except ImportError:
    ort = None
    HAS_ORT = False


class AntiSpoofError(Exception):
    """Base exception for anti-spoofing module."""
    pass


class AntiSpoofState(enum.Enum):
    IDLE = "IDLE"                      # Initial or reset state
    CALIBRATING = "CALIBRATING"        # Accumulating multi-frame observations
    REAL = "REAL"                      # Confirmed real live face
    FAKE = "FAKE"                      # Confirmed spoof attack (print or replay)
    UNCERTAIN = "UNCERTAIN"            # Fluctuating scores / low confidence
    NO_FACE = "NO_FACE"                # No face detected in frame
    FACE_TOO_FAR = "FACE_TOO_FAR"      # Face region too small for reliable analysis


@dataclass
class AntiSpoofResult:
    """Detailed inference result of Anti-Spoofing check."""
    state: AntiSpoofState
    real_score: float              # Smoothed probability of class 1 (REAL)
    print_score: float             # Probability of class 0 (Print attack)
    replay_score: float            # Probability of class 2 (Screen replay attack)
    raw_class: int                 # Argmax class index (0, 1, or 2)
    confidence: float              # Confidence of dominant prediction
    consecutive_real_frames: int   # Count of consecutive REAL frames
    consecutive_fake_frames: int   # Count of consecutive FAKE frames
    progress_pct: int              # Verification progress (0-100%)
    message: str                   # User-facing guidance string


from auth.paths import resolve_resource_path


class AntiSpoofEngine:
    """
    MiniFASNetV2 Anti-Spoofing Classifier.
    - Model: 2.7_80x80_MiniFASNetV2
    - Classes:
        0: Fake (Print attack)
        1: Real (Live face)
        2: Fake (Replay attack on screens/tablets/phones)
    - Input: (1, 3, 80, 80), BGR format, float32 in [0.0, 255.0]
             (matching upstream Silent-Face-Anti-Spoofing ToTensor())
    - Output: (1, 3) logits -> Softmax
    """
    DEFAULT_MODEL_PATH = "models/2.7_80x80_MiniFASNetV2.onnx"

    def __init__(
        self,
        model_path: str = DEFAULT_MODEL_PATH,
        real_threshold: float = 0.85,
        fake_threshold: float = 0.60,
        required_real_frames: int = 4,
        required_fake_frames: int = 5,
        ema_alpha: float = 0.55,
        crop_scale: float = 2.7,
        intra_op_threads: int = 2,
    ):
        self.model_path = resolve_resource_path(model_path)
        self.real_threshold = real_threshold
        self.fake_threshold = fake_threshold
        self.required_real_frames = required_real_frames
        self.required_fake_frames = required_fake_frames
        self.ema_alpha = ema_alpha
        self.crop_scale = crop_scale
        self.intra_op_threads = intra_op_threads

        self.session: Optional[ort.InferenceSession] = None
        self.input_name: str = ""
        self.output_name: str = ""

        # Temporal evaluation state
        self.state: AntiSpoofState = AntiSpoofState.IDLE
        self.smoothed_real_score: Optional[float] = None
        self.consecutive_real_count: int = 0
        self.consecutive_fake_count: int = 0
        self.history_window: Deque[Tuple[int, float]] = deque(maxlen=10) # (class, prob)
        self.total_evaluated_frames: int = 0
        self._lock = threading.Lock()

        self._load_model()

    def _load_model(self) -> None:
        """Loads and optimizes ONNX model for CPU execution."""
        if not HAS_ORT:
            raise AntiSpoofError("onnxruntime is not installed. Please install onnxruntime.")

        if not os.path.isfile(self.model_path):
            raise AntiSpoofError(f"MiniFASNetV2 model file not found at: {self.model_path}")

        try:
            opts = ort.SessionOptions()
            opts.intra_op_num_threads = self.intra_op_threads
            opts.inter_op_num_threads = 1
            opts.graph_optimization_level = ort.GraphOptimizationLevel.ORT_ENABLE_ALL

            self.session = ort.InferenceSession(
                self.model_path,
                opts,
                providers=["CPUExecutionProvider"]
            )
            self.input_name = self.session.get_inputs()[0].name
            self.output_name = self.session.get_outputs()[0].name
        except Exception as e:
            raise AntiSpoofError(f"Failed to load MiniFASNetV2 ONNX model: {str(e)}") from e

    def reset(self) -> None:
        """Resets temporal smoothing and frame counters."""
        with self._lock:
            self.state = AntiSpoofState.IDLE
            self.smoothed_real_score = None
            self.consecutive_real_count = 0
            self.consecutive_fake_count = 0
            self.history_window.clear()
            self.total_evaluated_frames = 0

    def crop_face(self, frame: np.ndarray, bbox: Sequence[float]) -> np.ndarray:
        """
        Crops face region expanded by self.crop_scale (2.7x) centered around face bbox
        using exact upstream Silent-Face-Anti-Spoofing CropImage._get_new_box border shifting,
        preserving aspect ratio, and resized to (80, 80).
        """
        x, y, bw, bh = float(bbox[0]), float(bbox[1]), float(bbox[2]), float(bbox[3])
        src_h, src_w = frame.shape[:2]

        scale = min(
            (src_h - 1) / max(1.0, bh),
            min((src_w - 1) / max(1.0, bw), self.crop_scale),
        )

        new_w = bw * scale
        new_h = bh * scale
        center_x = x + bw / 2.0
        center_y = y + bh / 2.0

        left_top_x = center_x - new_w / 2.0
        left_top_y = center_y - new_h / 2.0
        right_bottom_x = center_x + new_w / 2.0
        right_bottom_y = center_y + new_h / 2.0

        if left_top_x < 0:
            right_bottom_x -= left_top_x
            left_top_x = 0.0
        if left_top_y < 0:
            right_bottom_y -= left_top_y
            left_top_y = 0.0
        if right_bottom_x > src_w - 1:
            left_top_x -= right_bottom_x - src_w + 1
            right_bottom_x = float(src_w - 1)
        if right_bottom_y > src_h - 1:
            left_top_y -= right_bottom_y - src_h + 1
            right_bottom_y = float(src_h - 1)

        left = max(0, int(left_top_x))
        top = max(0, int(left_top_y))
        right = min(src_w - 1, int(right_bottom_x))
        bottom = min(src_h - 1, int(right_bottom_y))

        crop = frame[top : bottom + 1, left : right + 1]
        if crop.size == 0 or crop.shape[0] < 5 or crop.shape[1] < 5:
            return cv2.resize(frame, (80, 80))

        return cv2.resize(crop, (80, 80), interpolation=cv2.INTER_LINEAR)

    def predict_single_frame(self, face_crop_80x80: np.ndarray) -> Tuple[int, np.ndarray]:
        """
        Runs MiniFASNetV2 inference on an 80x80 BGR crop.
        Note: Official Silent-Face-Anti-Spoofing ToTensor() preserves [0.0, 255.0] float range.
        Returns (predicted_class, probabilities_array) where:
            probabilities_array = [prob_print, prob_real, prob_replay]
        """
        if self.session is None:
            raise AntiSpoofError("ONNX session is not initialized.")

        # Input preprocessing: (80, 80, 3) BGR -> float32 [0.0, 255.0] -> (1, 3, 80, 80)
        blob = face_crop_80x80.astype(np.float32).transpose(2, 0, 1)
        blob = np.ascontiguousarray(blob[np.newaxis, ...])

        outputs = self.session.run([self.output_name], {self.input_name: blob})
        logits = outputs[0][0]  # shape: (3,)

        # Numerically stable Softmax
        shift_logits = logits - np.max(logits)
        exp_logits = np.exp(shift_logits)
        probs = exp_logits / np.sum(exp_logits)

        predicted_class = int(np.argmax(probs))
        return predicted_class, probs

    def process_frame(
        self,
        frame: Optional[np.ndarray],
        face: Optional[np.ndarray],
    ) -> AntiSpoofResult:
        """
        Evaluates a frame and updates the multi-frame temporal evaluation pipeline.
        Thread-safe across worker and UI threads.
        """
        with self._lock:
            return self._process_frame_unlocked(frame, face)

    def _process_frame_unlocked(
        self,
        frame: Optional[np.ndarray],
        face: Optional[np.ndarray],
    ) -> AntiSpoofResult:
        if frame is None or face is None:
            self.consecutive_real_count = max(0, self.consecutive_real_count - 1)
            return AntiSpoofResult(
                state=AntiSpoofState.NO_FACE,
                real_score=0.0,
                print_score=0.0,
                replay_score=0.0,
                raw_class=-1,
                confidence=0.0,
                consecutive_real_frames=self.consecutive_real_count,
                consecutive_fake_frames=self.consecutive_fake_count,
                progress_pct=0,
                message="Không tìm thấy khuôn mặt trong khung hình",
            )

        bw, bh = float(face[2]), float(face[3])
        if bw < 50 or bh < 50:
            return AntiSpoofResult(
                state=AntiSpoofState.FACE_TOO_FAR,
                real_score=self.smoothed_real_score or 0.0,
                print_score=0.0,
                replay_score=0.0,
                raw_class=-1,
                confidence=0.0,
                consecutive_real_frames=self.consecutive_real_count,
                consecutive_fake_frames=self.consecutive_fake_count,
                progress_pct=0,
                message="Vui lòng lại gần camera hơn để kiểm tra người thật",
            )

        # 1. Crop 2.7x patch and run MiniFASNetV2
        crop_80 = self.crop_face(frame, face[0:4])
        raw_class, probs = self.predict_single_frame(crop_80)
        p_print = float(probs[0])
        p_real = float(probs[1])
        p_replay = float(probs[2])

        self.total_evaluated_frames += 1
        self.history_window.append((raw_class, p_real))

        # 2. Exponential Moving Average (EMA) smoothing for real score
        if self.smoothed_real_score is None:
            self.smoothed_real_score = p_real
        else:
            self.smoothed_real_score = (
                self.ema_alpha * p_real + (1.0 - self.ema_alpha) * self.smoothed_real_score
            )

        smoothed = self.smoothed_real_score

        # 3. Decision Logic & Stability Tracking
        # Class 1 is REAL; Class 0 and 2 are FAKE attacks
        if raw_class == 1 and smoothed >= self.real_threshold:
            self.consecutive_real_count += 1
            self.consecutive_fake_count = max(0, self.consecutive_fake_count - 1)

            if self.consecutive_real_count >= self.required_real_frames:
                self.state = AntiSpoofState.REAL
                progress = 100
                message = "Đã xác nhận khuôn mặt thật."
            else:
                self.state = AntiSpoofState.CALIBRATING
                progress = int((self.consecutive_real_count / self.required_real_frames) * 100)
                message = f"Đang kiểm tra người thật ({progress}%)..."

        elif raw_class in (0, 2) and (1.0 - smoothed) >= self.fake_threshold:
            self.consecutive_fake_count += 1
            self.consecutive_real_count = max(0, self.consecutive_real_count - 2)

            if self.consecutive_fake_count >= self.required_fake_frames:
                self.state = AntiSpoofState.FAKE
                progress = 0
                attack_type = "Ảnh in" if p_print > p_replay else "Màn hình thiết bị / Video"
                message = f"Phát hiện dấu hiệu giả mạo ({attack_type})!"
            else:
                self.state = AntiSpoofState.UNCERTAIN
                progress = 0
                message = "Đang phân tích cấu trúc da và hình ảnh..."

        else:
            # Uncertain / Borderline
            self.consecutive_real_count = max(0, self.consecutive_real_count - 1)
            self.consecutive_fake_count = max(0, self.consecutive_fake_count - 1)
            self.state = AntiSpoofState.UNCERTAIN
            progress = int((self.consecutive_real_count / self.required_real_frames) * 100)
            message = "Giữ yên khuôn mặt trong điều kiện đủ ánh sáng..."

        dominant_prob = float(probs[raw_class])

        return AntiSpoofResult(
            state=self.state,
            real_score=smoothed,
            print_score=p_print,
            replay_score=p_replay,
            raw_class=raw_class,
            confidence=dominant_prob,
            consecutive_real_frames=self.consecutive_real_count,
            consecutive_fake_frames=self.consecutive_fake_count,
            progress_pct=progress,
            message=message,
        )
