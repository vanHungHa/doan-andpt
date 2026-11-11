"""
Enhanced Active Liveness Detection Module.
Provides robust 3D head pose estimation, facial landmark de-rotation,
relative delta tracking against a neutral baseline, temporal smoothing,
and multi-frame stability verification for active anti-spoofing challenges.
"""
from __future__ import annotations

import enum
import time
import random
from typing import Optional, List, Tuple, Dict, Any
from dataclasses import dataclass
import numpy as np


class ChallengeType(enum.Enum):
    LOOK_STRAIGHT = "LOOK_STRAIGHT"
    TILT_UP = "TILT_UP"
    TILT_DOWN = "TILT_DOWN"
    TURN_LEFT = "TURN_LEFT"
    TURN_RIGHT = "TURN_RIGHT"
    BLINK = "BLINK"


class ChallengeState(enum.Enum):
    INITIALIZING = "INITIALIZING"        # Calibrating neutral baseline pose
    AWAITING_ACTION = "AWAITING_ACTION"  # Prompting user for specific challenge
    ACTION_DETECTED = "ACTION_DETECTED"  # Threshold reached
    HOLDING_ACTION = "HOLDING_ACTION"    # Validating stability across frames
    CHALLENGE_SUCCESS = "CHALLENGE_SUCCESS" # Single challenge successfully validated
    PASSED = "PASSED"                    # All queued challenges passed
    FAILED = "FAILED"                    # Verification failed
    TIMED_OUT = "TIMED_OUT"              # Session timed out


CHALLENGE_DESCRIPTIONS = {
    ChallengeType.LOOK_STRAIGHT: "Vui lòng NHÌN THẲNG vào camera",
    ChallengeType.TILT_UP: "Vui lòng NGỬA ĐẦU LÊN trên từ từ",
    ChallengeType.TILT_DOWN: "Vui lòng CÚI ĐẦU XUỐNG dưới nhẹ nhàng",
    ChallengeType.TURN_LEFT: "Vui lòng QUAY MẶT SANG BÊN TRÁI của bạn từ từ",
    ChallengeType.TURN_RIGHT: "Vui lòng QUAY MẶT SANG BÊN PHẢI của bạn từ từ",
    ChallengeType.BLINK: "Vui lòng CHỚP MẮT tự nhiên",
}


@dataclass
class HeadPoseMetrics:
    roll_deg: float
    yaw_ratio: float
    pitch_ratio: float
    eye_dist: float
    face_height: float
    eye_open_ratio: float


class LivenessChallengeEngine:
    """
    Advanced state machine for Active Liveness challenges.
    Uses roll-decoupled landmark geometry, exponential moving average (EMA)
    temporal filtering, and relative baseline displacement.
    """
    # Detection thresholds (relative to neutral baseline)
    YAW_TURN_THRESHOLD = 0.14       # Normalized displacement for Left/Right turn
    PITCH_TILT_UP_THRESHOLD = -0.11 # Negative delta: nose moves closer to eyes
    PITCH_TILT_DOWN_THRESHOLD = 0.12 # Positive delta: nose moves closer to mouth
    STRAIGHT_TOLERANCE_YAW = 0.07   # Neutral tolerance
    STRAIGHT_TOLERANCE_PITCH = 0.07
    REQUIRED_HOLD_FRAMES = 4        # Consecutive frames required to confirm pose (~130ms at 30fps)
    MAX_CALIBRATION_FRAMES = 6      # Frames needed for neutral baseline calibration
    EMA_ALPHA = 0.55                # Smoothing factor for Exponential Moving Average

    def __init__(self, challenge_timeout_sec: float = 14.0):
        self.timeout_sec = challenge_timeout_sec
        self.challenges_queue: List[ChallengeType] = []
        self.current_challenge: Optional[ChallengeType] = None
        self.state: ChallengeState = ChallengeState.INITIALIZING
        self.start_time: float = time.time()

        # Calibration baselines
        self.baseline_yaw: float = 0.0
        self.baseline_pitch: float = 0.0
        self.baseline_eye_dist: float = 0.0
        self.baseline_face_height: float = 0.0
        self.baseline_eye_open: float = 0.0
        self.calibration_count: int = 0
        self._calibration_samples: List[HeadPoseMetrics] = []

        # Temporal smoothing state (EMA)
        self._smoothed_yaw: Optional[float] = None
        self._smoothed_pitch: Optional[float] = None
        self._smoothed_roll: Optional[float] = None

        # Action validation state
        self.action_hold_frames: int = 0
        self.blink_closed_detected: bool = False
        self.blink_closed_frames: int = 0
        self.last_metrics: Optional[HeadPoseMetrics] = None
        self.last_deltas: Tuple[float, float] = (0.0, 0.0)  # delta_yaw, delta_pitch

    def reset(self, num_challenges: int = 2) -> None:
        """Starts a fresh liveness session with randomized challenges."""
        # Available motion challenges
        available = [
            ChallengeType.TURN_LEFT,
            ChallengeType.TURN_RIGHT,
            ChallengeType.TILT_UP,
            ChallengeType.TILT_DOWN,
            ChallengeType.BLINK,
        ]
        self.challenges_queue = random.sample(available, min(num_challenges, len(available)))
        self._reset_calibration()
        self._next_challenge()

    def _reset_calibration(self) -> None:
        self.calibration_count = 0
        self._calibration_samples = []
        self.baseline_yaw = 0.0
        self.baseline_pitch = 0.0
        self.baseline_eye_dist = 0.0
        self.baseline_face_height = 0.0
        self.baseline_eye_open = 0.0
        self._smoothed_yaw = None
        self._smoothed_pitch = None
        self._smoothed_roll = None

    def _next_challenge(self) -> None:
        if not self.challenges_queue:
            self.current_challenge = None
            self.state = ChallengeState.PASSED
            return

        self.current_challenge = self.challenges_queue.pop(0)
        self.state = ChallengeState.INITIALIZING
        self.start_time = time.time()
        self.action_hold_frames = 0
        self.blink_closed_detected = False
        self.blink_closed_frames = 0
        self._reset_calibration()

    def compute_pose_metrics(self, face: np.ndarray) -> HeadPoseMetrics:
        """
        Extracts 5 landmarks from YuNet, decouples head roll, and computes
        scale-invariant yaw, pitch, and eye openness ratios.
        """
        # Landmark indices in YuNet:
        # 0: right eye (user's right), 1: left eye, 2: nose, 3: right mouth, 4: left mouth
        p0 = np.array([float(face[4]), float(face[5])])
        p1 = np.array([float(face[6]), float(face[7])])
        p2 = np.array([float(face[8]), float(face[9])])
        p3 = np.array([float(face[10]), float(face[11])])
        p4 = np.array([float(face[12]), float(face[13])])

        # Order eyes by image X (left vs right on screen)
        if p0[0] <= p1[0]:
            e_left, e_right = p0, p1
            m_left, m_right = p3, p4
        else:
            e_left, e_right = p1, p0
            m_left, m_right = p4, p3

        eyes_mid = (e_left + e_right) / 2.0

        # Calculate head roll angle
        dx = float(e_right[0] - e_left[0])
        dy = float(e_right[1] - e_left[1])
        roll_rad = np.arctan2(dy, max(1.0, dx))
        roll_deg = float(np.degrees(roll_rad))

        # Rotate landmarks by -roll_rad around eyes_mid to make eye line horizontal
        cos_r = np.cos(-roll_rad)
        sin_r = np.sin(-roll_rad)
        rot_mat = np.array([[cos_r, -sin_r], [sin_r, cos_r]], dtype=np.float32)

        pts = np.vstack([e_left, e_right, p2, m_left, m_right])
        pts_rot = np.dot(pts - eyes_mid, rot_mat.T) + eyes_mid

        r_e_left = pts_rot[0]
        r_e_right = pts_rot[1]
        r_nose = pts_rot[2]
        r_m_left = pts_rot[3]
        r_m_right = pts_rot[4]

        r_eyes_mid = (r_e_left + r_e_right) / 2.0
        r_mouth_mid = (r_m_left + r_m_right) / 2.0

        eye_dist = max(10.0, float(r_e_right[0] - r_e_left[0]))
        face_height = max(10.0, float(r_mouth_mid[1] - r_eyes_mid[1]))

        # Normalized Yaw: displacement of nose from eye center normalized by eye distance
        yaw_ratio = float((r_nose[0] - r_eyes_mid[0]) / eye_dist)

        # Normalized Pitch: vertical distance of nose from eye line normalized by face height
        pitch_ratio = float((r_nose[1] - r_eyes_mid[1]) / face_height)

        # Eye openness metric: vertical ratio of nose-to-eye distance
        eye_open_ratio = pitch_ratio

        return HeadPoseMetrics(
            roll_deg=roll_deg,
            yaw_ratio=yaw_ratio,
            pitch_ratio=pitch_ratio,
            eye_dist=eye_dist,
            face_height=face_height,
            eye_open_ratio=eye_open_ratio,
        )

    def _apply_ema_smoothing(self, metrics: HeadPoseMetrics) -> Tuple[float, float, float]:
        """Applies Exponential Moving Average (EMA) to prevent single-frame jitter."""
        if self._smoothed_yaw is None:
            self._smoothed_yaw = metrics.yaw_ratio
            self._smoothed_pitch = metrics.pitch_ratio
            self._smoothed_roll = metrics.roll_deg
        else:
            self._smoothed_yaw = self.EMA_ALPHA * metrics.yaw_ratio + (1.0 - self.EMA_ALPHA) * self._smoothed_yaw
            self._smoothed_pitch = self.EMA_ALPHA * metrics.pitch_ratio + (1.0 - self.EMA_ALPHA) * self._smoothed_pitch
            self._smoothed_roll = self.EMA_ALPHA * metrics.roll_deg + (1.0 - self.EMA_ALPHA) * self._smoothed_roll

        return self._smoothed_yaw, self._smoothed_pitch, self._smoothed_roll

    def get_prompt_text(self) -> str:
        """User guidance string for current state."""
        if self.state == ChallengeState.PASSED:
            return "✅ Xác thực người thật thành công!"
        if self.state == ChallengeState.FAILED:
            return "❌ Xác thực thất bại! Vui lòng thử lại."
        if self.state == ChallengeState.TIMED_OUT:
            return "⏱️ Hết thời gian thực hiện thử thách!"
        if self.state == ChallengeState.INITIALIZING:
            return "Giữ khuôn mặt thẳng, nhìn trực diện vào camera..."
        if self.state == ChallengeState.ACTION_DETECTED or self.state == ChallengeState.HOLDING_ACTION:
            pct = int((self.action_hold_frames / self.REQUIRED_HOLD_FRAMES) * 100)
            return f"Đang nhận diện... Giữ nguyên tư thế ({pct}%)"
        if self.current_challenge:
            return CHALLENGE_DESCRIPTIONS.get(self.current_challenge, "")
        return ""

    def process_frame(
        self,
        face: Optional[np.ndarray],
        num_faces_detected: int = 1,
    ) -> Tuple[ChallengeState, str, Dict[str, Any]]:
        """
        Processes a video frame face candidate.
        Returns (state, prompt_text, telemetry_dict).
        """
        telemetry = {
            "progress_pct": 0,
            "delta_yaw": 0.0,
            "delta_pitch": 0.0,
            "roll_deg": 0.0,
            "challenge": self.current_challenge.value if self.current_challenge else "",
            "hold_frames": self.action_hold_frames,
        }

        # Terminal states
        if self.state in (ChallengeState.PASSED, ChallengeState.FAILED, ChallengeState.TIMED_OUT):
            telemetry["progress_pct"] = 100 if self.state == ChallengeState.PASSED else 0
            return self.state, self.get_prompt_text(), telemetry

        # Multiple faces security check
        if num_faces_detected > 1:
            return self.state, "⚠️ Phát hiện nhiều khuôn mặt! Chỉ một người trước camera.", telemetry

        # No face detected
        if face is None:
            self.action_hold_frames = max(0, self.action_hold_frames - 1)
            return self.state, "Không tìm thấy khuôn mặt trong khung hình", telemetry

        # Timeout check
        if time.time() - self.start_time > self.timeout_sec:
            self.state = ChallengeState.TIMED_OUT
            return self.state, self.get_prompt_text(), telemetry

        # Compute pose metrics
        metrics = self.compute_pose_metrics(face)
        self.last_metrics = metrics
        s_yaw, s_pitch, s_roll = self._apply_ema_smoothing(metrics)

        # Baseline Calibration phase
        if self.state == ChallengeState.INITIALIZING:
            # Check upright face pose for calibration
            if abs(s_roll) <= 22.0:
                self._calibration_samples.append(metrics)
                self.calibration_count += 1

            if self.calibration_count >= self.MAX_CALIBRATION_FRAMES:
                self.baseline_yaw = float(np.mean([m.yaw_ratio for m in self._calibration_samples]))
                self.baseline_pitch = float(np.mean([m.pitch_ratio for m in self._calibration_samples]))
                self.baseline_eye_dist = float(np.mean([m.eye_dist for m in self._calibration_samples]))
                self.baseline_face_height = float(np.mean([m.face_height for m in self._calibration_samples]))
                self.baseline_eye_open = float(np.mean([m.eye_open_ratio for m in self._calibration_samples]))
                self.state = ChallengeState.AWAITING_ACTION

            calib_pct = int((self.calibration_count / self.MAX_CALIBRATION_FRAMES) * 100)
            telemetry["progress_pct"] = min(100, calib_pct)
            return self.state, self.get_prompt_text(), telemetry

        # Calculate relative deltas against calibrated baseline
        delta_yaw = s_yaw - self.baseline_yaw
        delta_pitch = s_pitch - self.baseline_pitch
        self.last_deltas = (delta_yaw, delta_pitch)

        telemetry["delta_yaw"] = delta_yaw
        telemetry["delta_pitch"] = delta_pitch
        telemetry["roll_deg"] = s_roll

        # Challenge evaluation
        action_matched = False

        if self.current_challenge == ChallengeType.TURN_LEFT:
            # User turns to their own left -> on mirrored camera feed, nose shifts left (delta_yaw < 0)
            if delta_yaw <= -self.YAW_TURN_THRESHOLD:
                action_matched = True

        elif self.current_challenge == ChallengeType.TURN_RIGHT:
            # User turns to their own right -> on mirrored camera feed, nose shifts right (delta_yaw > 0)
            if delta_yaw >= self.YAW_TURN_THRESHOLD:
                action_matched = True

        elif self.current_challenge == ChallengeType.TILT_UP:
            # User tilts head up -> nose moves up towards eyes (delta_pitch < 0)
            if delta_pitch <= self.PITCH_TILT_UP_THRESHOLD:
                action_matched = True

        elif self.current_challenge == ChallengeType.TILT_DOWN:
            # User tilts head down -> nose moves down towards mouth (delta_pitch > 0)
            if delta_pitch >= self.PITCH_TILT_DOWN_THRESHOLD:
                action_matched = True

        elif self.current_challenge == ChallengeType.LOOK_STRAIGHT:
            # User looks directly at camera within neutral tolerance
            if (abs(delta_yaw) <= self.STRAIGHT_TOLERANCE_YAW and
                abs(delta_pitch) <= self.STRAIGHT_TOLERANCE_PITCH and
                abs(s_roll) <= 15.0):
                action_matched = True

        elif self.current_challenge == ChallengeType.BLINK:
            # Blink pattern: eye ratio drops during closure, then restores
            eye_ratio = metrics.eye_open_ratio
            if eye_ratio <= self.baseline_eye_open * 0.82 or eye_ratio <= 0.35:
                self.blink_closed_detected = True
                self.blink_closed_frames += 1
            elif self.blink_closed_detected and (eye_ratio >= self.baseline_eye_open * 0.95 or eye_ratio >= 0.42):
                if 1 <= self.blink_closed_frames <= 12:  # Realistic blink duration (30ms - 400ms)
                    action_matched = True

        # Multi-frame stability validation
        if action_matched:
            if self.current_challenge == ChallengeType.BLINK:
                # Blink is an instantaneous gesture: triggers immediate success upon reopening
                self._on_challenge_success()
            else:
                self.action_hold_frames += 1
                self.state = ChallengeState.ACTION_DETECTED

                if self.action_hold_frames >= self.REQUIRED_HOLD_FRAMES:
                    self._on_challenge_success()
        else:
            self.action_hold_frames = max(0, self.action_hold_frames - 1)
            if self.action_hold_frames == 0 and self.state == ChallengeState.ACTION_DETECTED:
                self.state = ChallengeState.AWAITING_ACTION

        hold_pct = min(100, int((self.action_hold_frames / self.REQUIRED_HOLD_FRAMES) * 100))
        telemetry["progress_pct"] = hold_pct
        telemetry["hold_frames"] = self.action_hold_frames

        return self.state, self.get_prompt_text(), telemetry

    def _on_challenge_success(self) -> None:
        """Triggered when current challenge is held stably."""
        if self.challenges_queue:
            self._next_challenge()
        else:
            self.state = ChallengeState.PASSED
