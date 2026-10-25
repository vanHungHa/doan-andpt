"""
Active Liveness Detection Module.
Evaluates active facial challenges (Blinking, Turning Left/Right, Nodding)
using YuNet 5 facial landmarks and geometric head pose estimation.
"""
from __future__ import annotations

import enum
import time
import random
from typing import Optional, List, Tuple
import numpy as np


class ChallengeType(enum.Enum):
    BLINK = "BLINK"
    TURN_LEFT = "TURN_LEFT"
    TURN_RIGHT = "TURN_RIGHT"
    NOD = "NOD"


class ChallengeState(enum.Enum):
    INITIALIZING = "INITIALIZING"
    AWAITING_ACTION = "AWAITING_ACTION"
    ACTION_DETECTED = "ACTION_DETECTED"
    PASSED = "PASSED"
    FAILED = "FAILED"
    TIMED_OUT = "TIMED_OUT"


CHALLENGE_DESCRIPTIONS = {
    ChallengeType.BLINK: "Vui lòng CHỚP MẮT tự nhiên",
    ChallengeType.TURN_LEFT: "Vui lòng QUAY MẶT SANG TRÁI từ từ",
    ChallengeType.TURN_RIGHT: "Vui lòng QUAY MẶT SANG PHẢI từ từ",
    ChallengeType.NOD: "Vui lòng GẬT ĐẦU XUỐNG nhẹ nhàng",
}


class LivenessChallengeEngine:
    """
    State machine that manages randomized active liveness challenges.
    """
    def __init__(self, challenge_timeout_sec: float = 12.0):
        self.timeout_sec = challenge_timeout_sec
        self.challenges_queue: List[ChallengeType] = []
        self.current_challenge: Optional[ChallengeType] = None
        self.state: ChallengeState = ChallengeState.INITIALIZING
        self.start_time: float = time.time()

        # Calibration & baseline tracking
        self.baseline_yaw: float = 0.0
        self.baseline_pitch: float = 0.0
        self.calibration_frames: int = 0
        self.max_calibration_frames: int = 5

        # Action detection state
        self.action_hold_frames: int = 0
        self.blink_closed_detected: bool = False

    def reset(self, num_challenges: int = 1) -> None:
        """Starts a new challenge session with random challenges."""
        available = [
            ChallengeType.BLINK,
            ChallengeType.TURN_LEFT,
            ChallengeType.TURN_RIGHT,
            ChallengeType.NOD,
        ]
        self.challenges_queue = random.sample(available, min(num_challenges, len(available)))
        self._next_challenge()

    def _next_challenge(self) -> None:
        if not self.challenges_queue:
            self.current_challenge = None
            self.state = ChallengeState.PASSED
            return

        self.current_challenge = self.challenges_queue.pop(0)
        self.state = ChallengeState.INITIALIZING
        self.start_time = time.time()
        self.calibration_frames = 0
        self.baseline_yaw = 0.0
        self.baseline_pitch = 0.0
        self.action_hold_frames = 0
        self.blink_closed_detected = False

    def get_prompt_text(self) -> str:
        if self.state == ChallengeState.PASSED:
            return "Xác thực liveness thành công!"
        if self.state == ChallengeState.FAILED:
            return "Xác thực thất bại! Hãy thử lại."
        if self.state == ChallengeState.TIMED_OUT:
            return "Hết thời gian thực hiện thử thách!"
        if self.current_challenge:
            if self.state == ChallengeState.INITIALIZING:
                return "Giữ khuôn mặt thẳng hướng vào camera..."
            return CHALLENGE_DESCRIPTIONS.get(self.current_challenge, "")
        return ""

    def process_frame(self, face: Optional[np.ndarray]) -> Tuple[ChallengeState, str]:
        """
        Processes a detected face from YuNet.
        Returns (current_state, prompt_message).
        """
        if self.state in (ChallengeState.PASSED, ChallengeState.FAILED, ChallengeState.TIMED_OUT):
            return self.state, self.get_prompt_text()

        if face is None:
            return self.state, "Không phát hiện khuôn mặt trong khung hình!"

        # Check timeout
        if time.time() - self.start_time > self.timeout_sec:
            self.state = ChallengeState.TIMED_OUT
            return self.state, self.get_prompt_text()

        # Extract landmarks: [4..13]
        # Landmarks: Right Eye (4,5), Left Eye (6,7), Nose (8,9), Right Mouth (10,11), Left Mouth (12,13)
        rx, ry = float(face[4]), float(face[5])
        lx, ly = float(face[6]), float(face[7])
        nx, ny = float(face[8]), float(face[9])
        rmx, rmy = float(face[10]), float(face[11])
        lmx, lmy = float(face[12]), float(face[13])

        eye_dist = max(10.0, abs(lx - rx))
        eye_mid_x = (rx + lx) / 2.0
        eye_mid_y = (ry + ly) / 2.0
        mouth_mid_y = (rmy + lmy) / 2.0
        face_height = max(10.0, abs(mouth_mid_y - eye_mid_y))

        # Normalized yaw: nose position relative to eye center
        # On mirrored webcam feed: user turns right -> nose shifts right
        yaw_ratio = (nx - eye_mid_x) / eye_dist
        # Normalized pitch: nose position relative to eyes & mouth
        pitch_ratio = (ny - eye_mid_y) / face_height

        # Initial baseline calibration
        if self.state == ChallengeState.INITIALIZING:
            self.baseline_yaw += yaw_ratio
            self.baseline_pitch += pitch_ratio
            self.calibration_frames += 1

            if self.calibration_frames >= self.max_calibration_frames:
                self.baseline_yaw /= self.calibration_frames
                self.baseline_pitch /= self.calibration_frames
                self.state = ChallengeState.AWAITING_ACTION
            return self.state, self.get_prompt_text()

        # Challenge evaluation
        delta_yaw = yaw_ratio - self.baseline_yaw
        delta_pitch = pitch_ratio - self.baseline_pitch

        if self.current_challenge == ChallengeType.TURN_LEFT:
            # Turning head to user's left (camera view nose shifts right or positive delta)
            if delta_yaw > 0.16:
                self.action_hold_frames += 1
                if self.action_hold_frames >= 2:
                    self._on_challenge_success()
            else:
                self.action_hold_frames = max(0, self.action_hold_frames - 1)

        elif self.current_challenge == ChallengeType.TURN_RIGHT:
            # Turning head to user's right (camera view nose shifts left or negative delta)
            if delta_yaw < -0.16:
                self.action_hold_frames += 1
                if self.action_hold_frames >= 2:
                    self._on_challenge_success()
            else:
                self.action_hold_frames = max(0, self.action_hold_frames - 1)

        elif self.current_challenge == ChallengeType.NOD:
            # Nodding downward
            if delta_pitch > 0.18:
                self.action_hold_frames += 1
                if self.action_hold_frames >= 2:
                    self._on_challenge_success()
            else:
                self.action_hold_frames = max(0, self.action_hold_frames - 1)

        elif self.current_challenge == ChallengeType.BLINK:
            # Eye closure detection:
            # When eyes close, YuNet eye landmarks shift slightly downwards or face confidence drops slightly,
            # or vertical distance between eye and brow/mouth contracts.
            # We measure ratio of eye-to-nose vertical distance:
            eye_nose_dist = abs(ny - eye_mid_y) / face_height
            if eye_nose_dist < 0.38:
                self.blink_closed_detected = True
            elif self.blink_closed_detected and eye_nose_dist >= 0.42:
                # Eyes reopened!
                self._on_challenge_success()

        return self.state, self.get_prompt_text()

    def _on_challenge_success(self) -> None:
        if self.challenges_queue:
            self._next_challenge()
        else:
            self.state = ChallengeState.PASSED
