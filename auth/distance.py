"""
Camera-to-Face Distance Estimation Module.
Estimates real-world distance (cm) using the pinhole camera model and
average human inter-pupillary distance (IPD = 6.3 cm) from YuNet eye landmarks.
Enforces minimum distance >= 25.0 cm (no maximum distance limit by default).
"""
from __future__ import annotations

import enum
import math
import threading
from dataclasses import dataclass
from typing import Optional
import numpy as np


class DistanceStatus(enum.Enum):
    VALID = "VALID"          # >= 25.0 cm (and <= max_cm if configured)
    TOO_CLOSE = "TOO_CLOSE"  # < 25.0 cm
    TOO_FAR = "TOO_FAR"      # > max_cm (if max_cm is configured)
    UNKNOWN = "UNKNOWN"      # No face / invalid eye distance


@dataclass
class DistanceResult:
    distance_cm: float
    raw_distance_cm: float
    status: DistanceStatus
    is_valid: bool
    message: str


class FaceDistanceEstimator:
    """
    Estimates distance from webcam to face using inter-ocular pixel span:
        D = (IPD_cm * focal_px) / eye_dist_px
    where focal_px scales proportionally to frame_width (default ratio 0.8125,
    corresponding to ~63-66 deg horizontal FOV standard laptop webcams).
    """
    MIN_DISTANCE_CM = 25.0
    MAX_DISTANCE_CM: Optional[float] = None
    AVERAGE_IPD_CM = 6.3
    DEFAULT_FOCAL_RATIO = 0.8125  # ~520 px at 640 px frame width

    def __init__(
        self,
        min_cm: float = MIN_DISTANCE_CM,
        max_cm: Optional[float] = MAX_DISTANCE_CM,
        ipd_cm: float = AVERAGE_IPD_CM,
        focal_ratio: float = DEFAULT_FOCAL_RATIO,
        ema_alpha: float = 0.35,
    ):
        self.min_cm = min_cm
        self.max_cm = max_cm
        self.ipd_cm = ipd_cm
        self.focal_ratio = focal_ratio
        self.ema_alpha = ema_alpha

        self._smoothed_cm: Optional[float] = None
        self._lock = threading.Lock()

    def reset(self) -> None:
        with self._lock:
            self._smoothed_cm = None

    def estimate(
        self,
        face: Optional[np.ndarray],
        frame_width: int,
        yaw_delta: float = 0.0,
    ) -> DistanceResult:
        """
        Estimates camera-to-face distance in centimeters.
        Args:
            face: YuNet face detection array (indices 4..7 are eye centers)
            frame_width: Width of the webcam frame in pixels
            yaw_delta: Relative yaw ratio during head turn to gently compensate foreshortening
        """
        with self._lock:
            if face is None or frame_width <= 0:
                return DistanceResult(
                    distance_cm=0.0,
                    raw_distance_cm=0.0,
                    status=DistanceStatus.UNKNOWN,
                    is_valid=False,
                    message="Không tìm thấy khuôn mặt để đo khoảng cách",
                )

            p0_x, p0_y = float(face[4]), float(face[5])
            p1_x, p1_y = float(face[6]), float(face[7])
            eye_dist_px = math.hypot(p1_x - p0_x, p1_y - p0_y)

            if eye_dist_px < 5.0:
                return DistanceResult(
                    distance_cm=0.0,
                    raw_distance_cm=0.0,
                    status=DistanceStatus.UNKNOWN,
                    is_valid=False,
                    message="Không xác định được khoảng cách mắt",
                )

            # Gentle yaw foreshortening compensation so a user at ~38 cm doesn't spike
            # above 40 cm purely from turning their head during Active Liveness.
            yaw_comp = max(0.88, 1.0 - 0.35 * min(0.30, abs(yaw_delta)))
            effective_eye_px = eye_dist_px / yaw_comp

            focal_px = self.focal_ratio * float(frame_width)
            raw_cm = (self.ipd_cm * focal_px) / effective_eye_px

            if self._smoothed_cm is None:
                self._smoothed_cm = raw_cm
            else:
                self._smoothed_cm = (
                    self.ema_alpha * raw_cm + (1.0 - self.ema_alpha) * self._smoothed_cm
                )

            dist_cm = self._smoothed_cm

            if dist_cm < self.min_cm:
                range_hint = (
                    f"{self.min_cm:.0f}-{self.max_cm:.0f} cm"
                    if self.max_cm is not None
                    else f"tối thiểu {self.min_cm:.0f} cm"
                )
                return DistanceResult(
                    distance_cm=dist_cm,
                    raw_distance_cm=raw_cm,
                    status=DistanceStatus.TOO_CLOSE,
                    is_valid=False,
                    message=f"Quá gần camera ({dist_cm:.1f} cm). Vui lòng lùi lại ({range_hint})",
                )

            if self.max_cm is not None and dist_cm > self.max_cm:
                return DistanceResult(
                    distance_cm=dist_cm,
                    raw_distance_cm=raw_cm,
                    status=DistanceStatus.TOO_FAR,
                    is_valid=False,
                    message=f"Quá xa camera ({dist_cm:.1f} cm). Vui lòng tiến lại gần ({self.min_cm:.0f}-{self.max_cm:.0f} cm)",
                )

            return DistanceResult(
                distance_cm=dist_cm,
                raw_distance_cm=raw_cm,
                status=DistanceStatus.VALID,
                is_valid=True,
                message=f"Khoảng cách hợp lệ: {dist_cm:.1f} cm",
            )
