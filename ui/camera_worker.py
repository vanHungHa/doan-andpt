"""
Background QThread Workers for Webcam Capture and AI Inference Pipeline.
Prevents UI freezes on Windows by keeping VideoCapture, YuNet, MiniFASNetV2,
and SFace processing completely off the Qt main event loop.
"""
from __future__ import annotations

import sys
import time
import ctypes
import threading
import cv2
import numpy as np
from typing import Optional, Dict, Any

from PySide6.QtCore import QThread, Signal
from PySide6.QtGui import QImage

from auth.face_engine import FaceEngine
from auth.anti_spoof import AntiSpoofEngine, AntiSpoofState
from auth.liveness import LivenessChallengeEngine, ChallengeState, StraightGazeChecker
from auth.distance import FaceDistanceEstimator, DistanceStatus


def open_webcam(camera_index: int = 0) -> cv2.VideoCapture:
    """
    Opens webcam with CAP_DSHOW on Windows for fast non-stalling initialization,
    falling back to default backend if needed. Requests 640x480 @ 30fps.
    """
    cap: Optional[cv2.VideoCapture] = None
    if sys.platform.startswith("win"):
        cap = cv2.VideoCapture(camera_index, cv2.CAP_DSHOW)
        if not cap.isOpened():
            cap = cv2.VideoCapture(camera_index)
    else:
        cap = cv2.VideoCapture(camera_index)

    if cap is not None and cap.isOpened():
        cap.set(cv2.CAP_PROP_FRAME_WIDTH, 640)
        cap.set(cv2.CAP_PROP_FRAME_HEIGHT, 480)
        cap.set(cv2.CAP_PROP_FPS, 30)
        cap.set(cv2.CAP_PROP_BUFFERSIZE, 1)

    return cap


def _init_com_for_thread() -> bool:
    if sys.platform.startswith("win"):
        try:
            ctypes.windll.ole32.CoInitializeEx(0, 2)  # COINIT_APARTMENTTHREADED for DirectShow
            return True
        except Exception:
            return False
    return False


def _uninit_com_for_thread(initialized: bool) -> None:
    if initialized and sys.platform.startswith("win"):
        try:
            ctypes.windll.ole32.CoUninitialize()
        except Exception:
            pass


def bgr_to_qimage(frame_bgr: np.ndarray) -> QImage:
    """Converts a BGR numpy array to an owned, thread-safe QImage."""
    rgb = np.ascontiguousarray(cv2.cvtColor(frame_bgr, cv2.COLOR_BGR2RGB))
    h, w = rgb.shape[:2]
    return QImage(rgb.data, w, h, 3 * w, QImage.Format_RGB888).copy()


def _draw_face_landmarks(annotated: np.ndarray, face: np.ndarray) -> None:
    for i in range(5):
        lx, ly = int(face[4 + i * 2]), int(face[5 + i * 2])
        cv2.circle(annotated, (lx, ly), 3, (0, 255, 255), -1)


def _draw_distance_tag(annotated: np.ndarray, bx: int, by: int, dist_res) -> None:
    dist_color = (0, 255, 0) if dist_res.is_valid else (0, 100, 255)
    cv2.putText(
        annotated,
        f"{dist_res.distance_cm:.1f} cm",
        (bx, max(22, by - 10)),
        cv2.FONT_HERSHEY_SIMPLEX,
        0.65,
        dist_color,
        2,
        cv2.LINE_AA,
    )


class _StageTransitionDelay:
    """Non-blocking cooldown tracker so webcam frames keep streaming smoothly between steps."""

    def __init__(self) -> None:
        self.target: Optional[str] = None
        self.until: float = 0.0
        self.payload_data: Dict[str, Any] = {}

    def reset(self) -> None:
        self.target = None
        self.until = 0.0
        self.payload_data = {}

    def start(self, target: str, delay_sec: float, **data: Any) -> bool:
        if delay_sec <= 0.0:
            self.reset()
            return False
        self.target = target
        self.until = time.perf_counter() + delay_sec
        self.payload_data = dict(data)
        return True

    def is_waiting(self, target: Optional[str] = None) -> bool:
        if self.target is None:
            return False
        if target is not None and self.target != target:
            return False
        return time.perf_counter() < self.until

    def is_ready(self, target: str) -> bool:
        return self.target == target and time.perf_counter() >= self.until


class AuthCameraWorker(QThread):
    """
    Background capture + 2-stage liveness inference worker for AuthScreen:
    Stage 1: Passive Anti-Spoofing (MiniFASNetV2)
    Stage 2: Active Liveness Detection (Head movement / Blink)
    """
    frame_ready = Signal(object, dict)  # (QImage, payload)
    camera_error = Signal(str)

    def __init__(
        self,
        face_engine: FaceEngine,
        anti_spoof_engine: AntiSpoofEngine,
        liveness_engine: LivenessChallengeEngine,
        distance_estimator: Optional[FaceDistanceEstimator] = None,
        straight_checker: Optional[StraightGazeChecker] = None,
        camera_index: int = 0,
        parent=None,
        straight_settle_delay_sec: float = 0.45,
        stage_transition_delay_sec: float = 0.65,
    ):
        super().__init__(parent)
        self.face_engine = face_engine
        self.anti_spoof_engine = anti_spoof_engine
        self.liveness_engine = liveness_engine
        self.distance_estimator = distance_estimator or FaceDistanceEstimator()
        self.straight_checker = straight_checker or StraightGazeChecker()
        self.camera_index = camera_index
        self.straight_settle_delay_sec = max(0.0, straight_settle_delay_sec)
        self.stage_transition_delay_sec = max(0.0, stage_transition_delay_sec)

        self._state_lock = threading.Lock()
        self._paused: bool = False
        self._reset_pending: bool = False
        self._gaze_confirmed_once: bool = False
        self._delay = _StageTransitionDelay()

    def pause_ai(self) -> None:
        """Pauses AI verification while keeping webcam preview alive."""
        with self._state_lock:
            self._paused = True

    def resume_auth(self) -> None:
        """Resets Phase 1 Straight Gaze, Anti-Spoofing & Distance and resumes AI verification."""
        with self._state_lock:
            self.anti_spoof_engine.reset()
            self.distance_estimator.reset()
            self.straight_checker.reset()
            self._gaze_confirmed_once = False
            self._delay.reset()
            self._reset_pending = True
            self._paused = False

    def stop(self, wait_forever: bool = False) -> None:
        """Requests clean thread exit and waits safely."""
        self.requestInterruption()
        if self.isRunning():
            if wait_forever:
                self.wait()
            else:
                self.wait(4000)

    def run(self) -> None:
        com_init = _init_com_for_thread()
        cap: Optional[cv2.VideoCapture] = None
        try:
            cap = open_webcam(self.camera_index)
            if cap is None or not cap.isOpened():
                self.camera_error.emit("⚠️ Không thể mở camera.\nVui lòng dùng mật khẩu để mở khóa.")
                return

            phase = "ANTI_SPOOFING"
            frame_count = 0
            read_failures = 0

            while not self.isInterruptionRequested():
                t0 = time.perf_counter()
                ret, frame = cap.read()
                if not ret or frame is None:
                    read_failures += 1
                    if read_failures > 40:
                        self.camera_error.emit("⚠️ Mất kết nối camera.\nVui lòng thử lại hoặc dùng mật khẩu.")
                        break
                    self.msleep(20)
                    continue
                read_failures = 0

                # Mirror feed for natural selfie view
                frame = cv2.flip(frame, 1)

                with self._state_lock:
                    if self._reset_pending:
                        phase = "ANTI_SPOOFING"
                        frame_count = 0
                        self._reset_pending = False
                    paused = self._paused

                if paused:
                    # Keep live preview smooth without closing hardware
                    self.frame_ready.emit(bgr_to_qimage(frame), {"status": "preview_only"})
                    self._pace(t0)
                    continue

                annotated, payload, phase, frame_count, should_pause = self._process_auth_frame(
                    frame, phase, frame_count
                )
                if should_pause:
                    with self._state_lock:
                        self._paused = True
                self.frame_ready.emit(bgr_to_qimage(annotated), payload)
                self._pace(t0)

        finally:
            if cap is not None and cap.isOpened():
                cap.release()
            _uninit_com_for_thread(com_init)

    def _process_auth_frame(
        self,
        frame: np.ndarray,
        phase: str,
        frame_count: int,
    ) -> tuple[np.ndarray, Dict[str, Any], str, int, bool]:
        """Evaluates a single authentication frame through straight-gaze, distance, anti-spoof, and liveness gates."""
        annotated = frame.copy()
        detected_faces, num_faces, face = self.face_engine.detect_faces_and_largest(frame)
        payload: Dict[str, Any] = {"phase": phase, "status": "running"}

        if num_faces > 1 and detected_faces is not None:
            for f in detected_faces:
                bx, by, bw, bh = int(f[0]), int(f[1]), int(f[2]), int(f[3])
                cv2.rectangle(annotated, (bx, by), (bx + bw, by + bh), (0, 0, 255), 2)
            self.straight_checker.reset()
            self._gaze_confirmed_once = False
            self._delay.reset()
            if phase == "ANTI_SPOOFING":
                self.anti_spoof_engine.reset()
            payload["status"] = "multi_face"
            return annotated, payload, phase, frame_count, False

        if face is None:
            self.straight_checker.reset()
            self._gaze_confirmed_once = False
            self._delay.reset()
            if phase == "ANTI_SPOOFING":
                self.anti_spoof_engine.reset()
            payload["status"] = "no_face"
            return annotated, payload, phase, frame_count, False

        bx, by, bw, bh = int(face[0]), int(face[1]), int(face[2]), int(face[3])
        _draw_face_landmarks(annotated, face)

        yaw_delta = self.liveness_engine.last_deltas[0] if phase == "ACTIVE_LIVENESS" else 0.0
        dist_res = self.distance_estimator.estimate(face, frame.shape[1], yaw_delta=yaw_delta)
        payload["distance"] = dist_res
        _draw_distance_tag(annotated, bx, by, dist_res)

        if not dist_res.is_valid:
            cv2.rectangle(annotated, (bx, by), (bx + bw, by + bh), (0, 100, 255), 2)
            self.straight_checker.reset()
            self._gaze_confirmed_once = False
            self._delay.reset()
            if phase == "ANTI_SPOOFING":
                self.anti_spoof_engine.reset()
            payload["status"] = "distance_invalid"
            payload["message"] = dist_res.message
            return annotated, payload, phase, frame_count, False

        # STAGE 1: STRAIGHT-GAZE GATE -> PASSIVE ANTI-SPOOFING (MiniFASNetV2)
        if phase == "ANTI_SPOOFING":
            # Smooth dwell between passing anti-spoof and starting active liveness challenge
            if self._delay.target == "TO_LIVENESS":
                cv2.rectangle(annotated, (bx, by), (bx + bw, by + bh), (0, 255, 0), 2)
                if self._delay.is_waiting("TO_LIVENESS"):
                    payload["status"] = "stage_transition"
                    payload["message"] = "Đã xác nhận hợp lệ — Chuẩn bị thực hiện hành động..."
                    payload["progress_pct"] = 100
                    payload["real_score"] = self._delay.payload_data.get("real_score", 1.0)
                    return annotated, payload, phase, frame_count, False

                real_score = self._delay.payload_data.get("real_score", 1.0)
                self._delay.reset()
                phase = "ACTIVE_LIVENESS"
                self.liveness_engine.reset(num_challenges=1)
                payload["phase"] = phase
                payload["status"] = "anti_spoof_passed"
                payload["prompt"] = self.liveness_engine.get_prompt_text()
                payload["real_score"] = real_score
                return annotated, payload, phase, frame_count, False

            gaze_res = self.straight_checker.evaluate(face)
            payload["gaze"] = gaze_res
            if not gaze_res.is_confirmed:
                cv2.rectangle(annotated, (bx, by), (bx + bw, by + bh), (0, 165, 255), 2)
                self._gaze_confirmed_once = False
                if self._delay.target == "TO_ANTISPOOF":
                    self._delay.reset()
                self.anti_spoof_engine.reset()
                payload["status"] = "not_straight"
                payload["message"] = gaze_res.message
                return annotated, payload, phase, frame_count, False

            if not self._gaze_confirmed_once:
                self._gaze_confirmed_once = True
                self._delay.start("TO_ANTISPOOF", self.straight_settle_delay_sec)

            if self._delay.is_waiting("TO_ANTISPOOF"):
                cv2.rectangle(annotated, (bx, by), (bx + bw, by + bh), (0, 255, 0), 2)
                payload["status"] = "straight_confirmed"
                payload["message"] = "Đã nhìn thẳng vào camera — Đang chuẩn bị kiểm tra..."
                payload["progress_pct"] = 100
                return annotated, payload, phase, frame_count, False
            elif self._delay.is_ready("TO_ANTISPOOF"):
                self._delay.reset()

            as_res = self.anti_spoof_engine.process_frame(frame, face)
            payload["anti_spoof"] = as_res

            if as_res.state == AntiSpoofState.FAKE:
                cv2.rectangle(annotated, (bx, by), (bx + bw, by + bh), (0, 0, 255), 2)
                payload["status"] = "fake"
                payload["message"] = as_res.message
                return annotated, payload, phase, frame_count, True

            elif as_res.state == AntiSpoofState.REAL:
                cv2.rectangle(annotated, (bx, by), (bx + bw, by + bh), (0, 255, 0), 2)
                if self._delay.start("TO_LIVENESS", self.stage_transition_delay_sec, real_score=as_res.real_score):
                    payload["status"] = "stage_transition"
                    payload["message"] = "Đã xác nhận hợp lệ — Chuẩn bị thực hiện hành động..."
                    payload["progress_pct"] = 100
                    payload["real_score"] = as_res.real_score
                else:
                    phase = "ACTIVE_LIVENESS"
                    self.liveness_engine.reset(num_challenges=1)
                    payload["phase"] = phase
                    payload["status"] = "anti_spoof_passed"
                    payload["prompt"] = self.liveness_engine.get_prompt_text()
                    payload["real_score"] = as_res.real_score
            else:
                cv2.rectangle(annotated, (bx, by), (bx + bw, by + bh), (255, 200, 0), 2)
                payload["status"] = "anti_spoof_progress"

        # STAGE 2: ACTIVE LIVENESS DETECTION
        elif phase == "ACTIVE_LIVENESS":
            frame_count += 1
            if frame_count % 4 == 0:
                # Only run frontal passive anti-spoof check when face is still near-frontal;
                # active tilt/turn poses intentionally shift crops onto ceiling/neck.
                pose = LivenessChallengeEngine.compute_pose_metrics(face)
                if (
                    abs(pose.yaw_ratio) <= StraightGazeChecker.MAX_YAW_ABS
                    and StraightGazeChecker.MIN_PITCH_RATIO <= pose.pitch_ratio <= StraightGazeChecker.MAX_PITCH_RATIO
                ):
                    bg_check = self.anti_spoof_engine.process_frame(frame, face)
                    if bg_check.state == AntiSpoofState.FAKE:
                        cv2.rectangle(annotated, (bx, by), (bx + bw, by + bh), (0, 0, 255), 2)
                        payload["status"] = "fake"
                        payload["message"] = bg_check.message
                        return annotated, payload, phase, frame_count, True

            state, prompt, telemetry = self.liveness_engine.process_frame(
                face, num_faces_detected=num_faces, frame=frame
            )
            payload["liveness_state"] = state
            payload["prompt"] = prompt
            payload["telemetry"] = telemetry

            if state in (ChallengeState.ACTION_DETECTED, ChallengeState.HOLDING_ACTION, ChallengeState.PASSED):
                box_color = (0, 255, 0)
            else:
                box_color = (255, 200, 0)
            cv2.rectangle(annotated, (bx, by), (bx + bw, by + bh), box_color, 2)

            if state == ChallengeState.PASSED:
                payload["status"] = "liveness_passed"
                payload["frame"] = frame.copy()
                payload["face"] = face.copy()
                return annotated, payload, phase, frame_count, True

            elif state == ChallengeState.TIMED_OUT:
                payload["status"] = "timed_out"
                payload["message"] = "Hết thời gian thực hiện thử thách."
                return annotated, payload, phase, frame_count, True

            elif state == ChallengeState.FAILED:
                payload["status"] = "failed"
                payload["message"] = "Không đạt yêu cầu. Vui lòng thử lại."
                return annotated, payload, phase, frame_count, True

            else:
                payload["status"] = "liveness_progress"

        return annotated, payload, phase, frame_count, False

    def _pace(self, start_t: float) -> None:
        elapsed_ms = (time.perf_counter() - start_t) * 1000.0
        if elapsed_ms < 30.0 and not self.isInterruptionRequested():
            self.msleep(int(30.0 - elapsed_ms))


class RegisterCameraWorker(QThread):
    """
    Background capture + face validation worker for RegisterScreen.
    Throttles SFace embedding extraction to avoid saturating CPU.
    """
    frame_ready = Signal(object, dict)
    camera_error = Signal(str)

    def __init__(
        self,
        face_engine: FaceEngine,
        anti_spoof_engine: Optional[AntiSpoofEngine] = None,
        distance_estimator: Optional[FaceDistanceEstimator] = None,
        straight_checker: Optional[StraightGazeChecker] = None,
        camera_index: int = 0,
        parent=None,
        straight_settle_delay_sec: float = 0.45,
        ready_delay_sec: float = 0.45,
    ):
        super().__init__(parent)
        self.face_engine = face_engine
        self.anti_spoof_engine = anti_spoof_engine
        self.distance_estimator = distance_estimator or FaceDistanceEstimator()
        self.straight_checker = straight_checker or StraightGazeChecker()
        self.camera_index = camera_index
        self.straight_settle_delay_sec = max(0.0, straight_settle_delay_sec)
        self.ready_delay_sec = max(0.0, ready_delay_sec)
        self._gaze_confirmed_once: bool = False
        self._ready_confirmed_once: bool = False
        self._delay = _StageTransitionDelay()

    def stop(self, wait_forever: bool = False) -> None:
        self.requestInterruption()
        if self.isRunning():
            if wait_forever:
                self.wait()
            else:
                self.wait(4000)

    def run(self) -> None:
        com_init = _init_com_for_thread()
        cap: Optional[cv2.VideoCapture] = None
        try:
            cap = open_webcam(self.camera_index)
            if cap is None or not cap.isOpened():
                self.camera_error.emit("⚠️ Không thể mở Webcam để đăng ký khuôn mặt.")
                return

            frame_count = 0
            latest_embedding: Optional[np.ndarray] = None

            while not self.isInterruptionRequested():
                t0 = time.perf_counter()
                ret, frame = cap.read()
                if not ret or frame is None:
                    self.msleep(20)
                    continue

                frame = cv2.flip(frame, 1)
                annotated, payload, frame_count, latest_embedding = self._process_register_frame(
                    frame, frame_count, latest_embedding
                )
                if self.isInterruptionRequested():
                    break
                self.frame_ready.emit(bgr_to_qimage(annotated), payload)

                elapsed_ms = (time.perf_counter() - t0) * 1000.0
                if elapsed_ms < 33.0 and not self.isInterruptionRequested():
                    self.msleep(int(33.0 - elapsed_ms))
        finally:
            if cap is not None and cap.isOpened():
                cap.release()
            _uninit_com_for_thread(com_init)

    def _reset_register_gates(self) -> None:
        self.straight_checker.reset()
        self._gaze_confirmed_once = False
        self._ready_confirmed_once = False
        self._delay.reset()
        if self.anti_spoof_engine is not None:
            self.anti_spoof_engine.reset()

    def _process_register_frame(
        self,
        frame: np.ndarray,
        frame_count: int,
        latest_embedding: Optional[np.ndarray],
    ) -> tuple[np.ndarray, Dict[str, Any], int, Optional[np.ndarray]]:
        """
        Validates a face enrollment frame: single face, distance >= 25 cm,
        straight-on camera gaze, anti-spoofing REAL, then extracts SFace embedding,
        with smooth non-blocking transitions between stages.
        """
        annotated = frame.copy()
        detected_faces, num_faces, face = self.face_engine.detect_faces_and_largest(frame)

        is_good_face = False
        status_msg = "Nhìn thẳng vào giữa khung hình"

        if num_faces > 1 and detected_faces is not None:
            for f in detected_faces:
                bx, by, bw, bh = int(f[0]), int(f[1]), int(f[2]), int(f[3])
                cv2.rectangle(annotated, (bx, by), (bx + bw, by + bh), (0, 0, 255), 2)
            self._reset_register_gates()
            latest_embedding = None
            status_msg = "Chỉ cho phép 1 khuôn mặt trước camera"

        elif face is None:
            self._reset_register_gates()
            latest_embedding = None

        else:
            bx, by, bw, bh = int(face[0]), int(face[1]), int(face[2]), int(face[3])
            score = float(face[14])
            _draw_face_landmarks(annotated, face)

            dist_res = self.distance_estimator.estimate(face, frame.shape[1])
            _draw_distance_tag(annotated, bx, by, dist_res)

            if not dist_res.is_valid:
                cv2.rectangle(annotated, (bx, by), (bx + bw, by + bh), (0, 100, 255), 2)
                self._reset_register_gates()
                latest_embedding = None
                status_msg = dist_res.message

            elif bw < 100 or bh < 100 or score < 0.88:
                cv2.rectangle(annotated, (bx, by), (bx + bw, by + bh), (0, 165, 255), 2)
                self._reset_register_gates()
                latest_embedding = None
                status_msg = "Giữ khuôn mặt rõ và gần khung hình hơn"

            else:
                gaze_res = self.straight_checker.evaluate(face)
                if not gaze_res.is_confirmed:
                    cv2.rectangle(annotated, (bx, by), (bx + bw, by + bh), (0, 165, 255), 2)
                    self._gaze_confirmed_once = False
                    self._ready_confirmed_once = False
                    self._delay.reset()
                    if self.anti_spoof_engine is not None:
                        self.anti_spoof_engine.reset()
                    latest_embedding = None
                    status_msg = gaze_res.message

                else:
                    if not self._gaze_confirmed_once:
                        self._gaze_confirmed_once = True
                        self._delay.start("TO_ANTISPOOF", self.straight_settle_delay_sec)

                    if self._delay.is_waiting("TO_ANTISPOOF"):
                        cv2.rectangle(annotated, (bx, by), (bx + bw, by + bh), (0, 255, 0), 2)
                        status_msg = "Đã nhìn thẳng — Đang chuẩn bị kiểm tra..."
                    else:
                        if self._delay.is_ready("TO_ANTISPOOF"):
                            self._delay.reset()

                        spoof_passed = True
                        if self.anti_spoof_engine is not None:
                            as_res = self.anti_spoof_engine.process_frame(frame, face)
                            if as_res.state == AntiSpoofState.FAKE:
                                spoof_passed = False
                                self._ready_confirmed_once = False
                                self._delay.reset()
                                latest_embedding = None
                                cv2.rectangle(annotated, (bx, by), (bx + bw, by + bh), (0, 0, 255), 2)
                                status_msg = f"❌ {as_res.message}"
                            elif as_res.state != AntiSpoofState.REAL:
                                spoof_passed = False
                                self._ready_confirmed_once = False
                                cv2.rectangle(annotated, (bx, by), (bx + bw, by + bh), (255, 200, 0), 2)
                                status_msg = "Đang kiểm tra..."

                        if spoof_passed:
                            if not self._ready_confirmed_once:
                                self._ready_confirmed_once = True
                                self._delay.start("TO_READY", self.ready_delay_sec)

                            if self._delay.is_waiting("TO_READY"):
                                cv2.rectangle(annotated, (bx, by), (bx + bw, by + bh), (0, 255, 0), 2)
                                status_msg = "Đã xác nhận hợp lệ — Đang lấy mẫu khuôn mặt..."
                            else:
                                if self._delay.is_ready("TO_READY"):
                                    self._delay.reset()
                                is_good_face = True
                                cv2.rectangle(annotated, (bx, by), (bx + bw, by + bh), (0, 255, 0), 2)
                                status_msg = "✅ Hợp lệ! Nhấn nút bên dưới để hoàn tất."
                                frame_count += 1
                                if latest_embedding is None or frame_count % 8 == 0:
                                    try:
                                        latest_embedding = self.face_engine.extract_embedding(frame, face)
                                    except Exception:
                                        is_good_face = False

        payload = {
            "is_good_face": is_good_face and latest_embedding is not None,
            "status_msg": status_msg,
            "embedding": latest_embedding,
        }
        return annotated, payload, frame_count, latest_embedding
