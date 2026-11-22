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
from auth.liveness import LivenessChallengeEngine, ChallengeState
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
        camera_index: int = 0,
        parent=None,
    ):
        super().__init__(parent)
        self.face_engine = face_engine
        self.anti_spoof_engine = anti_spoof_engine
        self.liveness_engine = liveness_engine
        self.distance_estimator = distance_estimator or FaceDistanceEstimator()
        self.camera_index = camera_index

        self._state_lock = threading.Lock()
        self._paused: bool = False
        self._reset_pending: bool = False

    def pause_ai(self) -> None:
        """Pauses AI verification while keeping webcam preview alive."""
        with self._state_lock:
            self._paused = True

    def resume_auth(self) -> None:
        """Resets Phase 1 Anti-Spoofing & Distance and resumes AI verification without reopening webcam."""
        with self._state_lock:
            self.anti_spoof_engine.reset()
            self.distance_estimator.reset()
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
                self.camera_error.emit("⚠️ Không thể mở Webcam.\nVui lòng sử dụng mã PIN dự phòng.")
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
                        self.camera_error.emit("⚠️ Mất kết nối Webcam.\nVui lòng thử lại hoặc dùng mã PIN.")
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

                annotated = frame.copy()

                # Single-pass YuNet face detection
                detected_faces, num_faces, face = self.face_engine.detect_faces_and_largest(frame)

                if self.isInterruptionRequested():
                    break

                payload: Dict[str, Any] = {"phase": phase, "status": "running"}

                if num_faces > 1 and detected_faces is not None:
                    for f in detected_faces:
                        bx, by, bw, bh = int(f[0]), int(f[1]), int(f[2]), int(f[3])
                        cv2.rectangle(annotated, (bx, by), (bx + bw, by + bh), (0, 0, 255), 2)
                    payload["status"] = "multi_face"
                    self.frame_ready.emit(bgr_to_qimage(annotated), payload)
                    self._pace(t0)
                    continue

                if face is None:
                    payload["status"] = "no_face"
                    self.frame_ready.emit(bgr_to_qimage(annotated), payload)
                    self._pace(t0)
                    continue

                bx, by, bw, bh = int(face[0]), int(face[1]), int(face[2]), int(face[3])
                for i in range(5):
                    lx, ly = int(face[4 + i * 2]), int(face[5 + i * 2])
                    cv2.circle(annotated, (lx, ly), 3, (0, 255, 255), -1)

                # Distance check (valid range: 20.0 - 40.0 cm)
                yaw_delta = self.liveness_engine.last_deltas[0] if phase == "ACTIVE_LIVENESS" else 0.0
                dist_res = self.distance_estimator.estimate(face, frame.shape[1], yaw_delta=yaw_delta)
                payload["distance"] = dist_res

                dist_color = (0, 255, 0) if dist_res.is_valid else (0, 100, 255)
                dist_tag = f"{dist_res.distance_cm:.1f} cm"
                cv2.putText(
                    annotated,
                    dist_tag,
                    (bx, max(22, by - 10)),
                    cv2.FONT_HERSHEY_SIMPLEX,
                    0.65,
                    dist_color,
                    2,
                    cv2.LINE_AA,
                )

                if not dist_res.is_valid:
                    cv2.rectangle(annotated, (bx, by), (bx + bw, by + bh), (0, 100, 255), 2)
                    if phase == "ANTI_SPOOFING":
                        self.anti_spoof_engine.reset()
                    payload["status"] = "distance_invalid"
                    payload["message"] = dist_res.message
                    self.frame_ready.emit(bgr_to_qimage(annotated), payload)
                    self._pace(t0)
                    continue

                # -----------------------------------------------------
                # STAGE 1: PASSIVE ANTI-SPOOFING (MiniFASNetV2)
                # -----------------------------------------------------
                if phase == "ANTI_SPOOFING":
                    as_res = self.anti_spoof_engine.process_frame(frame, face)
                    payload["anti_spoof"] = as_res

                    if as_res.state == AntiSpoofState.FAKE:
                        cv2.rectangle(annotated, (bx, by), (bx + bw, by + bh), (0, 0, 255), 2)
                        payload["status"] = "fake"
                        payload["message"] = as_res.message
                        with self._state_lock:
                            self._paused = True
                        self.frame_ready.emit(bgr_to_qimage(annotated), payload)
                        self._pace(t0)
                        continue

                    elif as_res.state == AntiSpoofState.REAL:
                        cv2.rectangle(annotated, (bx, by), (bx + bw, by + bh), (0, 255, 0), 2)
                        phase = "ACTIVE_LIVENESS"
                        # Reset active liveness timer ONLY when Stage 2 starts
                        self.liveness_engine.reset(num_challenges=1)
                        payload["phase"] = phase
                        payload["status"] = "anti_spoof_passed"
                        payload["prompt"] = self.liveness_engine.get_prompt_text()
                        payload["real_score"] = as_res.real_score
                    else:
                        cv2.rectangle(annotated, (bx, by), (bx + bw, by + bh), (255, 200, 0), 2)
                        payload["status"] = "anti_spoof_progress"

                # -----------------------------------------------------
                # STAGE 2: ACTIVE LIVENESS DETECTION
                # -----------------------------------------------------
                elif phase == "ACTIVE_LIVENESS":
                    frame_count += 1
                    if frame_count % 4 == 0:
                        bg_check = self.anti_spoof_engine.process_frame(frame, face)
                        if bg_check.state == AntiSpoofState.FAKE:
                            cv2.rectangle(annotated, (bx, by), (bx + bw, by + bh), (0, 0, 255), 2)
                            payload["status"] = "fake"
                            payload["message"] = bg_check.message
                            with self._state_lock:
                                self._paused = True
                            self.frame_ready.emit(bgr_to_qimage(annotated), payload)
                            self._pace(t0)
                            continue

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
                        with self._state_lock:
                            self._paused = True
                        self.frame_ready.emit(bgr_to_qimage(annotated), payload)
                        self._pace(t0)
                        continue

                    elif state == ChallengeState.TIMED_OUT:
                        payload["status"] = "timed_out"
                        payload["message"] = "Hết thời gian thực hiện thử thách."
                        with self._state_lock:
                            self._paused = True
                        self.frame_ready.emit(bgr_to_qimage(annotated), payload)
                        self._pace(t0)
                        continue

                    elif state == ChallengeState.FAILED:
                        payload["status"] = "failed"
                        payload["message"] = "Thử thách liveness không đạt yêu cầu."
                        with self._state_lock:
                            self._paused = True
                        self.frame_ready.emit(bgr_to_qimage(annotated), payload)
                        self._pace(t0)
                        continue

                    else:
                        payload["status"] = "liveness_progress"

                self.frame_ready.emit(bgr_to_qimage(annotated), payload)
                self._pace(t0)

        finally:
            if cap is not None and cap.isOpened():
                cap.release()
            _uninit_com_for_thread(com_init)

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
        camera_index: int = 0,
        parent=None,
    ):
        super().__init__(parent)
        self.face_engine = face_engine
        self.anti_spoof_engine = anti_spoof_engine
        self.camera_index = camera_index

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
                annotated = frame.copy()

                _, _, face = self.face_engine.detect_faces_and_largest(frame)
                if self.isInterruptionRequested():
                    break

                is_good_face = False
                status_msg = "Hãy tiến lại gần camera và giữ khuôn mặt thẳng vào giữa khung hình"

                if face is not None:
                    bx, by, bw, bh = int(face[0]), int(face[1]), int(face[2]), int(face[3])
                    score = float(face[14])

                    if bw >= 100 and bh >= 100 and score >= 0.88:
                        is_good_face = True
                        if self.anti_spoof_engine is not None:
                            as_res = self.anti_spoof_engine.process_frame(frame, face)
                            if as_res.state == AntiSpoofState.FAKE:
                                is_good_face = False
                                cv2.rectangle(annotated, (bx, by), (bx + bw, by + bh), (0, 0, 255), 2)
                                status_msg = f"❌ Phát hiện dấu hiệu giả mạo: {as_res.message}"
                            elif as_res.state != AntiSpoofState.REAL:
                                status_msg = f"🛡️ Đang kiểm tra người thật ({as_res.real_score * 100:.0f}%)..."

                        if is_good_face:
                            cv2.rectangle(annotated, (bx, by), (bx + bw, by + bh), (0, 255, 0), 2)
                            status_msg = "✅ Vị trí khuôn mặt rất tốt! Nhấn nút bên dưới để hoàn tất."
                            # Throttle SFace embedding extraction to every 8 frames (~4Hz)
                            frame_count += 1
                            if latest_embedding is None or frame_count % 8 == 0:
                                try:
                                    latest_embedding = self.face_engine.extract_embedding(frame, face)
                                except Exception:
                                    is_good_face = False
                    else:
                        cv2.rectangle(annotated, (bx, by), (bx + bw, by + bh), (0, 165, 255), 2)

                    for i in range(5):
                        lx, ly = int(face[4 + i * 2]), int(face[5 + i * 2])
                        cv2.circle(annotated, (lx, ly), 3, (0, 255, 255), -1)

                payload = {
                    "is_good_face": is_good_face and latest_embedding is not None,
                    "status_msg": status_msg,
                    "embedding": latest_embedding,
                }
                self.frame_ready.emit(bgr_to_qimage(annotated), payload)

                elapsed_ms = (time.perf_counter() - t0) * 1000.0
                if elapsed_ms < 33.0 and not self.isInterruptionRequested():
                    self.msleep(int(33.0 - elapsed_ms))
        finally:
            if cap is not None and cap.isOpened():
                cap.release()
            _uninit_com_for_thread(com_init)
