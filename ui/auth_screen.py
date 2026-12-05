"""
Facial Authentication Screen with Webcam Live Feed,
Active Liveness Challenge Guidance, and Fallback Password Login.
"""
from __future__ import annotations

import time
import cv2
import numpy as np
from typing import Optional, Callable

from PySide6.QtWidgets import (
    QApplication,
    QWidget,
    QVBoxLayout,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QLineEdit,
    QStackedWidget,
    QFrame,
    QProgressBar,
    QMessageBox,
)
from PySide6.QtCore import Qt, QTimer, Signal
from PySide6.QtGui import QImage, QPixmap, QPainter, QColor, QPen

import enum
from auth.face_engine import FaceEngine
from auth.liveness import LivenessChallengeEngine, ChallengeState, ChallengeType
from auth.anti_spoof import AntiSpoofEngine, AntiSpoofState, AntiSpoofResult
from auth.distance import FaceDistanceEstimator
from auth.session import SessionManager
from crypto.key_manager import KeyManager
from database.repositories import BiometricRepository
from ui.camera_worker import AuthCameraWorker
from ui.register_screen import _create_password_input_row


class AuthPhase(enum.Enum):
    ANTI_SPOOFING = "ANTI_SPOOFING"      # Phase 1: MiniFASNetV2 passive liveness
    ACTIVE_LIVENESS = "ACTIVE_LIVENESS"  # Phase 2: Head pose motion challenges
    VERIFYING = "VERIFYING"              # Phase 3: SFace matching


class AuthScreen(QWidget):
    """
    Biometric login widget with real-time video pipeline.
    """
    login_success = Signal(str)  # Emits authenticated username

    def __init__(
        self,
        face_engine: FaceEngine,
        key_manager: KeyManager,
        session_manager: SessionManager,
        bio_repo: BiometricRepository,
        parent: Optional[QWidget] = None,
        anti_spoof_engine: Optional[AntiSpoofEngine] = None,
    ):
        super().__init__(parent)
        self.face_engine = face_engine
        self.key_manager = key_manager
        self.session_manager = session_manager
        self.bio_repo = bio_repo
        self.anti_spoof_engine = anti_spoof_engine or AntiSpoofEngine()
        self.distance_estimator = FaceDistanceEstimator()

        self.auth_phase: AuthPhase = AuthPhase.ANTI_SPOOFING
        self._frame_count: int = 0
        self._restart_token: int = 0

        self.liveness_engine = LivenessChallengeEngine(challenge_timeout_sec=5.0)
        self.cap: Optional[cv2.VideoCapture] = None
        self.camera_timer = QTimer(self)
        self._camera_worker: Optional[AuthCameraWorker] = None
        self._retiring_workers: list = []

        self.lockout_timer = QTimer(self)
        self.lockout_timer.timeout.connect(self._check_lockout_tick)

        self._init_ui()

    def _init_ui(self) -> None:
        main_layout = QVBoxLayout(self)
        main_layout.setAlignment(Qt.AlignCenter)
        main_layout.setContentsMargins(40, 30, 40, 30)

        # Container Card
        card = QFrame()
        card.setObjectName("authCard")
        card.setFixedSize(560, 680)
        card_layout = QVBoxLayout(card)
        card_layout.setContentsMargins(30, 25, 30, 25)
        card_layout.setSpacing(14)

        # Header Title
        title = QLabel("MỞ KHÓA KHO DỮ LIỆU RIÊNG TƯ")
        title.setObjectName("headerTitle")
        title.setAlignment(Qt.AlignCenter)
        card_layout.addWidget(title)

        subtitle = QLabel("Xác thực khuôn mặt với kiểm tra người dùng thật (Liveness)")
        subtitle.setStyleSheet("color: #94A3B8; font-size: 12px;")
        subtitle.setAlignment(Qt.AlignCenter)
        card_layout.addWidget(subtitle)

        # Stack: 0 = Face Auth, 1 = PIN Auth
        self.stack = QStackedWidget()

        # Page 0: Webcam View & Challenge
        face_page = QWidget()
        face_layout = QVBoxLayout(face_page)
        face_layout.setContentsMargins(0, 0, 0, 0)
        face_layout.setSpacing(10)

        self.video_label = QLabel()
        self.video_label.setObjectName("webcamView")
        self.video_label.setFixedSize(500, 375)
        self.video_label.setAlignment(Qt.AlignCenter)
        self.video_label.setText("Đang khởi động Camera...")
        face_layout.addWidget(self.video_label, alignment=Qt.AlignCenter)

        # Challenge Instruction Banner
        self.challenge_banner = QLabel("Khởi động nhận diện...")
        self.challenge_banner.setStyleSheet(
            "background-color: #1E293B; color: #38BDF8; font-weight: bold; font-size: 14px; "
            "padding: 10px; border-radius: 8px; border: 1px solid #334155;"
        )
        self.challenge_banner.setAlignment(Qt.AlignCenter)
        face_layout.addWidget(self.challenge_banner)

        # Status & Progress
        self.status_label = QLabel("Hướng khuôn mặt vào giữa khung hình")
        self.status_label.setStyleSheet("color: #94A3B8; font-size: 12px;")
        self.status_label.setAlignment(Qt.AlignCenter)
        face_layout.addWidget(self.status_label)

        self.progress_bar = QProgressBar()
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(0)
        self.progress_bar.setTextVisible(False)
        self.progress_bar.setFixedHeight(4)
        self.progress_bar.setStyleSheet(
            "QProgressBar { background-color: #1E293B; border: none; border-radius: 2px; } "
            "QProgressBar::chunk { background-color: #38BDF8; border-radius: 2px; }"
        )
        face_layout.addWidget(self.progress_bar)

        btn_row = QHBoxLayout()
        self.retry_btn = QPushButton("Thử lại Liveness")
        self.retry_btn.clicked.connect(self._restart_liveness)
        btn_row.addWidget(self.retry_btn)

        self.switch_to_password_btn = QPushButton("Dùng mật khẩu dự phòng")
        self.switch_to_password_btn.clicked.connect(lambda: self._switch_to_page(1))
        btn_row.addWidget(self.switch_to_password_btn)
        face_layout.addLayout(btn_row)

        self.stack.addWidget(face_page)

        # Page 1: Fallback Password
        pwd_page = QWidget()
        pwd_layout = QVBoxLayout(pwd_page)
        pwd_layout.setAlignment(Qt.AlignCenter)
        pwd_layout.setSpacing(16)

        pwd_icon = QLabel("🔐")
        pwd_icon.setStyleSheet("font-size: 48px;")
        pwd_icon.setAlignment(Qt.AlignCenter)
        pwd_layout.addWidget(pwd_icon)

        pwd_desc = QLabel("Nhập mật khẩu dự phòng đã thiết lập cho kho dữ liệu:")
        pwd_desc.setStyleSheet("color: #94A3B8; font-size: 13px;")
        pwd_desc.setAlignment(Qt.AlignCenter)
        pwd_layout.addWidget(pwd_desc)

        self.password_input, self.password_toggle_btn, pwd_input_row = _create_password_input_row(
            "Nhập mật khẩu dự phòng...",
            "Hiện / Ẩn mật khẩu",
        )
        self.password_input.returnPressed.connect(self._handle_password_submit)
        pwd_layout.addLayout(pwd_input_row)

        self.password_status = QLabel("")
        self.password_status.setStyleSheet("color: #EF4444; font-size: 12px;")
        self.password_status.setAlignment(Qt.AlignCenter)
        pwd_layout.addWidget(self.password_status)

        pwd_btn_row = QHBoxLayout()
        self.submit_password_btn = QPushButton("Mở khóa bằng mật khẩu")
        self.submit_password_btn.setObjectName("primaryBtn")
        self.submit_password_btn.clicked.connect(self._handle_password_submit)
        pwd_btn_row.addWidget(self.submit_password_btn)

        self.back_to_face_btn = QPushButton("Quay lại quét khuôn mặt")
        self.back_to_face_btn.clicked.connect(lambda: self._switch_to_page(0))
        pwd_btn_row.addWidget(self.back_to_face_btn)
        pwd_layout.addLayout(pwd_btn_row)

        self.stack.addWidget(pwd_page)
        card_layout.addWidget(self.stack)

        main_layout.addWidget(card, alignment=Qt.AlignCenter)

    def start_camera(self) -> None:
        """Starts background webcam capture & anti-spoofing/liveness worker."""
        is_locked, remaining = self.session_manager.is_locked_out()
        if is_locked:
            self._apply_lockout_ui(remaining)
            return

        self.stop_camera()
        self._reset_ui_for_auth()
        self.video_label.setText("Đang kết nối Camera...")

        worker = AuthCameraWorker(
            self.face_engine,
            self.anti_spoof_engine,
            self.liveness_engine,
            distance_estimator=self.distance_estimator,
            camera_index=0,
            parent=None,
        )
        worker.frame_ready.connect(self._on_worker_frame)
        worker.camera_error.connect(self._on_worker_error)
        self._camera_worker = worker
        worker.start()

    def _retire_worker(self, worker) -> None:
        if worker in self._retiring_workers:
            self._retiring_workers.remove(worker)
        worker.deleteLater()

    def stop_camera(self, wait_forever: bool = False) -> None:
        """Stops background camera worker and releases hardware safely without destroying running QThread."""
        self._restart_token += 1
        self.camera_timer.stop()
        if self._camera_worker is not None:
            worker = self._camera_worker
            self._camera_worker = None
            try:
                worker.frame_ready.disconnect(self._on_worker_frame)
                worker.camera_error.disconnect(self._on_worker_error)
            except Exception:
                pass
            worker.stop(wait_forever=wait_forever)
            if worker.isRunning():
                self._retiring_workers.append(worker)
                worker.finished.connect(lambda w=worker: self._retire_worker(w))
            else:
                worker.deleteLater()

        if wait_forever:
            for retiring in list(self._retiring_workers):
                retiring.stop(wait_forever=True)
                if not retiring.isRunning():
                    self._retire_worker(retiring)

        if self.cap is not None and self.cap.isOpened():
            self.cap.release()
            self.cap = None

    def closeEvent(self, event) -> None:
        self.stop_camera(wait_forever=True)
        super().closeEvent(event)

    def _reset_ui_for_auth(self) -> None:
        """Resets UI state for Phase 1 Anti-Spoofing."""
        self.auth_phase = AuthPhase.ANTI_SPOOFING
        self.anti_spoof_engine.reset()
        self.liveness_engine.reset(num_challenges=1)
        self._frame_count = 0
        self.challenge_banner.setText("🛡️ KIỂM TRA NGƯỜI THẬT: Vui lòng nhìn thẳng vào camera...")
        self.challenge_banner.setStyleSheet(
            "background-color: #1E293B; color: #38BDF8; font-weight: bold; font-size: 14px; "
            "padding: 10px; border-radius: 8px; border: 1px solid #334155;"
        )
        self.status_label.setText("Đang phân tích cấu trúc da và hình ảnh chống giả mạo...")
        self.progress_bar.setValue(0)

    def _restart_liveness(self) -> None:
        """Restarts authentication flow smoothly without closing/reopening camera hardware."""
        if self.stack.currentIndex() != 0:
            return
        is_locked, _ = self.session_manager.is_locked_out()
        if is_locked:
            return

        if self._camera_worker is not None and self._camera_worker.isRunning():
            self._reset_ui_for_auth()
            self._camera_worker.resume_auth()
        else:
            self.start_camera()

    def _delayed_restart(self, token: int) -> None:
        if token == self._restart_token:
            self._restart_liveness()

    def reset_state(self) -> None:
        """Reset auth screen state, switch to face page, clear inputs."""
        self.password_input.clear()
        self.password_status.setText("")
        self._switch_to_page(0)

    def _switch_to_page(self, index: int) -> None:
        self.stack.setCurrentIndex(index)
        is_locked, remaining = self.session_manager.is_locked_out()
        if index == 0:
            if not is_locked:
                self.start_camera()
            else:
                self.status_label.setText(f"Đăng nhập sai quá nhiều lần. Vui lòng chờ {remaining}s...")
        else:
            self.stop_camera()
            self.password_input.clear()
            if is_locked:
                self.password_status.setText(f"Đăng nhập sai quá nhiều lần. Vui lòng chờ {remaining}s...")
                self.password_input.setEnabled(False)
                self.submit_password_btn.setEnabled(False)
            else:
                self.password_status.setText("")
                self.password_input.setEnabled(True)
                self.submit_password_btn.setEnabled(True)
                self.password_input.setFocus()

    def _on_worker_error(self, message: str) -> None:
        self.stop_camera()
        self.video_label.setText(message)
        self.challenge_banner.setText("Lỗi Webcam")

    def _on_worker_frame(self, qimg: QImage, payload: dict) -> None:
        """Handles rendered frame and AI inference telemetry from background worker."""
        self.video_label.setPixmap(QPixmap.fromImage(qimg).scaled(
            self.video_label.size(), Qt.KeepAspectRatio, Qt.FastTransformation
        ))

        status = payload.get("status", "")

        if status == "preview_only":
            return

        if status == "multi_face":
            self.challenge_banner.setText("⚠️ Phát hiện nhiều khuôn mặt! Chỉ một người trước camera.")
            self.challenge_banner.setStyleSheet(
                "background-color: #450A0A; color: #F87171; font-weight: bold; font-size: 14px; "
                "padding: 10px; border-radius: 8px; border: 1px solid #B91C1C;"
            )
            return

        if status == "no_face":
            self.challenge_banner.setText("Không tìm thấy khuôn mặt trong khung hình")
            self.status_label.setText("Hướng khuôn mặt vào giữa khung hình (cách camera tối thiểu 25 cm)")
            return

        if status == "distance_invalid":
            msg = payload.get("message", "Khoảng cách không hợp lệ (yêu cầu tối thiểu 25 cm)")
            self.progress_bar.setValue(0)
            self.challenge_banner.setText("📏 ĐIỀU CHỈNH KHOẢNG CÁCH (>= 25 cm)")
            self.challenge_banner.setStyleSheet(
                "background-color: #78350F; color: #FCD34D; font-weight: bold; font-size: 14px; "
                "padding: 10px; border-radius: 8px; border: 1px solid #D97706;"
            )
            self.status_label.setText(f"⚠️ {msg}")
            return

        dist_res = payload.get("distance")
        dist_info = f" | Khoảng cách: {dist_res.distance_cm:.1f} cm" if dist_res else ""

        if status == "anti_spoof_progress":
            as_res = payload.get("anti_spoof")
            if as_res:
                self.progress_bar.setValue(as_res.progress_pct)
                self.challenge_banner.setText(f"🛡️ {as_res.message}")
                self.challenge_banner.setStyleSheet(
                    "background-color: #1E293B; color: #38BDF8; font-weight: bold; font-size: 14px; "
                    "padding: 10px; border-radius: 8px; border: 1px solid #334155;"
                )
                self.status_label.setText(
                    f"Phân tích quang phổ da: {as_res.real_score * 100:.1f}%{dist_info}"
                )
            return

        if status == "anti_spoof_passed":
            self.auth_phase = AuthPhase.ACTIVE_LIVENESS
            real_score = payload.get("real_score", 1.0)
            self.challenge_banner.setText(payload.get("prompt", ""))
            self.challenge_banner.setStyleSheet(
                "background-color: #064E3B; color: #34D399; font-weight: bold; font-size: 14px; "
                "padding: 10px; border-radius: 8px; border: 1px solid #059669;"
            )
            self.status_label.setText(
                f"✅ Đã xác nhận người thật ({real_score * 100:.1f}%){dist_info}"
            )
            self.progress_bar.setValue(20)
            return

        if status == "liveness_progress":
            state = payload.get("liveness_state")
            prompt = payload.get("prompt", "")
            telemetry = payload.get("telemetry", {})
            self.challenge_banner.setText(prompt)
            self.progress_bar.setValue(telemetry.get("progress_pct", 0))
            if dist_res:
                self.status_label.setText(f"Thực hiện thử thách{dist_info} (tối thiểu: 25 cm)")

            if state in (ChallengeState.ACTION_DETECTED, ChallengeState.HOLDING_ACTION):
                self.challenge_banner.setStyleSheet(
                    "background-color: #064E3B; color: #34D399; font-weight: bold; font-size: 14px; "
                    "padding: 10px; border-radius: 8px; border: 1px solid #059669;"
                )
            else:
                self.challenge_banner.setStyleSheet(
                    "background-color: #1E293B; color: #38BDF8; font-weight: bold; font-size: 14px; "
                    "padding: 10px; border-radius: 8px; border: 1px solid #334155;"
                )
            return

        if status == "fake":
            msg = payload.get("message", "Phát hiện dấu hiệu giả mạo!")
            self.challenge_banner.setText(f"❌ {msg}")
            self.challenge_banner.setStyleSheet(
                "background-color: #450A0A; color: #EF4444; font-weight: bold; font-size: 14px; "
                "padding: 10px; border-radius: 8px; border: 1px solid #7F1D1D;"
            )
            self._handle_auth_failure(f"Từ chối: {msg}")
            return

        if status == "liveness_passed":
            self.auth_phase = AuthPhase.VERIFYING
            self.progress_bar.setValue(100)
            self.challenge_banner.setStyleSheet(
                "background-color: #064E3B; color: #10B981; font-weight: bold; font-size: 14px; "
                "padding: 10px; border-radius: 8px; border: 1px solid #10B981;"
            )
            self.status_label.setText("Liveness xác nhận thành công! Đang so khớp danh tính...")
            QApplication.processEvents()
            self._verify_biometrics(payload["frame"], payload["face"])
            return

        if status in ("timed_out", "failed"):
            self.progress_bar.setValue(0)
            self._handle_auth_failure(payload.get("message", "Xác thực thất bại."))
            return

    def _verify_biometrics(self, frame: np.ndarray, face: np.ndarray) -> None:
        """
        Extracts candidate embedding, IMMEDIATELY encrypts it into an EncryptedBiometricToken,
        and matches within the protected in-memory matching domain.
        """
        try:
            # 1. Unlock Master Key via DPAPI to access bio_key and database
            self.key_manager.unlock_with_dpapi()

            # 2. Ensure database is connected
            if not self.bio_repo.db.is_connected:
                self.bio_repo.db.connect(self.key_manager.db_key_hex)

            # 3. Extract and IMMEDIATELY ENCRYPT candidate embedding from camera frame
            candidate_token = self.face_engine.extract_and_encrypt_embedding(
                frame, face, self.key_manager.bio_key
            )

            # 4. Load enrolled profiles while KEEPING them in encrypted BLOB form
            profiles = self.bio_repo.get_enrolled_encrypted_profiles()
            if not profiles:
                self._handle_auth_failure("Chưa có hồ sơ khuôn mặt nào được đăng ký!")
                return

            # 5. Compare embeddings strictly inside protected in-memory matching domain
            matched, label, score = self.face_engine.match_encrypted_candidate(
                candidate_token=candidate_token,
                enrolled_profiles=profiles,
                bio_key=self.key_manager.bio_key,
            )

            if matched and label:
                self.session_manager.record_successful_login(label)
                self.stop_camera()
                self.login_success.emit(label)
            else:
                self._handle_auth_failure(f"Khuôn mặt không khớp với chủ kho! (Điểm tương đồng: {score:.2f})")

        except Exception as e:
            self._handle_auth_failure(f"Lỗi xác thực: {str(e)}")

    def _handle_auth_failure(self, error_msg: str) -> None:
        """Lock key manager, close database, record failure, and enforce exponential lockout if needed."""
        self.auth_phase = AuthPhase.ANTI_SPOOFING
        self.anti_spoof_engine.reset()
        self.key_manager.lock()
        if self.bio_repo.db.is_connected:
            self.bio_repo.db.close()

        triggered, duration = self.session_manager.record_failed_attempt()
        if triggered:
            self._apply_lockout_ui(duration)
        else:
            self.status_label.setText(f"⚠️ {error_msg}")
            token = self._restart_token
            QTimer.singleShot(1500, lambda tok=token: self._delayed_restart(tok))

    def _apply_lockout_ui(self, duration_sec: int) -> None:
        self.stop_camera()
        self.challenge_banner.setText("TẠM KHÓA XÁC THỰC")
        self.challenge_banner.setStyleSheet(
            "background-color: #450A0A; color: #EF4444; font-weight: bold; font-size: 14px; "
            "padding: 10px; border-radius: 8px; border: 1px solid #7F1D1D;"
        )
        msg = f"Đăng nhập sai quá nhiều lần. Vui lòng chờ {duration_sec}s..."
        self.status_label.setText(msg)
        self.password_status.setText(msg)
        self.retry_btn.setEnabled(False)
        self.submit_password_btn.setEnabled(False)
        self.password_input.setEnabled(False)
        self.lockout_timer.start(1000)

    def _check_lockout_tick(self) -> None:
        is_locked, remaining = self.session_manager.is_locked_out()
        if is_locked:
            msg = f"Đăng nhập sai quá nhiều lần. Vui lòng chờ {remaining}s..."
            self.status_label.setText(msg)
            self.password_status.setText(msg)
        else:
            self.lockout_timer.stop()
            self.retry_btn.setEnabled(True)
            self.submit_password_btn.setEnabled(True)
            self.password_input.setEnabled(True)
            self.password_status.setText("")
            self.challenge_banner.setStyleSheet(
                "background-color: #1E293B; color: #38BDF8; font-weight: bold; font-size: 14px; "
                "padding: 10px; border-radius: 8px; border: 1px solid #334155;"
            )
            self.status_label.setText("Đã hết thời gian chờ. Bạn có thể thử lại.")
            if self.stack.currentIndex() == 0:
                self._restart_liveness()
                self.start_camera()
            else:
                self.password_input.setFocus()

    def _handle_password_submit(self) -> None:
        entered_password = self.password_input.text()
        if not entered_password:
            self.password_status.setText("Vui lòng nhập mật khẩu.")
            return

        is_locked, remaining = self.session_manager.is_locked_out()
        if is_locked:
            self.password_status.setText(f"Hệ thống đang bị tạm khóa. Chờ {remaining}s...")
            return

        try:
            unlocked = self.key_manager.verify_and_unlock_with_password(entered_password)
            if unlocked:
                # Ensure database is connected
                if not self.bio_repo.db.is_connected:
                    self.bio_repo.db.connect(self.key_manager.db_key_hex)
                self.password_input.clear()
                self.password_status.setText("")
                self.session_manager.record_successful_login("MasterPassword_User")
                self.login_success.emit("MasterPassword_User")
            else:
                triggered, duration = self.session_manager.record_failed_attempt()
                if triggered:
                    self._apply_lockout_ui(duration)
                else:
                    self.password_status.setText("Mật khẩu không chính xác! Vui lòng thử lại.")
        except Exception as e:
            self.password_status.setText(f"Lỗi mở khóa: {str(e)}")

