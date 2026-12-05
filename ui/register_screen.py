"""
Biometric Registration & Initial Setup Screens.
Guides new users through setting up their fallback Password and capturing facial embeddings,
and prompts existing vaults without a configured V3 Password to create one on startup.
"""
from __future__ import annotations

import cv2
import numpy as np
from typing import Optional

from PySide6.QtWidgets import (
    QWidget,
    QVBoxLayout,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QLineEdit,
    QStackedWidget,
    QFrame,
    QMessageBox,
    QInputDialog,
)
from PySide6.QtCore import Qt, QTimer, Signal
from PySide6.QtGui import QImage, QPixmap

from auth.face_engine import FaceEngine
from auth.anti_spoof import AntiSpoofEngine, AntiSpoofState
from crypto.key_manager import KeyManager, KeyManagerError, validate_password_policy
from crypto.secure_memory import zero_memory
from database.db_manager import DBManager
from database.repositories import BiometricRepository
from ui.camera_worker import RegisterCameraWorker


_TOGGLE_BTN_STYLE = (
    "QPushButton { background-color: #1E293B; border: 1px solid #334155; border-radius: 6px; font-size: 16px; }"
    "QPushButton:hover { background-color: #334155; border-color: #38BDF8; }"
)

PASSWORD_POLICY_HINT = (
    "Yêu cầu mật khẩu: dài 8–15 ký tự, chứa ít nhất 1 chữ hoa (A-Z), "
    "1 chữ thường (a-z), 1 chữ số (0-9) và 1 ký tự đặc biệt (không chứa khoảng trắng)."
)


def _toggle_password_visibility(line_edit: QLineEdit, btn: QPushButton, visible: bool) -> None:
    if visible:
        line_edit.setEchoMode(QLineEdit.Normal)
        btn.setText("🔒")
    else:
        line_edit.setEchoMode(QLineEdit.Password)
        btn.setText("👁")


def _create_password_input_row(placeholder: str, tooltip: str) -> tuple[QLineEdit, QPushButton, QHBoxLayout]:
    """Builds a password QLineEdit paired with a show/hide eye toggle button."""
    line_edit = QLineEdit()
    line_edit.setEchoMode(QLineEdit.Password)
    line_edit.setPlaceholderText(placeholder)
    line_edit.setFixedHeight(42)

    toggle_btn = QPushButton("👁")
    toggle_btn.setFixedSize(42, 42)
    toggle_btn.setToolTip(tooltip)
    toggle_btn.setCursor(Qt.PointingHandCursor)
    toggle_btn.setStyleSheet(_TOGGLE_BTN_STYLE)
    toggle_btn.setCheckable(True)
    toggle_btn.toggled.connect(
        lambda v, le=line_edit, b=toggle_btn: _toggle_password_visibility(le, b, v)
    )

    row = QHBoxLayout()
    row.setSpacing(6)
    row.addWidget(line_edit)
    row.addWidget(toggle_btn)
    return line_edit, toggle_btn, row


class RegisterScreen(QWidget):
    """
    Two-step enrollment wizard: Fallback Password -> Facial Biometric Capture.
    """
    registration_completed = Signal()

    def __init__(
        self,
        face_engine: FaceEngine,
        key_manager: KeyManager,
        db_manager: DBManager,
        parent: Optional[QWidget] = None,
        anti_spoof_engine: Optional[AntiSpoofEngine] = None,
    ):
        super().__init__(parent)
        self.face_engine = face_engine
        self.key_manager = key_manager
        self.db_manager = db_manager
        self.anti_spoof_engine = anti_spoof_engine

        self.cap: Optional[cv2.VideoCapture] = None
        self.camera_timer = QTimer(self)
        self._camera_worker: Optional[RegisterCameraWorker] = None
        self._retiring_workers: list = []

        self._candidate_face_embedding: Optional[np.ndarray] = None
        self._temp_password: str = ""

        self._init_ui()

    def _init_ui(self) -> None:
        main_layout = QVBoxLayout(self)
        main_layout.setAlignment(Qt.AlignCenter)
        main_layout.setContentsMargins(40, 20, 40, 20)

        card = QFrame()
        card.setObjectName("registerCard")
        card.setFixedSize(600, 680)
        card_layout = QVBoxLayout(card)
        card_layout.setContentsMargins(35, 30, 35, 30)
        card_layout.setSpacing(14)

        # Header Title
        title = QLabel("KHỞI TẠO KHO BẢO MẬT BAN ĐẦU")
        title.setObjectName("headerTitle")
        title.setAlignment(Qt.AlignCenter)
        card_layout.addWidget(title)

        self.step_label = QLabel("Bước 1 / 2: Thiết lập Mật khẩu dự phòng")
        self.step_label.setStyleSheet("color: #38BDF8; font-weight: 600; font-size: 13px;")
        self.step_label.setAlignment(Qt.AlignCenter)
        card_layout.addWidget(self.step_label)

        self.stack = QStackedWidget()

        # Step 1: Fallback Password setup
        pwd_page = QWidget()
        pwd_layout = QVBoxLayout(pwd_page)
        pwd_layout.setAlignment(Qt.AlignCenter)
        pwd_layout.setSpacing(14)

        pwd_desc = QLabel(
            "Mật khẩu này dùng để giải mã khẩn cấp khi camera bị hỏng hoặc "
            "không nhận diện được khuôn mặt. Vui lòng ghi nhớ cẩn thận!\n"
            + PASSWORD_POLICY_HINT
        )
        pwd_desc.setWordWrap(True)
        pwd_desc.setStyleSheet("color: #94A3B8; font-size: 12.5px;")
        pwd_desc.setAlignment(Qt.AlignCenter)
        pwd_layout.addWidget(pwd_desc)

        self.password_input, self.password_toggle_btn, row1 = _create_password_input_row(
            "Nhập mật khẩu dự phòng (8–15 ký tự)...",
            "Hiện / Ẩn mật khẩu",
        )
        pwd_layout.addLayout(row1)

        self.password_confirm, self.password_confirm_toggle_btn, row2 = _create_password_input_row(
            "Nhập lại mật khẩu để xác nhận...",
            "Hiện / Ẩn mật khẩu xác nhận",
        )
        self.password_confirm.returnPressed.connect(self._validate_and_proceed_to_face)
        pwd_layout.addLayout(row2)

        self.password_error = QLabel("")
        self.password_error.setWordWrap(True)
        self.password_error.setStyleSheet("color: #EF4444; font-size: 12px;")
        self.password_error.setAlignment(Qt.AlignCenter)
        pwd_layout.addWidget(self.password_error)

        self.next_to_face_btn = QPushButton("Tiếp tục: Quét khuôn mặt ➔")
        self.next_to_face_btn.setObjectName("primaryBtn")
        self.next_to_face_btn.setFixedHeight(42)
        self.next_to_face_btn.clicked.connect(self._validate_and_proceed_to_face)
        pwd_layout.addWidget(self.next_to_face_btn)

        self.stack.addWidget(pwd_page)

        # Step 2: Face capture
        face_page = QWidget()
        face_layout = QVBoxLayout(face_page)
        face_layout.setContentsMargins(0, 0, 0, 0)
        face_layout.setSpacing(10)

        self.video_label = QLabel()
        self.video_label.setObjectName("webcamView")
        self.video_label.setFixedSize(520, 390)
        self.video_label.setAlignment(Qt.AlignCenter)
        self.video_label.setText("Đang khởi động Camera...")
        face_layout.addWidget(self.video_label, alignment=Qt.AlignCenter)

        self.capture_status = QLabel("Hãy nhìn thẳng vào camera trong điều kiện đủ ánh sáng")
        self.capture_status.setStyleSheet("color: #38BDF8; font-size: 13px; font-weight: 500;")
        self.capture_status.setAlignment(Qt.AlignCenter)
        face_layout.addWidget(self.capture_status)

        face_btn_row = QHBoxLayout()
        self.capture_btn = QPushButton("📸 Chụp & Đăng ký khuôn mặt này")
        self.capture_btn.setObjectName("primaryBtn")
        self.capture_btn.setFixedHeight(40)
        self.capture_btn.setEnabled(False)
        self.capture_btn.clicked.connect(self._finalize_enrollment)
        face_btn_row.addWidget(self.capture_btn)

        self.back_to_pin_btn = QPushButton("⬅ Quay lại")
        self.back_to_pin_btn.setFixedHeight(40)
        self.back_to_pin_btn.clicked.connect(self._back_to_step1)
        face_btn_row.addWidget(self.back_to_pin_btn)

        face_layout.addLayout(face_btn_row)
        self.stack.addWidget(face_page)

        card_layout.addWidget(self.stack)
        main_layout.addWidget(card, alignment=Qt.AlignCenter)

    def _validate_and_proceed_to_face(self) -> None:
        p1 = self.password_input.text()
        p2 = self.password_confirm.text()

        valid, err_msg = validate_password_policy(p1)
        if not valid:
            self.password_error.setText(err_msg)
            return
        if p1 != p2:
            self.password_error.setText("Mật khẩu xác nhận không khớp!")
            return

        self._temp_password = p1
        self.password_error.setText("")
        self.step_label.setText("Bước 2 / 2: Quét & Đăng ký khuôn mặt chủ sở hữu")
        self.stack.setCurrentIndex(1)
        self._start_camera()

    def _back_to_step1(self) -> None:
        self._stop_camera()
        self.step_label.setText("Bước 1 / 2: Thiết lập Mật khẩu dự phòng")
        self.stack.setCurrentIndex(0)

    def _start_camera(self) -> None:
        self._stop_camera()
        self.video_label.setText("Đang kết nối Camera...")
        self.capture_btn.setEnabled(False)
        if self.anti_spoof_engine is not None:
            self.anti_spoof_engine.reset()

        worker = RegisterCameraWorker(
            self.face_engine,
            anti_spoof_engine=self.anti_spoof_engine,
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

    def _stop_camera(self, wait_forever: bool = False) -> None:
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
        self._stop_camera(wait_forever=True)
        super().closeEvent(event)

    def _on_worker_error(self, message: str) -> None:
        self._stop_camera()
        self.video_label.setText(message)

    def _on_worker_frame(self, qimg: QImage, payload: dict) -> None:
        self.video_label.setPixmap(QPixmap.fromImage(qimg).scaled(
            self.video_label.size(), Qt.KeepAspectRatio, Qt.FastTransformation
        ))

        if payload.get("embedding") is not None:
            self._candidate_face_embedding = payload["embedding"]

        self.capture_status.setText(payload.get("status_msg", ""))
        self.capture_btn.setEnabled(bool(payload.get("is_good_face", False)))

    def _finalize_enrollment(self) -> None:
        if self._candidate_face_embedding is None:
            QMessageBox.warning(self, "Chưa nhận diện", "Chưa có dữ liệu khuôn mặt hợp lệ.")
            return

        self._stop_camera()

        try:
            # 1. Initialize vault key store if not already initialized
            if not self.key_manager.is_initialized():
                self.key_manager.initialize_vault(self._temp_password)
            else:
                self.key_manager.unlock_with_dpapi()
            self._temp_password = ""

            # 2. Connect to database
            if not self.db_manager.is_connected:
                self.db_manager.connect(self.key_manager.db_key_hex)

            # 3. Encrypt and save biometric embedding, then wipe memory
            bio_repo = BiometricRepository(self.db_manager)
            raw_bytes = bytearray(self._candidate_face_embedding.tobytes())
            self._candidate_face_embedding.fill(0.0)
            self._candidate_face_embedding = None

            bio_repo.save_embedding("Chủ sở hữu", bytes(raw_bytes), self.key_manager.bio_key)
            zero_memory(raw_bytes)

            QMessageBox.information(
                self,
                "Thành công",
                "Đăng ký khuôn mặt và khởi tạo kho dữ liệu thành công!\n"
                "Khuôn mặt của bạn đã được mã hóa và lưu trữ an toàn."
            )
            self.registration_completed.emit()

        except Exception as e:
            QMessageBox.critical(self, "Lỗi đăng ký", f"Không thể lưu thông tin: {str(e)}")


class SetupPasswordScreen(QWidget):
    """
    Mandatory startup screen shown when an existing vault has not yet configured
    a policy-compliant V3 fallback password (e.g., legacy PIN-based vaults).
    """
    password_configured = Signal()

    def __init__(
        self,
        key_manager: KeyManager,
        parent: Optional[QWidget] = None,
    ):
        super().__init__(parent)
        self.key_manager = key_manager
        self._init_ui()

    def _init_ui(self) -> None:
        main_layout = QVBoxLayout(self)
        main_layout.setAlignment(Qt.AlignCenter)
        main_layout.setContentsMargins(40, 20, 40, 20)

        card = QFrame()
        card.setObjectName("registerCard")
        card.setFixedSize(560, 500)
        card_layout = QVBoxLayout(card)
        card_layout.setContentsMargins(35, 30, 35, 30)
        card_layout.setSpacing(14)

        icon = QLabel("🔑")
        icon.setStyleSheet("font-size: 42px;")
        icon.setAlignment(Qt.AlignCenter)
        card_layout.addWidget(icon)

        title = QLabel("TẠO MẬT KHẨU DỰ PHÒNG MỚI")
        title.setObjectName("headerTitle")
        title.setAlignment(Qt.AlignCenter)
        card_layout.addWidget(title)

        desc = QLabel(
            "Kho bảo mật hiện tại chưa có mật khẩu dự phòng đạt chuẩn mới.\n"
            "Vui lòng tạo mật khẩu mới trước khi tiếp tục sử dụng ứng dụng.\n"
            + PASSWORD_POLICY_HINT
        )
        desc.setWordWrap(True)
        desc.setStyleSheet("color: #94A3B8; font-size: 12.5px;")
        desc.setAlignment(Qt.AlignCenter)
        card_layout.addWidget(desc)

        self.password_input, self.password_toggle_btn, row1 = _create_password_input_row(
            "Nhập mật khẩu dự phòng mới (8–15 ký tự)...",
            "Hiện / Ẩn mật khẩu",
        )
        card_layout.addLayout(row1)

        self.password_confirm, self.password_confirm_toggle_btn, row2 = _create_password_input_row(
            "Nhập lại mật khẩu mới để xác nhận...",
            "Hiện / Ẩn mật khẩu xác nhận",
        )
        self.password_confirm.returnPressed.connect(self._handle_save_password)
        card_layout.addLayout(row2)

        self.error_label = QLabel("")
        self.error_label.setWordWrap(True)
        self.error_label.setStyleSheet("color: #EF4444; font-size: 12px;")
        self.error_label.setAlignment(Qt.AlignCenter)
        card_layout.addWidget(self.error_label)

        self.save_btn = QPushButton("Lưu mật khẩu & Tiếp tục ➔")
        self.save_btn.setObjectName("primaryBtn")
        self.save_btn.setFixedHeight(42)
        self.save_btn.clicked.connect(self._handle_save_password)
        card_layout.addWidget(self.save_btn)

        main_layout.addWidget(card, alignment=Qt.AlignCenter)

    def reset_state(self) -> None:
        self.password_input.clear()
        self.password_confirm.clear()
        self.error_label.setText("")

    def _handle_save_password(self) -> None:
        p1 = self.password_input.text()
        p2 = self.password_confirm.text()

        valid, err_msg = validate_password_policy(p1)
        if not valid:
            self.error_label.setText(err_msg)
            return
        if p1 != p2:
            self.error_label.setText("Mật khẩu xác nhận không khớp!")
            return

        try:
            self.key_manager.set_fallback_password(p1)
        except KeyManagerError:
            legacy_secret, ok = QInputDialog.getText(
                self,
                "Xác minh quyền sở hữu kho",
                "Không thể mở khóa tự động bằng DPAPI.\nVui lòng nhập mã PIN/mật khẩu cũ để cập nhật mật khẩu mới:",
                QLineEdit.Password,
            )
            if not ok or not legacy_secret:
                self.error_label.setText("Cần xác minh mã PIN/mật khẩu cũ để lưu mật khẩu mới.")
                return
            try:
                self.key_manager.set_fallback_password(p1, current_secret=legacy_secret)
            except KeyManagerError as e:
                self.error_label.setText(str(e))
                return

        self.reset_state()
        self.password_configured.emit()


