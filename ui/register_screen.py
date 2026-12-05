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
from PySide6.QtCore import Qt, QTimer, Signal, QSize
from PySide6.QtGui import QImage, QPixmap

from auth.face_engine import FaceEngine
from auth.anti_spoof import AntiSpoofEngine, AntiSpoofState
from crypto.key_manager import KeyManager, KeyManagerError, validate_password_policy
from crypto.secure_memory import zero_memory
from database.db_manager import DBManager
from database.repositories import BiometricRepository
from ui.camera_worker import RegisterCameraWorker
from ui.icon_helper import get_app_pixmap, get_ui_icon
from ui.styles import get_theme_palette


PASSWORD_POLICY_HINT = "Dài 8–15 ký tự, gồm chữ hoa, chữ thường, số và ký tự đặc biệt."


def _refresh_toggle_btn_icon(line_edit: QLineEdit, btn: QPushButton, theme: str = "dark") -> None:
    p = get_theme_palette(theme)
    visible = line_edit.echoMode() == QLineEdit.Normal
    btn.setIcon(get_ui_icon("eye-off" if visible else "eye", color=p["icon_muted"], size=18))
    btn.setIconSize(QSize(18, 18))
    btn.setText("")


def _toggle_password_visibility(line_edit: QLineEdit, btn: QPushButton, visible: bool) -> None:
    line_edit.setEchoMode(QLineEdit.Normal if visible else QLineEdit.Password)
    theme = getattr(btn, "_theme", "dark")
    _refresh_toggle_btn_icon(line_edit, btn, theme=theme)


def _create_password_input_row(
    placeholder: str,
    tooltip: str,
    theme: str = "dark",
) -> tuple[QLineEdit, QPushButton, QHBoxLayout]:
    """Builds a password QLineEdit paired with a modern vector show/hide toggle button."""
    line_edit = QLineEdit()
    line_edit.setEchoMode(QLineEdit.Password)
    line_edit.setPlaceholderText(placeholder)
    line_edit.setFixedHeight(42)

    toggle_btn = QPushButton()
    toggle_btn.setObjectName("iconToggleBtn")
    toggle_btn.setFixedSize(42, 42)
    toggle_btn.setToolTip(tooltip)
    toggle_btn.setCursor(Qt.PointingHandCursor)
    toggle_btn.setCheckable(True)
    toggle_btn._theme = theme
    toggle_btn._linked_edit = line_edit
    _refresh_toggle_btn_icon(line_edit, toggle_btn, theme=theme)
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
        card.setFixedSize(560, 640)
        card_layout = QVBoxLayout(card)
        card_layout.setContentsMargins(32, 26, 32, 26)
        card_layout.setSpacing(12)

        logo_lbl = QLabel()
        logo_pm = get_app_pixmap(38)
        if not logo_pm.isNull():
            logo_lbl.setPixmap(logo_pm)
        logo_lbl.setAlignment(Qt.AlignCenter)
        card_layout.addWidget(logo_lbl)

        # Header Title
        title = QLabel("THIẾT LẬP BAN ĐẦU")
        title.setObjectName("headerTitle")
        title.setAlignment(Qt.AlignCenter)
        card_layout.addWidget(title)

        self.step_label = QLabel("Bước 1 / 2: Tạo mật khẩu")
        self.step_label.setObjectName("stepTitle")
        self.step_label.setAlignment(Qt.AlignCenter)
        card_layout.addWidget(self.step_label)

        self.stack = QStackedWidget()

        # Step 1: Fallback Password setup
        pwd_page = QWidget()
        pwd_layout = QVBoxLayout(pwd_page)
        pwd_layout.setAlignment(Qt.AlignCenter)
        pwd_layout.setSpacing(14)

        pwd_desc = QLabel(PASSWORD_POLICY_HINT)
        pwd_desc.setObjectName("mutedText")
        pwd_desc.setWordWrap(True)
        pwd_desc.setAlignment(Qt.AlignCenter)
        pwd_layout.addWidget(pwd_desc)

        self.password_input, self.password_toggle_btn, row1 = _create_password_input_row(
            "Nhập mật khẩu...",
            "Hiện / Ẩn mật khẩu",
        )
        pwd_layout.addLayout(row1)

        self.password_confirm, self.password_confirm_toggle_btn, row2 = _create_password_input_row(
            "Nhập lại mật khẩu...",
            "Hiện / Ẩn mật khẩu xác nhận",
        )
        self.password_confirm.returnPressed.connect(self._validate_and_proceed_to_face)
        pwd_layout.addLayout(row2)

        self.password_error = QLabel("")
        self.password_error.setObjectName("errorText")
        self.password_error.setWordWrap(True)
        self.password_error.setAlignment(Qt.AlignCenter)
        pwd_layout.addWidget(self.password_error)

        self.next_to_face_btn = QPushButton("Tiếp tục")
        self.next_to_face_btn.setObjectName("primaryBtn")
        self.next_to_face_btn.setFixedHeight(42)
        self.next_to_face_btn.setIcon(get_ui_icon("arrow-right", color="#FFFFFF", size=18))
        self.next_to_face_btn.setIconSize(QSize(18, 18))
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
        self.video_label.setFixedSize(500, 375)
        self.video_label.setAlignment(Qt.AlignCenter)
        self.video_label.setText("Đang khởi động Camera...")
        face_layout.addWidget(self.video_label, alignment=Qt.AlignCenter)

        self.capture_status = QLabel("Nhìn thẳng vào camera")
        self.capture_status.setObjectName("accentText")
        self.capture_status.setAlignment(Qt.AlignCenter)
        face_layout.addWidget(self.capture_status)

        face_btn_row = QHBoxLayout()
        self.capture_btn = QPushButton("Lưu & Hoàn tất")
        self.capture_btn.setObjectName("primaryBtn")
        self.capture_btn.setFixedHeight(40)
        self.capture_btn.setIcon(get_ui_icon("check", color="#FFFFFF", size=18))
        self.capture_btn.setIconSize(QSize(18, 18))
        self.capture_btn.setEnabled(False)
        self.capture_btn.clicked.connect(self._finalize_enrollment)
        face_btn_row.addWidget(self.capture_btn)

        self.back_to_pin_btn = QPushButton("Quay lại")
        self.back_to_pin_btn.setFixedHeight(40)
        self.back_to_pin_btn.setIconSize(QSize(18, 18))
        self.back_to_pin_btn.clicked.connect(self._back_to_step1)
        face_btn_row.addWidget(self.back_to_pin_btn)

        face_layout.addLayout(face_btn_row)
        self.stack.addWidget(face_page)

        card_layout.addWidget(self.stack)
        main_layout.addWidget(card, alignment=Qt.AlignCenter)
        self.refresh_theme_icons("dark")

    def refresh_theme_icons(self, theme: str = "dark") -> None:
        p = get_theme_palette(theme)
        for btn in (self.password_toggle_btn, self.password_confirm_toggle_btn):
            btn._theme = theme
            _refresh_toggle_btn_icon(btn._linked_edit, btn, theme=theme)
        self.back_to_pin_btn.setIcon(get_ui_icon("arrow-left", color=p["icon"], size=18))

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
        self.step_label.setText("Bước 2 / 2: Đăng ký khuôn mặt")
        self.stack.setCurrentIndex(1)
        self._start_camera()

    def _back_to_step1(self) -> None:
        self._stop_camera()
        self.step_label.setText("Bước 1 / 2: Tạo mật khẩu")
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
                "Hoàn tất",
                "Thiết lập tài khoản thành công!"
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
        card.setFixedSize(480, 420)
        card_layout = QVBoxLayout(card)
        card_layout.setContentsMargins(32, 28, 32, 28)
        card_layout.setSpacing(14)

        icon = QLabel()
        logo_pm = get_app_pixmap(42)
        if not logo_pm.isNull():
            icon.setPixmap(logo_pm)
        else:
            icon.setText("🔑")
            icon.setStyleSheet("font-size: 36px;")
        icon.setAlignment(Qt.AlignCenter)
        card_layout.addWidget(icon)

        title = QLabel("TẠO MẬT KHẨU MỚI")
        title.setObjectName("headerTitle")
        title.setAlignment(Qt.AlignCenter)
        card_layout.addWidget(title)

        desc = QLabel(PASSWORD_POLICY_HINT)
        desc.setObjectName("mutedText")
        desc.setWordWrap(True)
        desc.setAlignment(Qt.AlignCenter)
        card_layout.addWidget(desc)

        self.password_input, self.password_toggle_btn, row1 = _create_password_input_row(
            "Nhập mật khẩu mới...",
            "Hiện / Ẩn mật khẩu",
        )
        card_layout.addLayout(row1)

        self.password_confirm, self.password_confirm_toggle_btn, row2 = _create_password_input_row(
            "Nhập lại mật khẩu mới...",
            "Hiện / Ẩn mật khẩu xác nhận",
        )
        self.password_confirm.returnPressed.connect(self._handle_save_password)
        card_layout.addLayout(row2)

        self.error_label = QLabel("")
        self.error_label.setObjectName("errorText")
        self.error_label.setWordWrap(True)
        self.error_label.setAlignment(Qt.AlignCenter)
        card_layout.addWidget(self.error_label)

        self.save_btn = QPushButton("Lưu mật khẩu")
        self.save_btn.setObjectName("primaryBtn")
        self.save_btn.setFixedHeight(42)
        self.save_btn.setIcon(get_ui_icon("check", color="#FFFFFF", size=18))
        self.save_btn.setIconSize(QSize(18, 18))
        self.save_btn.clicked.connect(self._handle_save_password)
        card_layout.addWidget(self.save_btn)

        main_layout.addWidget(card, alignment=Qt.AlignCenter)
        self.refresh_theme_icons("dark")

    def refresh_theme_icons(self, theme: str = "dark") -> None:
        for btn in (self.password_toggle_btn, self.password_confirm_toggle_btn):
            btn._theme = theme
            _refresh_toggle_btn_icon(btn._linked_edit, btn, theme=theme)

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
                "Xác minh",
                "Nhập mật khẩu hoặc mã PIN cũ để xác nhận:",
                QLineEdit.Password,
            )
            if not ok or not legacy_secret:
                self.error_label.setText("Cần nhập mật khẩu hoặc mã PIN cũ.")
                return
            try:
                self.key_manager.set_fallback_password(p1, current_secret=legacy_secret)
            except KeyManagerError as e:
                self.error_label.setText(str(e))
                return

        self.reset_state()
        self.password_configured.emit()


