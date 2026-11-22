"""
Biometric Registration & Initial Setup Screen.
Guides new users through setting up their Master PIN and capturing facial embeddings.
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
)
from PySide6.QtCore import Qt, QTimer, Signal
from PySide6.QtGui import QImage, QPixmap

from auth.face_engine import FaceEngine
from auth.anti_spoof import AntiSpoofEngine, AntiSpoofState
from crypto.key_manager import KeyManager
from crypto.secure_memory import zero_memory
from database.db_manager import DBManager
from database.repositories import BiometricRepository
from ui.camera_worker import RegisterCameraWorker


class RegisterScreen(QWidget):
    """
    Two-step enrollment wizard: Master PIN -> Facial Biometric Capture.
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
        self._temp_pin: str = ""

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

        self.step_label = QLabel("Bước 1 / 2: Thiết lập mã Master PIN dự phòng")
        self.step_label.setStyleSheet("color: #38BDF8; font-weight: 600; font-size: 13px;")
        self.step_label.setAlignment(Qt.AlignCenter)
        card_layout.addWidget(self.step_label)

        self.stack = QStackedWidget()

        # Step 1: PIN setup
        pin_page = QWidget()
        pin_layout = QVBoxLayout(pin_page)
        pin_layout.setAlignment(Qt.AlignCenter)
        pin_layout.setSpacing(16)

        pin_desc = QLabel(
            "Mã PIN này được dùng để giải mã khẩn cấp khi camera bị hỏng hoặc "
            "không nhận diện được khuôn mặt. Vui lòng ghi nhớ cẩn thận!"
        )
        pin_desc.setWordWrap(True)
        pin_desc.setStyleSheet("color: #94A3B8; font-size: 13px;")
        pin_desc.setAlignment(Qt.AlignCenter)
        pin_layout.addWidget(pin_desc)

        self.pin_input = QLineEdit()
        self.pin_input.setEchoMode(QLineEdit.Password)
        self.pin_input.setPlaceholderText("Nhập mã Master PIN (tối thiểu 6 ký tự)...")
        self.pin_input.setFixedHeight(42)

        self.pin_toggle_btn = QPushButton("👁")
        self.pin_toggle_btn.setFixedSize(42, 42)
        self.pin_toggle_btn.setToolTip("Hiện / Ẩn mã PIN")
        self.pin_toggle_btn.setCursor(Qt.PointingHandCursor)
        self.pin_toggle_btn.setStyleSheet(
            "QPushButton { background-color: #1E293B; border: 1px solid #334155; border-radius: 6px; font-size: 16px; }"
            "QPushButton:hover { background-color: #334155; border-color: #38BDF8; }"
        )
        self.pin_toggle_btn.setCheckable(True)
        self.pin_toggle_btn.toggled.connect(
            lambda v: self._toggle_visibility(self.pin_input, self.pin_toggle_btn, v)
        )

        row1 = QHBoxLayout()
        row1.setSpacing(6)
        row1.addWidget(self.pin_input)
        row1.addWidget(self.pin_toggle_btn)
        pin_layout.addLayout(row1)

        self.pin_confirm = QLineEdit()
        self.pin_confirm.setEchoMode(QLineEdit.Password)
        self.pin_confirm.setPlaceholderText("Nhập lại mã Master PIN để xác nhận...")
        self.pin_confirm.setFixedHeight(42)

        self.pin_confirm_toggle_btn = QPushButton("👁")
        self.pin_confirm_toggle_btn.setFixedSize(42, 42)
        self.pin_confirm_toggle_btn.setToolTip("Hiện / Ẩn mã PIN xác nhận")
        self.pin_confirm_toggle_btn.setCursor(Qt.PointingHandCursor)
        self.pin_confirm_toggle_btn.setStyleSheet(
            "QPushButton { background-color: #1E293B; border: 1px solid #334155; border-radius: 6px; font-size: 16px; }"
            "QPushButton:hover { background-color: #334155; border-color: #38BDF8; }"
        )
        self.pin_confirm_toggle_btn.setCheckable(True)
        self.pin_confirm_toggle_btn.toggled.connect(
            lambda v: self._toggle_visibility(self.pin_confirm, self.pin_confirm_toggle_btn, v)
        )

        row2 = QHBoxLayout()
        row2.setSpacing(6)
        row2.addWidget(self.pin_confirm)
        row2.addWidget(self.pin_confirm_toggle_btn)
        pin_layout.addLayout(row2)

        self.pin_error = QLabel("")
        self.pin_error.setStyleSheet("color: #EF4444; font-size: 12px;")
        self.pin_error.setAlignment(Qt.AlignCenter)
        pin_layout.addWidget(self.pin_error)

        self.next_to_face_btn = QPushButton("Tiếp tục: Quét khuôn mặt ➔")
        self.next_to_face_btn.setObjectName("primaryBtn")
        self.next_to_face_btn.setFixedHeight(42)
        self.next_to_face_btn.clicked.connect(self._validate_and_proceed_to_face)
        pin_layout.addWidget(self.next_to_face_btn)

        self.stack.addWidget(pin_page)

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

    def _toggle_visibility(self, line_edit: QLineEdit, btn: QPushButton, visible: bool) -> None:
        if visible:
            line_edit.setEchoMode(QLineEdit.Normal)
            btn.setText("🔒")
        else:
            line_edit.setEchoMode(QLineEdit.Password)
            btn.setText("👁")

    def _validate_and_proceed_to_face(self) -> None:
        p1 = self.pin_input.text().strip()
        p2 = self.pin_confirm.text().strip()

        if len(p1) < 6:
            self.pin_error.setText("Mã PIN phải có ít nhất 6 ký tự.")
            return
        if p1 != p2:
            self.pin_error.setText("Mã PIN xác nhận không khớp!")
            return

        self._temp_pin = p1
        self.pin_error.setText("")
        self.step_label.setText("Bước 2 / 2: Quét & Đăng ký khuôn mặt chủ sở hữu")
        self.stack.setCurrentIndex(1)
        self._start_camera()

    def _back_to_step1(self) -> None:
        self._stop_camera()
        self.step_label.setText("Bước 1 / 2: Thiết lập mã Master PIN dự phòng")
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
                self.key_manager.initialize_vault(self._temp_pin)
            else:
                self.key_manager.unlock_with_dpapi()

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

