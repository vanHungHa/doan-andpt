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
from crypto.key_manager import KeyManager
from crypto.secure_memory import zero_memory
from database.db_manager import DBManager
from database.repositories import BiometricRepository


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
    ):
        super().__init__(parent)
        self.face_engine = face_engine
        self.key_manager = key_manager
        self.db_manager = db_manager

        self.cap: Optional[cv2.VideoCapture] = None
        self.camera_timer = QTimer(self)
        self.camera_timer.timeout.connect(self._process_camera_frame)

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
        if self.cap is None or not self.cap.isOpened():
            self.cap = cv2.VideoCapture(0)

        if not self.cap.isOpened():
            self.video_label.setText("⚠️ Không thể mở Webcam để đăng ký khuôn mặt.")
            return

        self.camera_timer.start(33)

    def _stop_camera(self) -> None:
        self.camera_timer.stop()
        if self.cap is not None and self.cap.isOpened():
            self.cap.release()
            self.cap = None

    def _process_camera_frame(self) -> None:
        if self.cap is None or not self.cap.isOpened():
            return

        ret, frame = self.cap.read()
        if not ret or frame is None:
            return

        frame = cv2.flip(frame, 1)
        h, w = frame.shape[:2]

        face = self.face_engine.extract_largest_face(frame)

        annotated_frame = frame.copy()
        is_good_face = False

        if face is not None:
            bx, by, bw, bh = int(face[0]), int(face[1]), int(face[2]), int(face[3])
            score = float(face[14])

            # Validation: face must be sufficiently large and high confidence
            if bw >= 100 and bh >= 100 and score >= 0.88:
                is_good_face = True
                cv2.rectangle(annotated_frame, (bx, by), (bx + bw, by + bh), (0, 255, 0), 2)
                # Store embedding
                try:
                    self._candidate_face_embedding = self.face_engine.extract_embedding(frame, face)
                except Exception:
                    is_good_face = False
            else:
                cv2.rectangle(annotated_frame, (bx, by), (bx + bw, by + bh), (0, 165, 255), 2)

            for i in range(5):
                lx, ly = int(face[4 + i * 2]), int(face[5 + i * 2])
                cv2.circle(annotated_frame, (lx, ly), 3, (0, 255, 255), -1)

        rgb_frame = cv2.cvtColor(annotated_frame, cv2.COLOR_BGR2RGB)
        qimg = QImage(rgb_frame.data, w, h, 3 * w, QImage.Format_RGB888)
        self.video_label.setPixmap(QPixmap.fromImage(qimg).scaled(
            self.video_label.size(), Qt.KeepAspectRatio, Qt.SmoothTransformation
        ))

        if is_good_face:
            self.capture_status.setText("✅ Vị trí khuôn mặt rất tốt! Nhấn nút bên dưới để hoàn tất.")
            self.capture_btn.setEnabled(True)
        else:
            self.capture_status.setText("Hãy tiến lại gần camera và giữ khuôn mặt thẳng vào giữa khung hình")
            self.capture_btn.setEnabled(False)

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

