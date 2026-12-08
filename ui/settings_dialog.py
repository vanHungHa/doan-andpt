"""
Settings and Security Policy Management Dialog.
Configures auto-lock timers, brute force thresholds, face re-enrollment,
audit logs, and backup guidance.
"""
from __future__ import annotations

from typing import Optional
import numpy as np
from PySide6.QtWidgets import (
    QDialog,
    QVBoxLayout,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QComboBox,
    QTabWidget,
    QWidget,
    QTableWidget,
    QTableWidgetItem,
    QHeaderView,
    QMessageBox,
    QTextEdit,
    QFrame,
)
from PySide6.QtCore import Qt, Signal, QSize
from PySide6.QtGui import QImage, QPixmap

from auth.anti_spoof import AntiSpoofEngine
from auth.face_engine import FaceEngine
from auth.session import SessionManager
from crypto.key_manager import KeyManager, KeyManagerError, validate_password_policy
from crypto.secure_memory import zero_memory
from database.db_manager import DBManager
from database.repositories import (
    SettingsRepository,
    AuditLogRepository,
    BiometricRepository,
)
from ui.camera_worker import RegisterCameraWorker
from ui.icon_helper import get_ui_icon
from ui.register_screen import _create_password_input_row, _refresh_toggle_btn_icon, PASSWORD_POLICY_HINT
from ui.styles import get_theme_palette, normalize_theme


class ReEnrollFaceDialog(QDialog):
    """
    Modal dialog allowing an authenticated user to capture and replace
    their enrolled facial biometric embedding safely.
    """

    def __init__(
        self,
        face_engine: FaceEngine,
        key_manager: KeyManager,
        db_manager: DBManager,
        anti_spoof_engine: Optional[AntiSpoofEngine] = None,
        parent: Optional[QWidget] = None,
        theme: str = "dark",
    ):
        super().__init__(parent)
        self.face_engine = face_engine
        self.key_manager = key_manager
        self.db_manager = db_manager
        self.anti_spoof_engine = anti_spoof_engine
        self._theme = normalize_theme(theme)

        self._camera_worker: Optional[RegisterCameraWorker] = None
        self._retiring_workers: list = []
        self._candidate_face_embedding: Optional[np.ndarray] = None

        self.setWindowTitle("Đổi khuôn mặt")
        self.setFixedSize(540, 520)
        self._init_ui()

    def _init_ui(self) -> None:
        p = get_theme_palette(self._theme)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 20, 24, 20)
        layout.setSpacing(12)

        title = QLabel("ĐỔI KHUÔN MẶT")
        title.setObjectName("headerTitle")
        title.setAlignment(Qt.AlignCenter)
        layout.addWidget(title)

        desc = QLabel("Nhìn thẳng vào camera (cách tối thiểu 25 cm).")
        desc.setObjectName("mutedText")
        desc.setWordWrap(True)
        desc.setAlignment(Qt.AlignCenter)
        layout.addWidget(desc)

        self.video_label = QLabel("Đang kết nối Camera...")
        self.video_label.setObjectName("webcamView")
        self.video_label.setFixedSize(480, 360)
        self.video_label.setAlignment(Qt.AlignCenter)
        layout.addWidget(self.video_label, alignment=Qt.AlignCenter)

        self.capture_status = QLabel("Đang chuẩn bị camera...")
        self.capture_status.setObjectName("accentText")
        self.capture_status.setAlignment(Qt.AlignCenter)
        layout.addWidget(self.capture_status)

        btn_row = QHBoxLayout()
        self.save_face_btn = QPushButton("Lưu khuôn mặt")
        self.save_face_btn.setObjectName("primaryBtn")
        self.save_face_btn.setFixedHeight(40)
        self.save_face_btn.setIcon(get_ui_icon("check", color="#FFFFFF", size=17))
        self.save_face_btn.setIconSize(QSize(17, 17))
        self.save_face_btn.setEnabled(False)
        self.save_face_btn.clicked.connect(self._save_new_face)
        btn_row.addWidget(self.save_face_btn)

        self.cancel_btn = QPushButton("Hủy")
        self.cancel_btn.setFixedHeight(40)
        self.cancel_btn.setIcon(get_ui_icon("x", color=p["icon"], size=17))
        self.cancel_btn.setIconSize(QSize(17, 17))
        self.cancel_btn.clicked.connect(self.reject)
        btn_row.addWidget(self.cancel_btn)
        layout.addLayout(btn_row)

    def showEvent(self, event) -> None:
        super().showEvent(event)
        if self._camera_worker is None:
            self.start_camera()

    def start_camera(self) -> None:
        self.stop_camera()
        self._wipe_candidate()
        self.save_face_btn.setEnabled(False)
        self.video_label.setText("Đang kết nối Camera...")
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

    def stop_camera(self, wait_forever: bool = False) -> None:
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

    def _wipe_candidate(self) -> None:
        if self._candidate_face_embedding is not None:
            self._candidate_face_embedding.fill(0.0)
            self._candidate_face_embedding = None

    def _on_worker_error(self, message: str) -> None:
        self.stop_camera()
        self.video_label.setText(message)
        self.capture_status.setText("Không thể truy cập Webcam.")

    def _on_worker_frame(self, qimg: QImage, payload: dict) -> None:
        self.video_label.setPixmap(
            QPixmap.fromImage(qimg).scaled(
                self.video_label.size(), Qt.KeepAspectRatio, Qt.FastTransformation
            )
        )
        if payload.get("embedding") is not None:
            self._candidate_face_embedding = payload["embedding"]

        self.capture_status.setText(payload.get("status_msg", ""))
        self.save_face_btn.setEnabled(bool(payload.get("is_good_face", False)))

    def _save_new_face(self) -> None:
        if self._candidate_face_embedding is None:
            QMessageBox.warning(self, "Chưa nhận diện", "Chưa có dữ liệu khuôn mặt hợp lệ.")
            return

        if not self.key_manager.is_unlocked:
            QMessageBox.critical(self, "Kho đang khóa", "Không thể cập nhật sinh trắc học khi kho đang khóa.")
            return

        self.stop_camera(wait_forever=True)

        raw_bytes: Optional[bytearray] = None
        try:
            raw_bytes = bytearray(self._candidate_face_embedding.tobytes())
            self._wipe_candidate()

            bio_repo = BiometricRepository(self.db_manager)
            bio_repo.replace_embedding("Chủ sở hữu", bytes(raw_bytes), self.key_manager.bio_key)

            AuditLogRepository(self.db_manager).log(
                "BIOMETRIC_REENROLL",
                "SUCCESS",
                "Thu nhận và cập nhật lại dữ liệu khuôn mặt mới",
            )

            QMessageBox.information(
                self,
                "Hoàn tất",
                "Đã cập nhật khuôn mặt mới!",
            )
            self.accept()
        except Exception as e:
            QMessageBox.critical(self, "Lỗi cập nhật", f"Không thể lưu dữ liệu khuôn mặt mới: {str(e)}")
        finally:
            if raw_bytes is not None:
                zero_memory(raw_bytes)
            self._wipe_candidate()

    def reject(self) -> None:
        self.stop_camera(wait_forever=True)
        self._wipe_candidate()
        super().reject()

    def closeEvent(self, event) -> None:
        self.stop_camera(wait_forever=True)
        self._wipe_candidate()
        super().closeEvent(event)


class ChangePasswordDialog(QDialog):
    """
    Modal dialog allowing the user to change their fallback password
    after verifying their current password.
    """

    def __init__(
        self,
        key_manager: KeyManager,
        db_manager: DBManager,
        parent: Optional[QWidget] = None,
        theme: str = "dark",
    ):
        super().__init__(parent)
        self.key_manager = key_manager
        self.db_manager = db_manager
        self._theme = normalize_theme(theme)

        self.setWindowTitle("Đổi mật khẩu")
        self.setFixedSize(460, 390)
        self._init_ui()

    def _init_ui(self) -> None:
        p = get_theme_palette(self._theme)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 20, 24, 20)
        layout.setSpacing(12)

        title = QLabel("ĐỔI MẬT KHẨU")
        title.setObjectName("headerTitle")
        title.setAlignment(Qt.AlignCenter)
        layout.addWidget(title)

        hint = QLabel(PASSWORD_POLICY_HINT)
        hint.setObjectName("mutedText")
        hint.setWordWrap(True)
        hint.setAlignment(Qt.AlignCenter)
        layout.addWidget(hint)

        self.current_pwd_input, self._curr_toggle, row_curr = _create_password_input_row(
            "Mật khẩu hiện tại...",
            "Hiện / Ẩn mật khẩu hiện tại",
            theme=self._theme,
        )
        layout.addLayout(row_curr)

        self.new_pwd_input, self._new_toggle, row_new = _create_password_input_row(
            "Mật khẩu mới...",
            "Hiện / Ẩn mật khẩu mới",
            theme=self._theme,
        )
        layout.addLayout(row_new)

        self.confirm_pwd_input, self._conf_toggle, row_conf = _create_password_input_row(
            "Nhập lại mật khẩu mới...",
            "Hiện / Ẩn xác nhận mật khẩu",
            theme=self._theme,
        )
        self.confirm_pwd_input.returnPressed.connect(self._handle_save)
        layout.addLayout(row_conf)

        self.error_label = QLabel("")
        self.error_label.setObjectName("errorText")
        self.error_label.setWordWrap(True)
        self.error_label.setAlignment(Qt.AlignCenter)
        layout.addWidget(self.error_label)

        btn_row = QHBoxLayout()
        self.save_pwd_btn = QPushButton("Lưu mật khẩu")
        self.save_pwd_btn.setObjectName("primaryBtn")
        self.save_pwd_btn.setFixedHeight(38)
        self.save_pwd_btn.setIcon(get_ui_icon("check", color="#FFFFFF", size=17))
        self.save_pwd_btn.setIconSize(QSize(17, 17))
        self.save_pwd_btn.clicked.connect(self._handle_save)
        btn_row.addWidget(self.save_pwd_btn)

        self.cancel_btn = QPushButton("Hủy")
        self.cancel_btn.setFixedHeight(38)
        self.cancel_btn.setIcon(get_ui_icon("x", color=p["icon"], size=17))
        self.cancel_btn.setIconSize(QSize(17, 17))
        self.cancel_btn.clicked.connect(self.reject)
        btn_row.addWidget(self.cancel_btn)
        layout.addLayout(btn_row)

    def _handle_save(self) -> None:
        curr = self.current_pwd_input.text()
        new_pwd = self.new_pwd_input.text()
        conf = self.confirm_pwd_input.text()

        if not curr:
            self.error_label.setText("Vui lòng nhập mật khẩu hiện tại.")
            return

        valid, err_msg = validate_password_policy(new_pwd)
        if not valid:
            self.error_label.setText(err_msg)
            return

        if new_pwd != conf:
            self.error_label.setText("Mật khẩu xác nhận không khớp!")
            return

        try:
            self.key_manager.change_fallback_password(curr, new_pwd)
        except KeyManagerError as e:
            self.error_label.setText(str(e))
            return

        if self.db_manager.is_connected:
            AuditLogRepository(self.db_manager).log(
                "PASSWORD_CHANGED",
                "SUCCESS",
                "Đổi mật khẩu mở khóa",
            )

        self.current_pwd_input.clear()
        self.new_pwd_input.clear()
        self.confirm_pwd_input.clear()
        self.error_label.setText("")

        QMessageBox.information(self, "Hoàn tất", "Đã đổi mật khẩu thành công!")
        self.accept()


class SettingsDialog(QDialog):
    """
    Application settings, biometric/password updates, theme toggle, and activity history.
    """
    theme_changed = Signal(str)

    def __init__(
        self,
        session_manager: SessionManager,
        db_manager: DBManager,
        parent: Optional[QWidget] = None,
        key_manager: Optional[KeyManager] = None,
        face_engine: Optional[FaceEngine] = None,
        anti_spoof_engine: Optional[AntiSpoofEngine] = None,
        current_theme: str = "dark",
    ):
        super().__init__(parent)
        self.session_manager = session_manager
        self.db_manager = db_manager
        self.key_manager = key_manager
        self.face_engine = face_engine
        self.anti_spoof_engine = anti_spoof_engine
        self._theme = normalize_theme(current_theme)
        self.settings_repo = SettingsRepository(self.db_manager)
        self.audit_repo = AuditLogRepository(self.db_manager)

        self.setWindowTitle("Cài đặt")
        self.resize(620, 500)

        self._init_ui()
        self._load_current_settings()

    def _init_ui(self) -> None:
        main_layout = QVBoxLayout(self)
        main_layout.setContentsMargins(20, 20, 20, 20)
        main_layout.setSpacing(16)

        title = QLabel("CÀI ĐẶT")
        title.setObjectName("headerTitle")
        main_layout.addWidget(title)

        self.tabs = QTabWidget()

        # Tab 1: General Settings
        policy_tab = QWidget()
        policy_layout = QVBoxLayout(policy_tab)
        policy_layout.setSpacing(16)

        # Auto-lock
        lock_row = QHBoxLayout()
        lock_label = QLabel("Tự động khóa sau:")
        lock_label.setStyleSheet("font-weight: 500;")
        self.lock_combo = QComboBox()
        self.lock_combo.addItem("1 phút", "60")
        self.lock_combo.addItem("3 phút", "180")
        self.lock_combo.addItem("5 phút (Mặc định)", "300")
        self.lock_combo.addItem("10 phút", "600")
        self.lock_combo.addItem("15 phút", "900")
        self.lock_combo.addItem("30 phút", "1800")
        lock_row.addWidget(lock_label)
        lock_row.addStretch()
        lock_row.addWidget(self.lock_combo)
        policy_layout.addLayout(lock_row)

        # Max failed attempts
        attempt_row = QHBoxLayout()
        attempt_label = QLabel("Khóa tạm khi nhập sai:")
        attempt_label.setStyleSheet("font-weight: 500;")
        self.attempt_combo = QComboBox()
        self.attempt_combo.addItem("3 lần", "3")
        self.attempt_combo.addItem("5 lần (Mặc định)", "5")
        self.attempt_combo.addItem("10 lần", "10")
        attempt_row.addWidget(attempt_label)
        attempt_row.addStretch()
        attempt_row.addWidget(self.attempt_combo)
        policy_layout.addLayout(attempt_row)

        # Light / Dark Theme Switch
        theme_row = QHBoxLayout()
        theme_label = QLabel("Giao diện:")
        theme_label.setStyleSheet("font-weight: 500;")
        self.theme_combo = QComboBox()
        self.theme_combo.addItem("Tối", "dark")
        self.theme_combo.addItem("Sáng", "light")
        self.theme_combo.activated.connect(self._on_theme_combo_activated)
        theme_row.addWidget(theme_label)
        theme_row.addStretch()
        theme_row.addWidget(self.theme_combo)
        policy_layout.addLayout(theme_row)

        # Face Re-Enrollment Row
        face_row = QHBoxLayout()
        face_label = QLabel("Khuôn mặt mở khóa:")
        face_label.setStyleSheet("font-weight: 500;")
        self.reenroll_face_btn = QPushButton(" Đổi khuôn mặt")
        self.reenroll_face_btn.setFixedSize(166, 36)
        self.reenroll_face_btn.setIconSize(QSize(17, 17))
        self.reenroll_face_btn.setCursor(Qt.PointingHandCursor)
        self.reenroll_face_btn.clicked.connect(self._handle_reenroll_face)
        face_row.addWidget(face_label)
        face_row.addStretch()
        face_row.addWidget(self.reenroll_face_btn)
        policy_layout.addLayout(face_row)

        # Change Password Row
        pwd_row = QHBoxLayout()
        pwd_label = QLabel("Mật khẩu dự phòng:")
        pwd_label.setStyleSheet("font-weight: 500;")
        self.change_password_btn = QPushButton(" Đổi mật khẩu")
        self.change_password_btn.setFixedSize(166, 36)
        self.change_password_btn.setIconSize(QSize(17, 17))
        self.change_password_btn.setCursor(Qt.PointingHandCursor)
        self.change_password_btn.clicked.connect(self._handle_change_password)
        pwd_row.addWidget(pwd_label)
        pwd_row.addStretch()
        pwd_row.addWidget(self.change_password_btn)
        policy_layout.addLayout(pwd_row)

        policy_layout.addStretch()

        self.save_btn = QPushButton("Lưu")
        self.save_btn.setObjectName("primaryBtn")
        self.save_btn.setIcon(get_ui_icon("check", color="#FFFFFF", size=17))
        self.save_btn.setIconSize(QSize(17, 17))
        self.save_btn.clicked.connect(self._save_settings)
        policy_layout.addWidget(self.save_btn, alignment=Qt.AlignRight)

        self.tabs.addTab(policy_tab, "Chung")

        # Tab 2: Activity History
        audit_tab = QWidget()
        audit_layout = QVBoxLayout(audit_tab)
        self.audit_table = QTableWidget()
        self.audit_table.setColumnCount(4)
        self.audit_table.setHorizontalHeaderLabels(["Thời gian", "Hoạt động", "Chi tiết", "Trạng thái"])
        self.audit_table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.audit_table.setSelectionBehavior(QTableWidget.SelectRows)
        audit_layout.addWidget(self.audit_table)
        self.tabs.addTab(audit_tab, "Lịch sử")

        main_layout.addWidget(self.tabs)

        # Dialog Buttons
        btn_row = QHBoxLayout()
        btn_row.addStretch()
        self.close_btn = QPushButton("Đóng")
        self.close_btn.setIconSize(QSize(16, 16))
        self.close_btn.clicked.connect(self.accept)
        btn_row.addWidget(self.close_btn)
        main_layout.addLayout(btn_row)
        self.refresh_theme_icons(self._theme)

    def refresh_theme_icons(self, theme: str = "dark") -> None:
        self._theme = normalize_theme(theme)
        p = get_theme_palette(self._theme)
        self.reenroll_face_btn.setIcon(get_ui_icon("camera", color=p["icon"], size=17))
        self.change_password_btn.setIcon(get_ui_icon("key", color=p["icon"], size=17))
        self.close_btn.setIcon(get_ui_icon("x", color=p["icon"], size=16))
        self.theme_combo.setItemIcon(0, get_ui_icon("moon", color=p["icon"], size=15))
        self.theme_combo.setItemIcon(1, get_ui_icon("sun", color=p["icon"], size=15))
        self.tabs.setTabIcon(0, get_ui_icon("settings", color=p["icon_muted"], size=15))
        self.tabs.setTabIcon(1, get_ui_icon("clock", color=p["icon_muted"], size=15))

    def _on_theme_combo_activated(self, index: int) -> None:
        selected_theme = normalize_theme(self.theme_combo.itemData(index))
        self.settings_repo.set_setting("theme", selected_theme)
        self.refresh_theme_icons(selected_theme)
        self.theme_changed.emit(selected_theme)

    def _load_current_settings(self) -> None:
        auto_lock_sec = self.settings_repo.get_setting("auto_lock_seconds", str(self.session_manager.auto_lock_timeout_sec))
        idx = self.lock_combo.findData(auto_lock_sec)
        if idx >= 0:
            self.lock_combo.setCurrentIndex(idx)

        max_failed = self.settings_repo.get_setting("max_failed_attempts", str(self.session_manager.max_failed_attempts))
        idx_attempt = self.attempt_combo.findData(max_failed)
        if idx_attempt >= 0:
            self.attempt_combo.setCurrentIndex(idx_attempt)

        saved_theme = normalize_theme(self.settings_repo.get_setting("theme", self._theme))
        idx_theme = self.theme_combo.findData(saved_theme)
        if idx_theme >= 0:
            self.theme_combo.setCurrentIndex(idx_theme)

        self._refresh_audit_logs()

    def _refresh_audit_logs(self) -> None:
        conn = self.db_manager.get_connection()
        cursor = conn.cursor()
        cursor.execute("SELECT timestamp, event_type, details, status FROM audit_logs ORDER BY id DESC LIMIT 50")
        rows = cursor.fetchall()

        self.audit_table.setRowCount(len(rows))
        for r_idx, row in enumerate(rows):
            for c_idx in range(4):
                item = QTableWidgetItem(str(row[c_idx]))
                item.setFlags(item.flags() & ~Qt.ItemIsEditable)
                self.audit_table.setItem(r_idx, c_idx, item)

    def _save_settings(self) -> None:
        timeout_sec = int(self.lock_combo.currentData())
        max_attempts = int(self.attempt_combo.currentData())
        selected_theme = normalize_theme(self.theme_combo.currentData())

        self.session_manager.auto_lock_timeout_sec = timeout_sec
        self.session_manager.max_failed_attempts = max_attempts

        self.settings_repo.set_setting("auto_lock_seconds", str(timeout_sec))
        self.settings_repo.set_setting("max_failed_attempts", str(max_attempts))
        self.settings_repo.set_setting("theme", selected_theme)

        self.refresh_theme_icons(selected_theme)
        self.theme_changed.emit(selected_theme)

        QMessageBox.information(self, "Hoàn tất", "Đã lưu cài đặt.")

    def _handle_reenroll_face(self) -> None:
        if self.key_manager is None or not self.key_manager.is_unlocked:
            QMessageBox.warning(
                self,
                "Không thể thực hiện",
                "Kho hiện chưa được mở khóa.",
            )
            return

        if self.face_engine is None:
            self.face_engine = FaceEngine()

        confirm = QMessageBox.question(
            self,
            "Đổi khuôn mặt",
            "Thay thế khuôn mặt mở khóa hiện tại bằng khuôn mặt mới?",
            QMessageBox.Yes | QMessageBox.No,
            QMessageBox.Yes,
        )
        if confirm != QMessageBox.Yes:
            return

        dlg = ReEnrollFaceDialog(
            face_engine=self.face_engine,
            key_manager=self.key_manager,
            db_manager=self.db_manager,
            anti_spoof_engine=self.anti_spoof_engine,
            parent=self,
            theme=self._theme,
        )
        if dlg.exec() == QDialog.Accepted:
            self._refresh_audit_logs()

    def _handle_change_password(self) -> None:
        if self.key_manager is None or not self.key_manager.is_unlocked:
            QMessageBox.warning(
                self,
                "Không thể thực hiện",
                "Kho hiện chưa được mở khóa.",
            )
            return

        dlg = ChangePasswordDialog(
            key_manager=self.key_manager,
            db_manager=self.db_manager,
            parent=self,
            theme=self._theme,
        )
        if dlg.exec() == QDialog.Accepted:
            self._refresh_audit_logs()

