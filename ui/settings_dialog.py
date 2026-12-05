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
from PySide6.QtCore import Qt
from PySide6.QtGui import QImage, QPixmap

from auth.anti_spoof import AntiSpoofEngine
from auth.face_engine import FaceEngine
from auth.session import SessionManager
from crypto.key_manager import KeyManager
from crypto.secure_memory import zero_memory
from database.db_manager import DBManager
from database.repositories import (
    SettingsRepository,
    AuditLogRepository,
    BiometricRepository,
)
from ui.camera_worker import RegisterCameraWorker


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
    ):
        super().__init__(parent)
        self.face_engine = face_engine
        self.key_manager = key_manager
        self.db_manager = db_manager
        self.anti_spoof_engine = anti_spoof_engine

        self._camera_worker: Optional[RegisterCameraWorker] = None
        self._retiring_workers: list = []
        self._candidate_face_embedding: Optional[np.ndarray] = None

        self.setWindowTitle("Thu nhận & Tạo lại dữ liệu khuôn mặt mới")
        self.setFixedSize(560, 560)
        self._init_ui()

    def _init_ui(self) -> None:
        layout = QVBoxLayout(self)
        layout.setContentsMargins(24, 20, 24, 20)
        layout.setSpacing(12)

        title = QLabel("THU NHẬN KHUÔN MẶT MỚI")
        title.setObjectName("headerTitle")
        title.setAlignment(Qt.AlignCenter)
        layout.addWidget(title)

        desc = QLabel(
            "Nhìn thẳng vào camera trong điều kiện đủ ánh sáng (cách tối thiểu 25 cm). "
            "Dữ liệu mới sẽ được mã hóa AES-256-GCM và thay thế dữ liệu khuôn mặt cũ."
        )
        desc.setWordWrap(True)
        desc.setStyleSheet("color: #94A3B8; font-size: 12px;")
        desc.setAlignment(Qt.AlignCenter)
        layout.addWidget(desc)

        self.video_label = QLabel("Đang kết nối Camera...")
        self.video_label.setObjectName("webcamView")
        self.video_label.setFixedSize(480, 360)
        self.video_label.setAlignment(Qt.AlignCenter)
        layout.addWidget(self.video_label, alignment=Qt.AlignCenter)

        self.capture_status = QLabel("Đang chuẩn bị camera...")
        self.capture_status.setStyleSheet("color: #38BDF8; font-size: 13px; font-weight: 500;")
        self.capture_status.setAlignment(Qt.AlignCenter)
        layout.addWidget(self.capture_status)

        btn_row = QHBoxLayout()
        self.save_face_btn = QPushButton("✅ Lưu dữ liệu khuôn mặt mới")
        self.save_face_btn.setObjectName("primaryBtn")
        self.save_face_btn.setFixedHeight(40)
        self.save_face_btn.setEnabled(False)
        self.save_face_btn.clicked.connect(self._save_new_face)
        btn_row.addWidget(self.save_face_btn)

        self.cancel_btn = QPushButton("Hủy")
        self.cancel_btn.setFixedHeight(40)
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
                "Thành công",
                "Đã thu nhận và cập nhật dữ liệu khuôn mặt mới thành công!\n"
                "Lần mở khóa tiếp theo sẽ sử dụng dữ liệu khuôn mặt này.",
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


class SettingsDialog(QDialog):
    """
    Security settings, biometric re-enrollment, and audit viewer.
    """
    def __init__(
        self,
        session_manager: SessionManager,
        db_manager: DBManager,
        parent: Optional[QWidget] = None,
        key_manager: Optional[KeyManager] = None,
        face_engine: Optional[FaceEngine] = None,
        anti_spoof_engine: Optional[AntiSpoofEngine] = None,
    ):
        super().__init__(parent)
        self.session_manager = session_manager
        self.db_manager = db_manager
        self.key_manager = key_manager
        self.face_engine = face_engine
        self.anti_spoof_engine = anti_spoof_engine
        self.settings_repo = SettingsRepository(self.db_manager)
        self.audit_repo = AuditLogRepository(self.db_manager)

        self.setWindowTitle("Cài đặt bảo mật & Quản trị kho")
        self.resize(680, 560)

        self._init_ui()
        self._load_current_settings()

    def _init_ui(self) -> None:
        main_layout = QVBoxLayout(self)
        main_layout.setContentsMargins(20, 20, 20, 20)
        main_layout.setSpacing(16)

        title = QLabel("CÀI ĐẶT BẢO MẬT & CHÍNH SÁCH KHO DỮ LIỆU")
        title.setObjectName("headerTitle")
        main_layout.addWidget(title)

        self.tabs = QTabWidget()

        # Tab 1: General & Timeout Policies
        policy_tab = QWidget()
        policy_layout = QVBoxLayout(policy_tab)
        policy_layout.setSpacing(16)

        # Auto-lock
        lock_row = QHBoxLayout()
        lock_label = QLabel("Tự động khóa kho khi không hoạt động:")
        lock_label.setStyleSheet("font-weight: 500;")
        self.lock_combo = QComboBox()
        self.lock_combo.addItem("1 phút", "60")
        self.lock_combo.addItem("3 phút", "180")
        self.lock_combo.addItem("5 phút (Khuyến nghị)", "300")
        self.lock_combo.addItem("10 phút", "600")
        self.lock_combo.addItem("15 phút", "900")
        self.lock_combo.addItem("30 phút", "1800")
        lock_row.addWidget(lock_label)
        lock_row.addStretch()
        lock_row.addWidget(self.lock_combo)
        policy_layout.addLayout(lock_row)

        # Max failed attempts
        attempt_row = QHBoxLayout()
        attempt_label = QLabel("Số lần xác thực thất bại tối đa trước khi tạm khóa:")
        attempt_label.setStyleSheet("font-weight: 500;")
        self.attempt_combo = QComboBox()
        self.attempt_combo.addItem("3 lần (Nghiêm ngặt)", "3")
        self.attempt_combo.addItem("5 lần (Mặc định)", "5")
        self.attempt_combo.addItem("10 lần", "10")
        attempt_row.addWidget(attempt_label)
        attempt_row.addStretch()
        attempt_row.addWidget(self.attempt_combo)
        policy_layout.addLayout(attempt_row)

        # Info Box
        info_box = QLabel(
            "ℹ️ Khi người dùng không thao tác chuột/bàn phím trong khoảng thời gian trên, "
            "hệ thống sẽ tự động khóa kho và xóa toàn bộ khóa mã hóa khỏi bộ nhớ RAM."
        )
        info_box.setWordWrap(True)
        info_box.setStyleSheet("color: #94A3B8; background-color: #181A20; padding: 12px; border-radius: 6px;")
        policy_layout.addWidget(info_box)

        # Face Re-Enrollment Section
        bio_box = QFrame()
        bio_box.setStyleSheet(
            "QFrame { background-color: #181A20; border: 1px solid #2E3440; border-radius: 8px; }"
        )
        bio_layout = QVBoxLayout(bio_box)
        bio_layout.setContentsMargins(14, 12, 14, 12)
        bio_layout.setSpacing(8)

        bio_title = QLabel("Xác thực khuôn mặt (Sinh trắc học)")
        bio_title.setStyleSheet("font-weight: 600; font-size: 13px; color: #38BDF8; border: none;")
        bio_layout.addWidget(bio_title)

        bio_desc = QLabel(
            "Thu nhận và tạo lại dữ liệu khuôn mặt mới để thay thế hồ sơ khuôn mặt cũ. "
            "Toàn bộ tệp đã mã hóa và Mật khẩu dự phòng hiện tại vẫn được giữ nguyên."
        )
        bio_desc.setWordWrap(True)
        bio_desc.setStyleSheet("color: #94A3B8; font-size: 12px; border: none;")
        bio_layout.addWidget(bio_desc)

        self.reenroll_face_btn = QPushButton("📸 Thu nhận & Tạo lại dữ liệu khuôn mặt mới")
        self.reenroll_face_btn.setFixedHeight(38)
        self.reenroll_face_btn.setCursor(Qt.PointingHandCursor)
        self.reenroll_face_btn.clicked.connect(self._handle_reenroll_face)
        bio_layout.addWidget(self.reenroll_face_btn, alignment=Qt.AlignLeft)

        policy_layout.addWidget(bio_box)

        policy_layout.addStretch()

        save_btn = QPushButton("Lưu cài đặt")
        save_btn.setObjectName("primaryBtn")
        save_btn.clicked.connect(self._save_settings)
        policy_layout.addWidget(save_btn, alignment=Qt.AlignRight)

        self.tabs.addTab(policy_tab, "Chính sách & Khuôn mặt")

        # Tab 2: Audit Logs
        audit_tab = QWidget()
        audit_layout = QVBoxLayout(audit_tab)
        self.audit_table = QTableWidget()
        self.audit_table.setColumnCount(4)
        self.audit_table.setHorizontalHeaderLabels(["Thời gian", "Sự kiện", "Chi tiết", "Trạng thái"])
        self.audit_table.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
        self.audit_table.setSelectionBehavior(QTableWidget.SelectRows)
        audit_layout.addWidget(self.audit_table)
        self.tabs.addTab(audit_tab, "Nhật ký bảo mật (Audit)")

        # Tab 3: Backup & Security Limits
        backup_tab = QWidget()
        backup_layout = QVBoxLayout(backup_tab)
        backup_text = QTextEdit()
        backup_text.setReadOnly(True)
        backup_text.setHtml("""
        <h3 style="color: #38BDF8;">HƯỚNG DẪN SAO LƯU & GIỚI HẠN BẢO MẬT</h3>
        <p><b>1. Cơ chế sao lưu kho dữ liệu:</b><br/>
        Để sao lưu kho, hãy sao chép toàn bộ thư mục <code>vault_store/</code> bao gồm:
        <ul>
            <li><code>vault.keys</code>: Chứa Master Key được mã hóa bởi DPAPI.</li>
            <li><code>vault.db</code>: Cơ sở dữ liệu SQLite mã hóa toàn bộ trang bằng SQLCipher.</li>
            <li><code>files/*.enc</code>: Các tệp đa phương tiện đã mã hóa AES-256-GCM.</li>
        </ul>
        <i>Lưu ý:</i> Vì <code>vault.keys</code> được bảo vệ bởi Windows DPAPI của tài khoản hiện tại, nếu chuyển sang máy khác, bạn cần nhập <b>Mật khẩu dự phòng</b> đã đăng ký để khôi phục quyền truy cập.</p>

        <p><b>2. Giới hạn bảo vệ đối với Quản trị viên Windows:</b><br/>
        Ứng dụng được thiết kế để bảo vệ tối đa dữ liệu khi lưu trữ (Data-at-Rest) và khi thiết bị bị đánh cắp.<br/>
        Tuy nhiên, không có ứng dụng chạy trên Windows nào có thể chống lại một Quản trị viên có toàn quyền kiểm soát hệ điều hành (với khả năng đọc RAM tiến trình, chèn mã độc vào Kernel, hook API màn hình khi kho đang mở).<br/>
        Nếu cần mức độ cô lập tuyệt đối trước cả tài khoản quản trị viên máy tính, hãy sử dụng giải pháp phần cứng bảo mật độc lập (Hardware Security Module).</p>
        """)
        backup_layout.addWidget(backup_text)
        self.tabs.addTab(backup_tab, "Sao lưu & Cảnh báo")

        main_layout.addWidget(self.tabs)

        # Dialog Buttons
        btn_row = QHBoxLayout()
        btn_row.addStretch()
        close_btn = QPushButton("Đóng")
        close_btn.clicked.connect(self.accept)
        btn_row.addWidget(close_btn)
        main_layout.addLayout(btn_row)

    def _load_current_settings(self) -> None:
        auto_lock_sec = self.settings_repo.get_setting("auto_lock_seconds", str(self.session_manager.auto_lock_timeout_sec))
        idx = self.lock_combo.findData(auto_lock_sec)
        if idx >= 0:
            self.lock_combo.setCurrentIndex(idx)

        max_failed = self.settings_repo.get_setting("max_failed_attempts", str(self.session_manager.max_failed_attempts))
        idx_attempt = self.attempt_combo.findData(max_failed)
        if idx_attempt >= 0:
            self.attempt_combo.setCurrentIndex(idx_attempt)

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

        self.session_manager.auto_lock_timeout_sec = timeout_sec
        self.session_manager.max_failed_attempts = max_attempts

        self.settings_repo.set_setting("auto_lock_seconds", str(timeout_sec))
        self.settings_repo.set_setting("max_failed_attempts", str(max_attempts))

        QMessageBox.information(self, "Thành công", "Đã cập nhật chính sách bảo mật thành công.")

    def _handle_reenroll_face(self) -> None:
        if self.key_manager is None or not self.key_manager.is_unlocked:
            QMessageBox.warning(
                self,
                "Không thể thực hiện",
                "Kho dữ liệu chưa được mở khóa đầy đủ hoặc thiếu KeyManager.",
            )
            return

        if self.face_engine is None:
            self.face_engine = FaceEngine()

        confirm = QMessageBox.question(
            self,
            "Xác nhận tạo lại dữ liệu khuôn mặt",
            "Bạn có muốn thu nhận và tạo lại dữ liệu khuôn mặt mới không?\n"
            "Dữ liệu khuôn mặt cũ sẽ được thay thế sau khi bạn chụp và lưu khuôn mặt mới.",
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
        )
        if dlg.exec() == QDialog.Accepted:
            self._refresh_audit_logs()

