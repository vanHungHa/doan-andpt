"""
Settings and Security Policy Management Dialog.
Configures auto-lock timers, brute force thresholds, audit logs, and backup guidance.
"""
from __future__ import annotations

from typing import Optional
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
)
from PySide6.QtCore import Qt

from auth.session import SessionManager
from database.db_manager import DBManager
from database.repositories import SettingsRepository, AuditLogRepository


class SettingsDialog(QDialog):
    """
    Security settings and audit viewer.
    """
    def __init__(
        self,
        session_manager: SessionManager,
        db_manager: DBManager,
        parent: Optional[QWidget] = None,
    ):
        super().__init__(parent)
        self.session_manager = session_manager
        self.db_manager = db_manager
        self.settings_repo = SettingsRepository(self.db_manager)
        self.audit_repo = AuditLogRepository(self.db_manager)

        self.setWindowTitle("Cài đặt bảo mật & Quản trị kho")
        self.resize(680, 520)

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

        policy_layout.addStretch()

        save_btn = QPushButton("Lưu cài đặt")
        save_btn.setObjectName("primaryBtn")
        save_btn.clicked.connect(self._save_settings)
        policy_layout.addWidget(save_btn, alignment=Qt.AlignRight)

        self.tabs.addTab(policy_tab, "Chính sách khóa")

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
        <i>Lưu ý:</i> Vì <code>vault.keys</code> được bảo vệ bởi Windows DPAPI của tài khoản hiện tại, nếu chuyển sang máy khác, bạn cần nhập <b>Master PIN</b> đã đăng ký ban đầu để khôi phục quyền truy cập.</p>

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

