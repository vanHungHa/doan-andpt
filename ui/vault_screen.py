"""
Main Vault Library Screen.
Gallery view with encrypted thumbnails, album sidebar, search/filter,
import/export workflows, and instant lock.
"""
from __future__ import annotations

import os
from typing import Optional, List

from PySide6.QtWidgets import (
    QWidget,
    QVBoxLayout,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QLineEdit,
    QComboBox,
    QScrollArea,
    QGridLayout,
    QFrame,
    QListWidget,
    QListWidgetItem,
    QFileDialog,
    QMessageBox,
    QInputDialog,
    QMenu,
)
from PySide6.QtCore import Qt, Signal, QSize
from PySide6.QtGui import QPixmap, QImage, QIcon, QAction

from auth.anti_spoof import AntiSpoofEngine
from auth.face_engine import FaceEngine
from auth.session import SessionManager
from database.db_manager import DBManager
from database.repositories import MediaItem, Album
from media.player import MediaPlaybackManager
from ui.viewer_dialog import ViewerDialog
from ui.settings_dialog import SettingsDialog
from vault.vault_service import VaultService, UnsupportedFileTypeError, IntegrityVerificationError


class MediaThumbnailCard(QFrame):
    """
    Thumbnail card representing an encrypted media item in the gallery.
    """
    card_clicked = Signal(MediaItem)
    card_double_clicked = Signal(MediaItem)
    action_triggered = Signal(str, MediaItem)  # action_name, item

    def __init__(self, item: MediaItem, thumb_bytes: Optional[bytes], parent: Optional[QWidget] = None):
        super().__init__(parent)
        self.item = item
        self.setObjectName("mediaCard")
        self.setFixedSize(190, 240)
        self.setCursor(Qt.PointingHandCursor)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(8, 8, 8, 8)
        layout.setSpacing(6)

        # Thumbnail Container
        self.thumb_label = QLabel()
        self.thumb_label.setFixedSize(174, 150)
        self.thumb_label.setStyleSheet("background-color: #0F1115; border-radius: 6px;")
        self.thumb_label.setAlignment(Qt.AlignCenter)

        if thumb_bytes:
            qimg = QImage.fromData(thumb_bytes)
            if not qimg.isNull():
                pixmap = QPixmap.fromImage(qimg)
                self.thumb_label.setPixmap(pixmap.scaled(
                    self.thumb_label.size(), Qt.KeepAspectRatio, Qt.SmoothTransformation
                ))
            else:
                self.thumb_label.setText("📷")
        else:
            self.thumb_label.setText("🎬" if "video" in self.item.mime_type else "📷")
            self.thumb_label.setStyleSheet("font-size: 32px; background-color: #0F1115; border-radius: 6px;")

        layout.addWidget(self.thumb_label)

        # File name
        self.name_label = QLabel(self.item.display_name)
        self.name_label.setToolTip(self.item.display_name)
        self.name_label.setStyleSheet("font-weight: 600; font-size: 12px; color: #F8FAFC;")
        layout.addWidget(self.name_label)

        # Details: Size & Type
        size_mb = self.item.file_size / (1024 * 1024)
        size_str = f"{size_mb:.2f} MB" if size_mb >= 0.1 else f"{self.item.file_size / 1024:.1f} KB"
        type_str = "Video" if "video" in self.item.mime_type else "Ảnh"
        self.details_label = QLabel(f"{type_str} • {size_str}")
        self.details_label.setStyleSheet("color: #94A3B8; font-size: 11px;")
        layout.addWidget(self.details_label)

    def mousePressEvent(self, event):
        if event.button() == Qt.LeftButton:
            self.card_clicked.emit(self.item)
        elif event.button() == Qt.RightButton:
            self._show_context_menu(event.globalPosition().toPoint())
        super().mousePressEvent(event)

    def mouseDoubleClickEvent(self, event):
        if event.button() == Qt.LeftButton:
            self.card_double_clicked.emit(self.item)
        super().mouseDoubleClickEvent(event)

    def _show_context_menu(self, pos):
        menu = QMenu(self)
        menu.setStyleSheet("background-color: #181A20; color: #FFFFFF; border: 1px solid #2E3440;")

        view_act = menu.addAction("👁 Xem tệp")
        rename_act = menu.addAction("✏️ Đổi tên")
        album_act = menu.addAction("📁 Chuyển Album")
        export_act = menu.addAction("💾 Xuất ra máy tính")
        menu.addSeparator()
        delete_act = menu.addAction("🗑 Xóa vĩnh viễn")

        action = menu.exec(pos)
        if action == view_act:
            self.action_triggered.emit("VIEW", self.item)
        elif action == rename_act:
            self.action_triggered.emit("RENAME", self.item)
        elif action == album_act:
            self.action_triggered.emit("MOVE_ALBUM", self.item)
        elif action == export_act:
            self.action_triggered.emit("EXPORT", self.item)
        elif action == delete_act:
            self.action_triggered.emit("DELETE", self.item)


class VaultScreen(QWidget):
    """
    Main gallery view inside the unlocked vault.
    """
    request_lock = Signal()

    def __init__(
        self,
        vault_service: VaultService,
        session_manager: SessionManager,
        playback_manager: MediaPlaybackManager,
        parent: Optional[QWidget] = None,
        face_engine: Optional[FaceEngine] = None,
        anti_spoof_engine: Optional[AntiSpoofEngine] = None,
    ):
        super().__init__(parent)
        self.vault_service = vault_service
        self.session_manager = session_manager
        self.playback_manager = playback_manager
        self.face_engine = face_engine
        self.anti_spoof_engine = anti_spoof_engine

        self.current_album_id: Optional[int] = None
        self._init_ui()

    def _init_ui(self) -> None:
        main_layout = QHBoxLayout(self)
        main_layout.setContentsMargins(0, 0, 0, 0)
        main_layout.setSpacing(0)

        # 1. Left Sidebar
        sidebar = QFrame()
        sidebar.setObjectName("sidebar")
        sidebar.setFixedWidth(240)
        sidebar_layout = QVBoxLayout(sidebar)
        sidebar_layout.setContentsMargins(14, 16, 14, 16)
        sidebar_layout.setSpacing(10)

        app_brand = QLabel("🛡️ PRIVATE VAULT")
        app_brand.setStyleSheet("font-size: 15px; font-weight: bold; color: #38BDF8; letter-spacing: 1px;")
        sidebar_layout.addWidget(app_brand)

        sidebar_layout.addSpacing(10)
        album_sec = QLabel("ALBUM & DANH MỤC")
        album_sec.setObjectName("sectionTitle")
        sidebar_layout.addWidget(album_sec)

        self.album_list = QListWidget()
        self.album_list.setObjectName("albumList")
        self.album_list.itemClicked.connect(self._on_album_selected)
        sidebar_layout.addWidget(self.album_list)

        new_album_btn = QPushButton("➕ Tạo Album mới")
        new_album_btn.clicked.connect(self._handle_create_album)
        sidebar_layout.addWidget(new_album_btn)

        sidebar_layout.addStretch()

        # Settings and Lock buttons on sidebar bottom
        settings_btn = QPushButton("⚙️ Cài đặt bảo mật")
        settings_btn.clicked.connect(self._open_settings)
        sidebar_layout.addWidget(settings_btn)

        self.lock_btn = QPushButton("🔒 KHÓA KHO NGAY")
        self.lock_btn.setObjectName("dangerBtn")
        self.lock_btn.clicked.connect(self.request_lock.emit)
        sidebar_layout.addWidget(self.lock_btn)

        main_layout.addWidget(sidebar)

        # 2. Right Content Area
        content = QWidget()
        content_layout = QVBoxLayout(content)
        content_layout.setContentsMargins(24, 16, 24, 16)
        content_layout.setSpacing(14)

        # Top Bar: Search, Filters, Import
        top_bar = QHBoxLayout()
        top_bar.setSpacing(12)

        self.search_input = QLineEdit()
        self.search_input.setPlaceholderText("🔍 Tìm kiếm theo tên tệp...")
        self.search_input.setFixedWidth(260)
        self.search_input.textChanged.connect(self._apply_filters)
        top_bar.addWidget(self.search_input)

        self.type_filter = QComboBox()
        self.type_filter.addItem("Tất cả định dạng", "")
        self.type_filter.addItem("Chỉ hình ảnh", "image")
        self.type_filter.addItem("Chỉ video", "video")
        self.type_filter.currentIndexChanged.connect(self._apply_filters)
        top_bar.addWidget(self.type_filter)

        self.sort_combo = QComboBox()
        self.sort_combo.addItem("Mới nhập nhất", "imported_at DESC")
        self.sort_combo.addItem("Cũ nhất", "imported_at ASC")
        self.sort_combo.addItem("Tên A-Z", "display_name ASC")
        self.sort_combo.addItem("Dung lượng lớn", "file_size DESC")
        self.sort_combo.currentIndexChanged.connect(self._apply_filters)
        top_bar.addWidget(self.sort_combo)

        top_bar.addStretch()

        self.import_btn = QPushButton("➕ Nhập tệp vào kho")
        self.import_btn.setObjectName("primaryBtn")
        self.import_btn.clicked.connect(self._handle_import)
        top_bar.addWidget(self.import_btn)

        content_layout.addLayout(top_bar)

        # Current view header info
        self.gallery_title = QLabel("Tất cả ảnh & video")
        self.gallery_title.setStyleSheet("font-size: 16px; font-weight: bold; color: #FFFFFF;")
        content_layout.addWidget(self.gallery_title)

        # Gallery Scroll Area
        self.scroll_area = QScrollArea()
        self.scroll_area.setWidgetResizable(True)
        self.scroll_area.setStyleSheet("border: none; background-color: transparent;")

        self.gallery_container = QWidget()
        self.gallery_grid = QGridLayout(self.gallery_container)
        self.gallery_grid.setAlignment(Qt.AlignTop | Qt.AlignLeft)
        self.gallery_grid.setSpacing(16)
        self.scroll_area.setWidget(self.gallery_container)

        content_layout.addWidget(self.scroll_area)

        # Bottom status bar
        self.status_bar_label = QLabel("0 tệp • Kho dữ liệu được bảo vệ an toàn")
        self.status_bar_label.setStyleSheet("color: #64748B; font-size: 12px; padding-top: 4px;")
        content_layout.addWidget(self.status_bar_label)

        main_layout.addWidget(content)

    def refresh_library(self) -> None:
        """Reloads albums and media grid from database."""
        self._load_albums()
        self._apply_filters()

    def _load_albums(self) -> None:
        self.album_list.clear()

        # Item 0: All files
        all_item = QListWidgetItem("🖼️ Tất cả ảnh & video")
        all_item.setData(Qt.UserRole, None)
        self.album_list.addItem(all_item)

        # User albums
        albums = self.vault_service.album_repo.list_albums()
        for alb in albums:
            item = QListWidgetItem(f"📁 {alb.name} ({alb.item_count})")
            item.setData(Qt.UserRole, alb.id)
            self.album_list.addItem(item)

        # Reselect current album
        self.album_list.setCurrentRow(0)

    def _on_album_selected(self, list_item: QListWidgetItem) -> None:
        self.current_album_id = list_item.data(Qt.UserRole)
        self.gallery_title.setText(list_item.text())
        self._apply_filters()

    def _apply_filters(self) -> None:
        search_query = self.search_input.text().strip()
        mime_filter = self.type_filter.currentData()
        sort_by = self.sort_combo.currentData()

        items = self.vault_service.media_repo.list_media(
            album_id=self.current_album_id,
            search_query=search_query,
            mime_filter=mime_filter,
            sort_by=sort_by,
        )

        # Clear existing grid
        while self.gallery_grid.count():
            child = self.gallery_grid.takeAt(0)
            if child.widget():
                child.widget().deleteLater()

        # Populate grid
        columns = 4
        for idx, item in enumerate(items):
            row = idx // columns
            col = idx % columns

            thumb_bytes = self.vault_service.get_thumbnail_bytes(item)
            card = MediaThumbnailCard(item, thumb_bytes)
            card.card_double_clicked.connect(self._open_viewer)
            card.action_triggered.connect(self._handle_card_action)

            self.gallery_grid.addWidget(card, row, col)

        # Update status
        total_size = sum(i.file_size for i in items)
        size_mb = total_size / (1024 * 1024)
        self.status_bar_label.setText(
            f"Hiển thị {len(items)} tệp • Tổng dung lượng: {size_mb:.2f} MB • Mã hóa AES-256-GCM"
        )

    def _open_viewer(self, item: MediaItem) -> None:
        dialog = ViewerDialog(item, self.vault_service, self.playback_manager, self)
        dialog.exec()

    def _handle_card_action(self, action: str, item: MediaItem) -> None:
        if action == "VIEW":
            self._open_viewer(item)

        elif action == "RENAME":
            new_name, ok = QInputDialog.getText(
                self, "Đổi tên tệp", "Nhập tên mới:", text=item.display_name
            )
            if ok and new_name.strip():
                self.vault_service.rename_file(item.file_uuid, new_name.strip())
                self._apply_filters()

        elif action == "MOVE_ALBUM":
            albums = self.vault_service.album_repo.list_albums()
            album_names = ["(Không nằm trong Album)"] + [a.name for a in albums]
            choice, ok = QInputDialog.getItem(
                self, "Chuyển Album", "Chọn Album đích:", album_names, 0, False
            )
            if ok:
                target_album_id = None
                for a in albums:
                    if a.name == choice:
                        target_album_id = a.id
                        break
                self.vault_service.move_to_album(item.file_uuid, target_album_id)
                self.refresh_library()

        elif action == "EXPORT":
            confirm = QMessageBox.warning(
                self,
                "Cảnh báo xuất tệp",
                f"Tệp '{item.display_name}' sẽ được giải mã và lưu ra ngoài ổ đĩa máy tính.\n"
                "Sau khi xuất, tệp sẽ KHÔNG còn được kho dữ liệu bảo vệ!\n\n"
                "Bạn có muốn tiếp tục?",
                QMessageBox.Yes | QMessageBox.No,
                QMessageBox.No,
            )
            if confirm == QMessageBox.Yes:
                dest_dir = QFileDialog.getExistingDirectory(self, "Chọn thư mục lưu tệp")
                if dest_dir:
                    try:
                        out = self.vault_service.export_file(item.file_uuid, dest_dir)
                        QMessageBox.information(self, "Thành công", f"Đã xuất tệp thành công:\n{out}")
                    except Exception as e:
                        QMessageBox.critical(self, "Lỗi xuất", f"Không thể xuất tệp: {str(e)}")

        elif action == "DELETE":
            confirm = QMessageBox.question(
                self,
                "Xác nhận xóa vĩnh viễn",
                f"Bạn có chắc chắn muốn xóa tệp '{item.display_name}'?\n"
                "Dữ liệu đã mã hóa sẽ bị xóa vĩnh viễn và không thể khôi phục!",
                QMessageBox.Yes | QMessageBox.No,
                QMessageBox.No,
            )
            if confirm == QMessageBox.Yes:
                self.vault_service.delete_file(item.file_uuid)
                self.refresh_library()

    def _handle_import(self) -> None:
        file_paths, _ = QFileDialog.getOpenFileNames(
            self,
            "Chọn ảnh hoặc video cần nhập vào kho bảo mật",
            "",
            "Media Files (*.jpg *.jpeg *.png *.bmp *.webp *.gif *.mp4 *.mkv *.avi *.mov *.wmv *.webm)",
        )
        if not file_paths:
            return

        delete_choice = QMessageBox.question(
            self,
            "Tùy chọn tệp nguồn",
            "Bạn có muốn xóa tệp gốc sau khi đã mã hóa và kiểm tra toàn vẹn thành công không?\n"
            "(Khuyến nghị: Chọn 'Yes' để đảm bảo tệp riêng tư không còn tồn tại ở dạng rõ trên ổ cứng)",
            QMessageBox.Yes | QMessageBox.No,
            QMessageBox.No,
        )
        delete_original = (delete_choice == QMessageBox.Yes)

        imported_count = 0
        errors = []

        for fpath in file_paths:
            try:
                self.vault_service.import_file(
                    fpath,
                    album_id=self.current_album_id,
                    delete_original=delete_original,
                )
                imported_count += 1
            except Exception as e:
                errors.append(f"{os.path.basename(fpath)}: {str(e)}")

        self.refresh_library()

        if errors:
            msg = f"Đã nhập thành công {imported_count} tệp.\nCó {len(errors)} lỗi xảy ra:\n" + "\n".join(errors[:5])
            QMessageBox.warning(self, "Kết quả nhập", msg)
        else:
            QMessageBox.information(
                self, "Hoàn tất", f"Đã mã hóa và nhập an toàn {imported_count} tệp vào kho!"
            )

    def _handle_create_album(self) -> None:
        name, ok = QInputDialog.getText(self, "Tạo Album mới", "Nhập tên Album:")
        if ok and name.strip():
            try:
                self.vault_service.album_repo.create_album(name.strip())
                self._load_albums()
            except Exception as e:
                QMessageBox.warning(self, "Lỗi tạo Album", f"Không thể tạo album: {str(e)}")

    def _open_settings(self) -> None:
        dialog = SettingsDialog(
            self.session_manager,
            self.vault_service.db_manager,
            self,
            key_manager=self.vault_service.key_manager,
            face_engine=self.face_engine,
            anti_spoof_engine=self.anti_spoof_engine,
        )
        dialog.exec()

