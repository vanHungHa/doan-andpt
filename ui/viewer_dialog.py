"""
Modal Media Viewer Dialog for high-resolution images and video playback.
Includes playback controls and ephemeral decrypted stream cleanup upon dialog close.
"""
from __future__ import annotations

import os
from typing import Optional

from PySide6.QtWidgets import (
    QDialog,
    QVBoxLayout,
    QHBoxLayout,
    QLabel,
    QPushButton,
    QSlider,
    QStackedWidget,
    QWidget,
    QFileDialog,
    QMessageBox,
)
from PySide6.QtCore import Qt, QUrl, QTime, QLoggingCategory, QSize
from PySide6.QtGui import QPixmap, QIcon
from PySide6.QtMultimedia import QMediaPlayer, QAudioOutput
from PySide6.QtMultimediaWidgets import QVideoWidget

from database.repositories import MediaItem
from media.player import MediaPlaybackManager
from ui.icon_helper import get_ui_icon, get_ui_pixmap
from ui.styles import get_theme_palette
from vault.vault_service import VaultService


class ViewerDialog(QDialog):
    """
    In-app photo viewer and video player modal.
    """
    def __init__(
        self,
        item: MediaItem,
        vault_service: VaultService,
        playback_manager: MediaPlaybackManager,
        parent: Optional[QWidget] = None,
        theme: str = "dark",
    ):
        super().__init__(parent)
        self.item = item
        self.vault_service = vault_service
        self.playback_manager = playback_manager
        self._theme = theme

        self._ephemeral_video_path: Optional[str] = None
        self.player: Optional[QMediaPlayer] = None
        self.audio_output: Optional[QAudioOutput] = None

        self.setWindowTitle(f"Xem tệp: {self.item.display_name}")
        self.resize(960, 680)

        self._init_ui()
        self._load_media()

    def _init_ui(self) -> None:
        p = get_theme_palette(self._theme)
        main_layout = QVBoxLayout(self)
        main_layout.setContentsMargins(16, 16, 16, 16)
        main_layout.setSpacing(12)

        # Header Info Row
        header_layout = QHBoxLayout()
        self.title_label = QLabel(self.item.display_name)
        self.title_label.setObjectName("headerTitle")
        header_layout.addWidget(self.title_label)

        size_mb = self.item.file_size / (1024 * 1024)
        self.info_label = QLabel(f"{self.item.original_ext.upper().lstrip('.')} • {size_mb:.1f} MB")
        self.info_label.setObjectName("mutedText")
        header_layout.addWidget(self.info_label)

        header_layout.addStretch()

        self.export_btn = QPushButton("Xuất tệp")
        self.export_btn.setIcon(get_ui_icon("download", color=p["icon"], size=16))
        self.export_btn.setIconSize(QSize(16, 16))
        self.export_btn.clicked.connect(self._handle_export)
        header_layout.addWidget(self.export_btn)

        self.close_btn = QPushButton("Đóng")
        self.close_btn.setIcon(get_ui_icon("x", color=p["icon"], size=16))
        self.close_btn.setIconSize(QSize(16, 16))
        self.close_btn.clicked.connect(self.close)
        header_layout.addWidget(self.close_btn)

        main_layout.addLayout(header_layout)

        # Stack for Image vs Video
        self.stack = QStackedWidget()

        # Image Viewer Page
        self.image_label = QLabel()
        self.image_label.setAlignment(Qt.AlignCenter)
        self.image_label.setStyleSheet("background-color: #000000; border-radius: 10px;")
        self.stack.addWidget(self.image_label)

        # Video Player Page
        video_page = QWidget()
        video_layout = QVBoxLayout(video_page)
        video_layout.setContentsMargins(0, 0, 0, 0)
        video_layout.setSpacing(8)

        self.video_widget = QVideoWidget()
        self.video_widget.setStyleSheet("background-color: #000000; border-radius: 10px;")
        video_layout.addWidget(self.video_widget)

        # Video Controls
        controls_layout = QHBoxLayout()
        self.play_pause_btn = QPushButton("Phát")
        self.play_pause_btn.setIcon(get_ui_icon("play", color=p["icon"], size=16))
        self.play_pause_btn.setIconSize(QSize(16, 16))
        self.play_pause_btn.setFixedWidth(100)
        self.play_pause_btn.clicked.connect(self._toggle_playback)
        controls_layout.addWidget(self.play_pause_btn)

        self.time_label = QLabel("00:00 / 00:00")
        self.time_label.setObjectName("mutedText")
        controls_layout.addWidget(self.time_label)

        self.seek_slider = QSlider(Qt.Horizontal)
        self.seek_slider.setRange(0, 0)
        self.seek_slider.sliderMoved.connect(self._set_position)
        controls_layout.addWidget(self.seek_slider)

        vol_label = QLabel()
        vol_label.setPixmap(get_ui_pixmap("volume-2", color=p["icon_muted"], size=18))
        controls_layout.addWidget(vol_label)
        self.volume_slider = QSlider(Qt.Horizontal)
        self.volume_slider.setRange(0, 100)
        self.volume_slider.setValue(80)
        self.volume_slider.setFixedWidth(80)
        self.volume_slider.valueChanged.connect(self._set_volume)
        controls_layout.addWidget(self.volume_slider)

        video_layout.addLayout(controls_layout)
        self.stack.addWidget(video_page)

        main_layout.addWidget(self.stack)

    def _load_media(self) -> None:
        enc_file_path = os.path.join(self.vault_service.files_dir, self.item.encrypted_filename)
        kek = self.vault_service.key_manager.kek

        if "video" in self.item.mime_type:
            self.stack.setCurrentIndex(1)
            self._setup_video_player(enc_file_path, kek)
        else:
            self.stack.setCurrentIndex(0)
            pixmap = self.playback_manager.get_image_pixmap(enc_file_path, kek)
            if pixmap:
                scaled = pixmap.scaled(self.size() * 0.85, Qt.KeepAspectRatio, Qt.SmoothTransformation)
                self.image_label.setPixmap(scaled)
            else:
                self.image_label.setText("⚠️ Không thể giải mã hoặc hiển thị ảnh này.")

    def _setup_video_player(self, enc_file_path: str, kek: bytes) -> None:
        try:
            QLoggingCategory.setFilterRules("qt.multimedia.ffmpeg.info=false")
            # Create ephemeral video stream on disk
            self._ephemeral_video_path = self.playback_manager.create_ephemeral_video_file(
                enc_file_path, kek, self.item.original_ext
            )

            self.player = QMediaPlayer(self)
            self.audio_output = QAudioOutput(self)
            self.player.setAudioOutput(self.audio_output)
            self.player.setVideoOutput(self.video_widget)

            self.player.durationChanged.connect(self._duration_changed)
            self.player.positionChanged.connect(self._position_changed)

            self.player.setSource(QUrl.fromLocalFile(self._ephemeral_video_path))
            self.player.play()
            p = get_theme_palette(self._theme)
            self.play_pause_btn.setIcon(get_ui_icon("pause", color=p["icon"], size=16))
            self.play_pause_btn.setText("Tạm dừng")
        except Exception as e:
            QMessageBox.critical(self, "Lỗi phát Video", f"Không thể giải mã stream video: {str(e)}")

    def _toggle_playback(self) -> None:
        if not self.player:
            return
        p = get_theme_palette(self._theme)
        if self.player.playbackState() == QMediaPlayer.PlayingState:
            self.player.pause()
            self.play_pause_btn.setIcon(get_ui_icon("play", color=p["icon"], size=16))
            self.play_pause_btn.setText("Phát")
        else:
            self.player.play()
            self.play_pause_btn.setIcon(get_ui_icon("pause", color=p["icon"], size=16))
            self.play_pause_btn.setText("Tạm dừng")

    def _duration_changed(self, duration_ms: int) -> None:
        self.seek_slider.setRange(0, duration_ms)
        self._update_time_label(self.player.position() if self.player else 0, duration_ms)

    def _position_changed(self, position_ms: int) -> None:
        if not self.seek_slider.isSliderDown():
            self.seek_slider.setValue(position_ms)
        self._update_time_label(position_ms, self.player.duration() if self.player else 0)

    def _set_position(self, position_ms: int) -> None:
        if self.player:
            self.player.setPosition(position_ms)

    def _set_volume(self, value: int) -> None:
        if self.audio_output:
            self.audio_output.setVolume(value / 100.0)

    def _update_time_label(self, pos_ms: int, dur_ms: int) -> None:
        pos_time = QTime(0, 0, 0).addMSecs(pos_ms).toString("mm:ss")
        dur_time = QTime(0, 0, 0).addMSecs(dur_ms).toString("mm:ss")
        self.time_label.setText(f"{pos_time} / {dur_time}")

    def _handle_export(self) -> None:
        confirm = QMessageBox.question(
            self,
            "Xuất tệp",
            f"Lưu '{self.item.display_name}' ra ngoài máy tính?",
            QMessageBox.Yes | QMessageBox.No,
            QMessageBox.No,
        )
        if confirm != QMessageBox.Yes:
            return

        dest_dir = QFileDialog.getExistingDirectory(self, "Chọn thư mục lưu tệp")
        if not dest_dir:
            return

        try:
            exported_path = self.vault_service.export_file(self.item.file_uuid, dest_dir)
            QMessageBox.information(
                self,
                "Hoàn tất",
                f"Đã lưu tệp tại:\n{exported_path}"
            )
        except Exception as e:
            QMessageBox.critical(self, "Lỗi xuất tệp", f"Không thể xuất tệp: {str(e)}")

    def closeEvent(self, event) -> None:
        """Immediately stop player and erase ephemeral decrypted video files."""
        if self.player:
            self.player.stop()
            self.player = None

        if self._ephemeral_video_path:
            self.playback_manager.cleanup_file(self._ephemeral_video_path)
            self._ephemeral_video_path = None

        super().closeEvent(event)

