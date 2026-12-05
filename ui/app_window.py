"""
Main Application Window.
Manages screen routing, global user interaction event filtering for auto-lock,
and instant lock triggers.
"""
from __future__ import annotations

import os
import json
from typing import Optional

from PySide6.QtWidgets import (
    QMainWindow,
    QStackedWidget,
    QWidget,
    QApplication,
    QMessageBox,
)
from PySide6.QtCore import Qt, QEvent, QObject, QTimer

from auth.anti_spoof import AntiSpoofEngine
from auth.face_engine import FaceEngine
from auth.session import SessionManager
from crypto.key_manager import KeyManager
from database.db_manager import DBManager
from database.repositories import BiometricRepository
from media.player import MediaPlaybackManager
from ui.auth_screen import AuthScreen
from ui.icon_helper import get_app_icon, get_smooth_app_font
from ui.register_screen import RegisterScreen, SetupPasswordScreen
from ui.vault_screen import VaultScreen
from ui.styles import get_theme_qss, normalize_theme
from vault.vault_service import VaultService


class UserActivityFilter(QObject):
    """
    Global event filter that resets the session idle inactivity timer
    on any user mouse or keyboard interaction.
    """
    def __init__(self, session_manager: SessionManager):
        super().__init__()
        self.session_manager = session_manager

    def eventFilter(self, watched: QObject, event: QEvent) -> bool:
        if event.type() in (
            QEvent.MouseMove,
            QEvent.MouseButtonPress,
            QEvent.KeyPress,
            QEvent.Wheel,
            QEvent.TouchBegin,
        ):
            self.session_manager.record_activity()
        return super().eventFilter(watched, event)


class MainWindow(QMainWindow):
    """
    Root application window orchestrating the authentication and vault screens.
    """
    def __init__(self, vault_data_dir: str = "vault_data"):
        super().__init__()
        self.vault_data_dir = os.path.abspath(vault_data_dir)
        os.makedirs(self.vault_data_dir, exist_ok=True)

        self.setWindowTitle("Private Vault")
        self.setWindowIcon(get_app_icon())
        self.setFont(get_smooth_app_font(10))
        self.resize(1120, 760)
        self._ui_prefs_path = os.path.join(self.vault_data_dir, "ui_prefs.json")
        self.current_theme: str = self._load_theme_preference()

        # Core Backend Services
        self.key_store_path = os.path.join(self.vault_data_dir, "vault.keys")
        self.db_path = os.path.join(self.vault_data_dir, "vault.db")

        self.key_manager = KeyManager(self.key_store_path)
        self.db_manager = DBManager(self.db_path)
        self.session_manager = SessionManager(auto_lock_timeout_seconds=300, base_lockout_seconds=5)
        self.face_engine = FaceEngine()
        self.anti_spoof_engine = AntiSpoofEngine()
        self.playback_manager = MediaPlaybackManager()
        self.vault_service = VaultService(self.vault_data_dir, self.key_manager, self.db_manager)
        self._is_closing: bool = False

        # Set auto-lock callback
        self.session_manager.set_on_lock_callback(self._on_session_locked)

        # Idle timer check every 1 second
        self.idle_timer = QTimer(self)
        self.idle_timer.timeout.connect(self._check_idle)
        self.idle_timer.start(1000)

        # Screens Stack
        self.stack = QStackedWidget()
        self.setCentralWidget(self.stack)

        self._init_screens()
        self.apply_theme(self.current_theme)
        self._route_initial_screen()

    def _init_screens(self) -> None:
        bio_repo = BiometricRepository(self.db_manager)

        # 0: Auth Screen
        self.auth_screen = AuthScreen(
            self.face_engine,
            self.key_manager,
            self.session_manager,
            bio_repo,
            self,
            anti_spoof_engine=self.anti_spoof_engine,
        )
        self.auth_screen.login_success.connect(self._on_login_success)
        self.stack.addWidget(self.auth_screen)

        # 1: Register Screen
        self.register_screen = RegisterScreen(
            self.face_engine,
            self.key_manager,
            self.db_manager,
            self,
            anti_spoof_engine=self.anti_spoof_engine,
        )
        self.register_screen.registration_completed.connect(self._on_registration_completed)
        self.stack.addWidget(self.register_screen)

        # 2: Setup Password Screen (for vaults lacking a V3 fallback password)
        self.setup_password_screen = SetupPasswordScreen(self.key_manager, self)
        self.setup_password_screen.password_configured.connect(self._on_password_configured)
        self.stack.addWidget(self.setup_password_screen)

        # 3: Vault Screen
        self.vault_screen = VaultScreen(
            self.vault_service,
            self.session_manager,
            self.playback_manager,
            self,
            face_engine=self.face_engine,
            anti_spoof_engine=self.anti_spoof_engine,
        )
        self.vault_screen.request_lock.connect(self.lock_vault)
        self.vault_screen.theme_changed.connect(self.set_theme)
        self.stack.addWidget(self.vault_screen)

    def _load_theme_preference(self) -> str:
        try:
            if os.path.isfile(self._ui_prefs_path):
                with open(self._ui_prefs_path, "r", encoding="utf-8") as f:
                    data = json.load(f)
                return normalize_theme(data.get("theme"))
        except Exception:
            pass
        return "dark"

    def _save_theme_preference(self, theme: str) -> None:
        try:
            with open(self._ui_prefs_path, "w", encoding="utf-8") as f:
                json.dump({"theme": normalize_theme(theme)}, f)
        except Exception:
            pass

    def apply_theme(self, theme: str) -> None:
        """Applies light or dark QSS stylesheet and refreshes vector icons across screens."""
        resolved = normalize_theme(theme)
        self.current_theme = resolved
        self.setStyleSheet(get_theme_qss(resolved))
        self.auth_screen.refresh_theme_icons(resolved)
        self.register_screen.refresh_theme_icons(resolved)
        self.setup_password_screen.refresh_theme_icons(resolved)
        self.vault_screen.refresh_theme_icons(resolved)

    def set_theme(self, theme: str) -> None:
        """Applies and persists the selected UI theme."""
        resolved = normalize_theme(theme)
        self._save_theme_preference(resolved)
        self.apply_theme(resolved)

    def _route_initial_screen(self) -> None:
        """Determines if the vault is new, missing a V3 password, or ready for login."""
        if not self.key_manager.is_initialized():
            self.stack.setCurrentWidget(self.register_screen)
        elif not self.key_manager.has_password_configured():
            self.setup_password_screen.reset_state()
            self.stack.setCurrentWidget(self.setup_password_screen)
        else:
            self.stack.setCurrentWidget(self.auth_screen)
            self.auth_screen.start_camera()

    def _on_password_configured(self) -> None:
        """Proceeds to biometric/password authentication after a password has been created."""
        self.auth_screen.reset_state()
        self.stack.setCurrentWidget(self.auth_screen)

    def _on_registration_completed(self) -> None:
        # After registration, vault is already initialized and unlocked!
        self.session_manager.record_successful_login("Chủ sở hữu")
        self.stack.setCurrentWidget(self.vault_screen)
        self.vault_screen.refresh_library()

    def _on_login_success(self, username: str) -> None:
        # Ensure database is connected
        if not self.db_manager.is_connected:
            self.db_manager.connect(self.key_manager.db_key_hex)

        self.stack.setCurrentWidget(self.vault_screen)
        self.vault_screen.refresh_library()

    def _check_idle(self) -> None:
        if self.session_manager.is_authenticated:
            self.session_manager.check_idle_timeout()

    def _on_session_locked(self) -> None:
        """Fired automatically on idle timeout or manual lock."""
        # 1. Close playback streams and erase temp files
        self.playback_manager.cleanup_all()

        # 2. Close SQLCipher connection
        self.db_manager.close()

        # 3. Wipe and lock cryptographic keys in memory
        self.key_manager.lock()

        # 4. Route back to Auth Screen and reset state (unless shutting down)
        if not self._is_closing:
            self.stack.setCurrentWidget(self.auth_screen)
            self.auth_screen.reset_state()

    def lock_vault(self) -> None:
        """Immediate lock trigger from user."""
        self.session_manager.lock_session(reason="USER_MANUAL_LOCK")

    def closeEvent(self, event) -> None:
        """Guaranteed cleanup upon application exit."""
        self._is_closing = True
        self.lock_vault()
        self.auth_screen.stop_camera(wait_forever=True)
        self.register_screen._stop_camera(wait_forever=True)
        super().closeEvent(event)

