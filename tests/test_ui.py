"""
Integration tests for UI and Screen flow using offscreen Qt platform.
"""
import os
import sys
import tempfile
import pytest
from PySide6.QtWidgets import QApplication, QLineEdit

from ui.app_window import MainWindow
from crypto.key_manager import KeyManager
from database.db_manager import DBManager
from database.repositories import BiometricRepository
from auth.face_engine import FaceEngine
from auth.session import SessionManager
from ui.auth_screen import AuthScreen


@pytest.fixture(scope="session")
def qapp():
    # Run in offscreen mode for automated test runner
    app = QApplication.instance()
    if app is None:
        app = QApplication(["pytest", "-platform", "offscreen"])
    yield app


def test_main_window_initialization(qapp):
    with tempfile.TemporaryDirectory() as tmpdir:
        win = MainWindow(vault_data_dir=tmpdir)
        assert win is not None
        # On fresh vault, should route to register_screen
        assert win.stack.currentWidget() == win.register_screen
        win.close()


def test_auth_screen_pin_visibility_toggle(qapp):
    with tempfile.TemporaryDirectory() as tmpdir:
        key_store = os.path.join(tmpdir, "vault.keys")
        km = KeyManager(key_store)
        km.initialize_vault("Secret1234!")

        db_path = os.path.join(tmpdir, "vault.db")
        dbm = DBManager(db_path)
        bio_repo = BiometricRepository(dbm)
        sm = SessionManager()
        fe = FaceEngine()

        screen = AuthScreen(fe, km, sm, bio_repo)

        # Initial state: Password mode
        assert screen.pin_input.echoMode() == QLineEdit.Password

        # Toggle on -> Normal mode
        screen.pin_toggle_btn.setChecked(True)
        assert screen.pin_input.echoMode() == QLineEdit.Normal
        assert screen.pin_toggle_btn.text() == "🔒"

        # Toggle off -> Password mode
        screen.pin_toggle_btn.setChecked(False)
        assert screen.pin_input.echoMode() == QLineEdit.Password
        assert screen.pin_toggle_btn.text() == "👁"


def test_auth_screen_pin_unlock_flow(qapp):
    with tempfile.TemporaryDirectory() as tmpdir:
        # Initialize MainWindow with an already initialized vault
        km = KeyManager(os.path.join(tmpdir, "vault.keys"))
        km.initialize_vault("MyPin123456")
        km.lock()

        win = MainWindow(vault_data_dir=tmpdir)
        # Should route to auth_screen
        assert win.stack.currentWidget() == win.auth_screen

        # Switch to PIN page
        win.auth_screen._switch_to_page(1)
        assert win.auth_screen.stack.currentIndex() == 1
        assert not win.auth_screen.camera_timer.isActive()

        # Submit wrong PIN
        win.auth_screen.pin_input.setText("WrongPin!")
        win.auth_screen._handle_pin_submit()
        assert "Mã PIN không chính xác" in win.auth_screen.pin_status.text()
        assert win.stack.currentWidget() == win.auth_screen

        # Submit correct PIN
        win.auth_screen.pin_input.setText("MyPin123456")
        win.auth_screen._handle_pin_submit()

        # Should unlock and transition to vault_screen
        assert win.session_manager.is_authenticated
        assert win.stack.currentWidget() == win.vault_screen
        assert win.db_manager.is_connected
        assert win.key_manager.is_unlocked

        # Lock vault -> resets auth_screen
        win.lock_vault()
        assert not win.session_manager.is_authenticated
        assert not win.key_manager.is_unlocked
        assert win.stack.currentWidget() == win.auth_screen
        assert win.auth_screen.stack.currentIndex() == 0
        assert win.auth_screen.pin_input.text() == ""
        win.close()


def test_auth_screen_lockout_countdown_and_page_safety(qapp):
    with tempfile.TemporaryDirectory() as tmpdir:
        key_store = os.path.join(tmpdir, "vault.keys")
        km = KeyManager(key_store)
        km.initialize_vault("PinMaster678!")
        km.lock()

        db_path = os.path.join(tmpdir, "vault.db")
        dbm = DBManager(db_path)
        bio_repo = BiometricRepository(dbm)
        sm = SessionManager(max_failed_attempts=3, base_lockout_seconds=10)
        fe = FaceEngine()

        screen = AuthScreen(fe, km, sm, bio_repo)
        screen._switch_to_page(1)

        # Fail PIN 3 times to trigger lockout
        for _ in range(3):
            screen.pin_input.setText("BadPin")
            screen._handle_pin_submit()

        is_locked, remaining = sm.is_locked_out()
        assert is_locked
        assert remaining > 0
        assert "Đăng nhập sai quá nhiều lần" in screen.pin_status.text()
        assert not screen.pin_input.isEnabled()
        assert not screen.submit_pin_btn.isEnabled()

        # Simulate lockout tick while on page 1
        screen._check_lockout_tick()
        assert "Đăng nhập sai quá nhiều lần" in screen.pin_status.text()

        # Simulate lockout expiration while user is on PIN page
        sm._lockout_until = 0.0
        screen._check_lockout_tick()
        # Verify controls re-enabled
        assert screen.pin_input.isEnabled()
        assert screen.submit_pin_btn.isEnabled()
        assert screen.pin_status.text() == ""
        # CRUCIAL: Camera must NOT have been started since user is still on PIN page!
        assert not screen.camera_timer.isActive()


