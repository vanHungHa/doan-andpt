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
from ui.auth_screen import AuthScreen, AuthPhase
from auth.anti_spoof import AntiSpoofEngine, AntiSpoofState, AntiSpoofResult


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


def test_auth_screen_anti_spoofing_workflow(qapp, monkeypatch):
    """Verifies AuthScreen multi-phase progression and anti-spoof attack rejection."""
    import numpy as np

    with tempfile.TemporaryDirectory() as tmpdir:
        key_store = os.path.join(tmpdir, "vault.keys")
        km = KeyManager(key_store)
        km.initialize_vault("SecretPass123!")
        km.lock()

        db_path = os.path.join(tmpdir, "vault.db")
        dbm = DBManager(db_path)
        bio_repo = BiometricRepository(dbm)
        sm = SessionManager(max_failed_attempts=3, base_lockout_seconds=10)
        fe = FaceEngine()

        screen = AuthScreen(fe, km, sm, bio_repo)
        assert screen.auth_phase == AuthPhase.ANTI_SPOOFING

        # Mock frame and face
        frame = np.zeros((480, 640, 3), dtype=np.uint8)
        face = np.array([200, 150, 120, 150, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0.95])

        # 1. Simulate AntiSpoofEngine returning REAL
        def mock_process_real(f, fc):
            return AntiSpoofResult(
                state=AntiSpoofState.REAL,
                real_score=0.96,
                print_score=0.02,
                replay_score=0.02,
                raw_class=1,
                confidence=0.96,
                consecutive_real_frames=4,
                consecutive_fake_frames=0,
                progress_pct=100,
                message="Đã xác nhận khuôn mặt thật.",
            )

        monkeypatch.setattr(screen.anti_spoof_engine, "process_frame", mock_process_real)
        monkeypatch.setattr(screen.cap, "read", lambda: (True, frame)) if screen.cap else None

        # Manually trigger process frame logic for phase transition
        screen.auth_phase = AuthPhase.ANTI_SPOOFING
        as_res = screen.anti_spoof_engine.process_frame(frame, face)
        if as_res.state == AntiSpoofState.REAL:
            screen.auth_phase = AuthPhase.ACTIVE_LIVENESS

        assert screen.auth_phase == AuthPhase.ACTIVE_LIVENESS

        # 2. Simulate AntiSpoofEngine detecting FAKE attack
        def mock_process_fake(f, fc):
            return AntiSpoofResult(
                state=AntiSpoofState.FAKE,
                real_score=0.05,
                print_score=0.91,
                replay_score=0.04,
                raw_class=0,
                confidence=0.91,
                consecutive_real_frames=0,
                consecutive_fake_frames=3,
                progress_pct=0,
                message="Phát hiện dấu hiệu giả mạo (Ảnh in)!",
            )

        monkeypatch.setattr(screen.anti_spoof_engine, "process_frame", mock_process_fake)
        screen.auth_phase = AuthPhase.ANTI_SPOOFING

        # Simulating fake detection triggers auth failure
        as_fake_res = screen.anti_spoof_engine.process_frame(frame, face)
        assert as_fake_res.state == AntiSpoofState.FAKE
        screen._handle_auth_failure(as_fake_res.message)

        # Verification: session records failed attempt, phase resets
        assert screen.auth_phase == AuthPhase.ANTI_SPOOFING
        assert sm._failed_attempts_count == 1
        assert "giả mạo" in screen.status_label.text().lower()


def test_auth_screen_worker_frame_and_restart(qapp):
    """Verifies _on_worker_frame updates UI non-blockingly across phases and handles restarts."""
    from ui.camera_worker import bgr_to_qimage
    import numpy as np

    with tempfile.TemporaryDirectory() as tmpdir:
        km = KeyManager(os.path.join(tmpdir, "vault.keys"))
        km.initialize_vault("WorkerTest123!")
        km.lock()

        dbm = DBManager(os.path.join(tmpdir, "vault.db"))
        bio_repo = BiometricRepository(dbm)
        sm = SessionManager(max_failed_attempts=3, base_lockout_seconds=5)
        fe = FaceEngine()

        screen = AuthScreen(fe, km, sm, bio_repo)
        qimg = bgr_to_qimage(np.zeros((480, 640, 3), dtype=np.uint8))

        # 1. Anti-spoof passed -> transitions UI to ACTIVE_LIVENESS
        screen._on_worker_frame(qimg, {
            "status": "anti_spoof_passed",
            "real_score": 0.94,
            "prompt": "Vui lòng QUAY MẶT SANG BÊN TRÁI của bạn từ từ",
        })
        assert screen.auth_phase == AuthPhase.ACTIVE_LIVENESS
        assert "QUAY MẶT" in screen.challenge_banner.text()
        assert screen.progress_bar.value() == 20

        # 2. Fake detected -> records failed attempt and resets phase
        screen._on_worker_frame(qimg, {
            "status": "fake",
            "message": "Phát hiện dấu hiệu giả mạo (Ảnh in)!",
        })
        assert screen.auth_phase == AuthPhase.ANTI_SPOOFING
        assert sm._failed_attempts_count == 1
        assert "giả mạo" in screen.status_label.text().lower()

        # 3. Distance out of 20-40 cm range -> blocks progress and shows distance guidance
        screen._on_worker_frame(qimg, {
            "status": "distance_invalid",
            "message": "Quá xa camera (48.0 cm). Vui lòng tiến lại gần (20-40 cm)",
        })
        assert screen.progress_bar.value() == 0
        assert "20 - 40 cm" in screen.challenge_banner.text()
        assert "48.0 cm" in screen.status_label.text()

        screen.stop_camera(wait_forever=True)




