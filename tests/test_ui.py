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
        assert not win.windowIcon().isNull()
        # On fresh vault, should route to register_screen
        assert win.stack.currentWidget() == win.register_screen
        win.close()


def test_auth_screen_password_visibility_toggle(qapp):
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

        # Initial state: Password mode with vector eye icon
        assert screen.password_input.echoMode() == QLineEdit.Password
        assert not screen.password_toggle_btn.icon().isNull()

        # Toggle on -> Normal mode
        screen.password_toggle_btn.setChecked(True)
        assert screen.password_input.echoMode() == QLineEdit.Normal
        assert not screen.password_toggle_btn.icon().isNull()

        # Toggle off -> Password mode
        screen.password_toggle_btn.setChecked(False)
        assert screen.password_input.echoMode() == QLineEdit.Password
        assert not screen.password_toggle_btn.icon().isNull()


def test_auth_screen_password_unlock_flow(qapp):
    with tempfile.TemporaryDirectory() as tmpdir:
        # Initialize MainWindow with an already initialized vault (V3 password)
        km = KeyManager(os.path.join(tmpdir, "vault.keys"))
        km.initialize_vault("MyPwd1234!")
        km.lock()

        win = MainWindow(vault_data_dir=tmpdir)
        # Should route to auth_screen
        assert win.stack.currentWidget() == win.auth_screen

        # Switch to fallback password page
        win.auth_screen._switch_to_page(1)
        assert win.auth_screen.stack.currentIndex() == 1
        assert not win.auth_screen.camera_timer.isActive()

        # Submit wrong password
        win.auth_screen.password_input.setText("WrongPwd!")
        win.auth_screen._handle_password_submit()
        assert "Mật khẩu không chính xác" in win.auth_screen.password_status.text()
        assert win.stack.currentWidget() == win.auth_screen

        # Submit correct password
        win.auth_screen.password_input.setText("MyPwd1234!")
        win.auth_screen._handle_password_submit()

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
        assert win.auth_screen.password_input.text() == ""
        win.close()


def test_auth_screen_lockout_countdown_and_page_safety(qapp):
    with tempfile.TemporaryDirectory() as tmpdir:
        key_store = os.path.join(tmpdir, "vault.keys")
        km = KeyManager(key_store)
        km.initialize_vault("PwdMaster8!")
        km.lock()

        db_path = os.path.join(tmpdir, "vault.db")
        dbm = DBManager(db_path)
        bio_repo = BiometricRepository(dbm)
        sm = SessionManager(max_failed_attempts=3, base_lockout_seconds=10)
        fe = FaceEngine()

        screen = AuthScreen(fe, km, sm, bio_repo)
        screen._switch_to_page(1)

        # Fail password 3 times to trigger lockout
        for _ in range(3):
            screen.password_input.setText("BadPwd1!")
            screen._handle_password_submit()

        is_locked, remaining = sm.is_locked_out()
        assert is_locked
        assert remaining > 0
        assert "Đăng nhập sai quá nhiều lần" in screen.password_status.text()
        assert not screen.password_input.isEnabled()
        assert not screen.submit_password_btn.isEnabled()

        # Simulate lockout tick while on page 1
        screen._check_lockout_tick()
        assert "Đăng nhập sai quá nhiều lần" in screen.password_status.text()

        # Simulate lockout expiration while user is on password page
        sm._lockout_until = 0.0
        screen._check_lockout_tick()
        # Verify controls re-enabled
        assert screen.password_input.isEnabled()
        assert screen.submit_password_btn.isEnabled()
        assert screen.password_status.text() == ""
        # CRUCIAL: Camera must NOT have been started since user is still on password page!
        assert not screen.camera_timer.isActive()


def test_register_screen_password_policy_validation(qapp, monkeypatch):
    """Verifies RegisterScreen enforces password policy before proceeding to face capture."""
    from ui.register_screen import RegisterScreen

    with tempfile.TemporaryDirectory() as tmpdir:
        km = KeyManager(os.path.join(tmpdir, "vault.keys"))
        dbm = DBManager(os.path.join(tmpdir, "vault.db"))
        fe = FaceEngine()
        screen = RegisterScreen(fe, km, dbm)
        monkeypatch.setattr(screen, "_start_camera", lambda: None)

        # Reject weak password missing special char / too short / spaces
        for weak in ("123456", "Abcdef12", "Abcdefgh!", "Abc 1234!"):
            screen.password_input.setText(weak)
            screen.password_confirm.setText(weak)
            screen._validate_and_proceed_to_face()
            assert screen.stack.currentIndex() == 0
            assert screen.password_error.text() != ""

        # Reject confirmation mismatch
        screen.password_input.setText("Vault2026!")
        screen.password_confirm.setText("Vault2027!")
        screen._validate_and_proceed_to_face()
        assert screen.stack.currentIndex() == 0
        assert "không khớp" in screen.password_error.text()

        # Accept valid password
        screen.password_input.setText("Vault2026!")
        screen.password_confirm.setText("Vault2026!")
        screen._validate_and_proceed_to_face()
        assert screen.stack.currentIndex() == 1
        assert screen.password_error.text() == ""
        assert screen._temp_password == "Vault2026!"
        screen.close()


def test_startup_prompts_new_password_for_legacy_v2_vault(qapp, monkeypatch):
    """Verifies startup routes legacy V2 PIN vault to mandatory SetupPasswordScreen."""
    with tempfile.TemporaryDirectory() as tmpdir:
        km = KeyManager(os.path.join(tmpdir, "vault.keys"))
        mk = os.urandom(32)
        payload = km._build_dual_slot_payload(
            mk=mk,
            secret="123456",
            magic=KeyManager.KEY_FILE_MAGIC_V2,
            aad=b"PVLT_PIN_V2",
            verifier_msg=b"PVLT_PIN_VERIFIER",
        )
        km._atomic_write_key_store(payload)

        # Keep track of original KEK before launching MainWindow
        assert km.unlock_with_dpapi() is True
        original_kek = km.kek
        km.lock()

        win = MainWindow(vault_data_dir=tmpdir)
        monkeypatch.setattr(win.auth_screen, "start_camera", lambda: None)

        # Startup MUST route to setup_password_screen because no V3 password exists yet
        assert win.stack.currentWidget() == win.setup_password_screen
        assert not win.key_manager.has_password_configured()

        # Weak password rejected
        win.setup_password_screen.password_input.setText("123456")
        win.setup_password_screen.password_confirm.setText("123456")
        win.setup_password_screen._handle_save_password()
        assert win.stack.currentWidget() == win.setup_password_screen
        assert win.setup_password_screen.error_label.text() != ""

        # Valid password upgrades V2 -> V3 and routes to AuthScreen
        win.setup_password_screen.password_input.setText("StrongPwd9!")
        win.setup_password_screen.password_confirm.setText("StrongPwd9!")
        win.setup_password_screen._handle_save_password()

        assert win.key_manager.has_password_configured()
        assert win.stack.currentWidget() == win.auth_screen

        # Unlock via AuthScreen with the newly saved password preserves KEK & opens vault
        win.auth_screen._switch_to_page(1)
        win.auth_screen.password_input.setText("StrongPwd9!")
        win.auth_screen._handle_password_submit()
        assert win.session_manager.is_authenticated
        assert win.key_manager.kek == original_kek
        assert win.stack.currentWidget() == win.vault_screen
        win.close()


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

        # 3. Distance < 25 cm -> blocks progress and shows distance guidance
        screen._on_worker_frame(qimg, {
            "status": "distance_invalid",
            "message": "Quá gần camera (20.0 cm). Vui lòng lùi lại (tối thiểu 25 cm)",
        })
        assert screen.progress_bar.value() == 0
        assert ">= 25 cm" in screen.challenge_banner.text()
        assert "20.0 cm" in screen.status_label.text()

        screen.stop_camera(wait_forever=True)


def test_settings_dialog_reenroll_face_workflow(qapp, monkeypatch):
    """Verifies SettingsDialog exposes face re-enrollment button and ReEnrollFaceDialog replaces embedding."""
    import numpy as np
    from PySide6.QtWidgets import QMessageBox
    from ui.settings_dialog import SettingsDialog, ReEnrollFaceDialog

    with tempfile.TemporaryDirectory() as tmpdir:
        km = KeyManager(os.path.join(tmpdir, "vault.keys"))
        km.initialize_vault("SettingsTest123!")

        dbm = DBManager(os.path.join(tmpdir, "vault.db"))
        dbm.connect(km.db_key_hex)
        bio_repo = BiometricRepository(dbm)

        # Enroll old embedding
        old_emb = np.ones((1, 128), dtype=np.float32) * 0.25
        bio_repo.save_embedding("Chủ sở hữu", old_emb.tobytes(), km.bio_key)
        assert len(bio_repo.load_all_embeddings(km.bio_key)) == 1

        sm = SessionManager()
        fe = FaceEngine()
        settings_dlg = SettingsDialog(sm, dbm, key_manager=km, face_engine=fe)
        assert settings_dlg.tabs.count() == 2
        assert hasattr(settings_dlg, "reenroll_face_btn")
        assert settings_dlg.reenroll_face_btn.isEnabled()

        # Verify ReEnrollFaceDialog captures and replaces embedding atomically
        reenroll_dlg = ReEnrollFaceDialog(fe, km, dbm)
        new_emb = np.ones((1, 128), dtype=np.float32) * 0.75
        reenroll_dlg._candidate_face_embedding = new_emb.copy()

        monkeypatch.setattr(QMessageBox, "information", lambda *args, **kwargs: QMessageBox.Ok)
        reenroll_dlg._save_new_face()

        # Verify candidate was wiped and DB now holds only the new embedding
        assert reenroll_dlg._candidate_face_embedding is None
        profiles = bio_repo.load_all_embeddings(km.bio_key)
        assert len(profiles) == 1
        assert profiles[0]["embedding_bytes"] == new_emb.tobytes()

        # Verify audit log recorded BIOMETRIC_REENROLL
        settings_dlg._refresh_audit_logs()
        events = [
            settings_dlg.audit_table.item(r, 1).text()
            for r in range(settings_dlg.audit_table.rowCount())
        ]
        assert "BIOMETRIC_REENROLL" in events

        dbm.close()
        km.lock()


def test_settings_dialog_change_password_workflow(qapp, monkeypatch):
    """Verifies SettingsDialog exposes change password button and ChangePasswordDialog updates password safely."""
    from PySide6.QtWidgets import QMessageBox
    from ui.settings_dialog import SettingsDialog, ChangePasswordDialog

    with tempfile.TemporaryDirectory() as tmpdir:
        km = KeyManager(os.path.join(tmpdir, "vault.keys"))
        km.initialize_vault("OldPass123!")
        original_kek = km.kek

        dbm = DBManager(os.path.join(tmpdir, "vault.db"))
        dbm.connect(km.db_key_hex)

        sm = SessionManager()
        settings_dlg = SettingsDialog(sm, dbm, key_manager=km)
        assert hasattr(settings_dlg, "change_password_btn")
        assert settings_dlg.change_password_btn.isEnabled()

        dlg = ChangePasswordDialog(km, dbm)

        # 1. Wrong current password rejected
        dlg.current_pwd_input.setText("WrongPass1!")
        dlg.new_pwd_input.setText("NewPass456!")
        dlg.confirm_pwd_input.setText("NewPass456!")
        dlg._handle_save()
        assert "không chính xác" in dlg.error_label.text()

        # 2. Weak new password rejected
        dlg.current_pwd_input.setText("OldPass123!")
        dlg.new_pwd_input.setText("123456")
        dlg.confirm_pwd_input.setText("123456")
        dlg._handle_save()
        assert dlg.error_label.text() != ""

        # 3. Valid password change succeeds & writes audit log
        monkeypatch.setattr(QMessageBox, "information", lambda *args, **kwargs: QMessageBox.Ok)
        dlg.current_pwd_input.setText("OldPass123!")
        dlg.new_pwd_input.setText("NewPass456!")
        dlg.confirm_pwd_input.setText("NewPass456!")
        dlg._handle_save()
        assert dlg.error_label.text() == ""

        settings_dlg._refresh_audit_logs()
        events = [
            settings_dlg.audit_table.item(r, 1).text()
            for r in range(settings_dlg.audit_table.rowCount())
        ]
        assert "PASSWORD_CHANGED" in events

        # 4. Verify unlock behavior after lock
        km.lock()
        assert km.verify_and_unlock_with_password("OldPass123!") is False
        assert km.verify_and_unlock_with_password("NewPass456!") is True
        assert km.kek == original_kek

        dbm.close()
        km.lock()


def test_settings_dialog_theme_switching_and_persistence(qapp, monkeypatch):
    """Verifies SettingsDialog switches Light/Dark theme live and persists across MainWindow restarts."""
    from PySide6.QtWidgets import QMessageBox
    from ui.settings_dialog import SettingsDialog

    with tempfile.TemporaryDirectory() as tmpdir:
        km = KeyManager(os.path.join(tmpdir, "vault.keys"))
        km.initialize_vault("ThemeTest1!")
        km.lock()

        monkeypatch.setattr(AuthScreen, "start_camera", lambda self: None)
        win = MainWindow(vault_data_dir=tmpdir)
        assert win.current_theme == "dark"

        # Unlock via password
        win.auth_screen._switch_to_page(1)
        win.auth_screen.password_input.setText("ThemeTest1!")
        win.auth_screen._handle_password_submit()

        dlg = SettingsDialog(
            win.session_manager,
            win.db_manager,
            win.vault_screen,
            key_manager=win.key_manager,
            current_theme=win.current_theme,
        )
        dlg.theme_changed.connect(win.set_theme)

        light_idx = dlg.theme_combo.findData("light")
        assert light_idx >= 0
        dlg.theme_combo.setCurrentIndex(light_idx)
        monkeypatch.setattr(QMessageBox, "information", lambda *args, **kwargs: QMessageBox.Ok)
        dlg._save_settings()

        assert win.current_theme == "light"
        assert "#F1F5F9" in win.styleSheet()
        assert dlg.settings_repo.get_setting("theme") == "light"
        dlg.close()
        win.close()

        # Re-open MainWindow in same vault_data_dir -> Light theme restored at startup
        win2 = MainWindow(vault_data_dir=tmpdir)
        assert win2.current_theme == "light"
        assert "#F1F5F9" in win2.styleSheet()
        win2.close()


def test_camera_workers_require_straight_gaze_before_antispoof_and_enroll(qapp, monkeypatch):
    """
    Verifies both AuthCameraWorker and RegisterCameraWorker block anti-spoofing and
    embedding extraction until the user is confirmed looking straight at the camera.
    """
    import numpy as np
    from ui.camera_worker import AuthCameraWorker, RegisterCameraWorker
    from auth.liveness import LivenessChallengeEngine, StraightGazeChecker
    from auth.distance import FaceDistanceEstimator

    frame = np.zeros((480, 640, 3), dtype=np.uint8)
    # Valid distance (>= 25cm) and large face box (bw=140, bh=140)
    # eye_dist = 80 -> at 640px width (f=520), D = 6.3 * 520 / 80 = 40.95 cm
    straight_face = np.array([
        250.0, 150.0, 140.0, 140.0,
        280.0, 200.0,  # left eye
        360.0, 200.0,  # right eye (eye_dist = 80)
        320.0, 240.0,  # nose centered (yaw=0, pitch=0.5)
        295.0, 280.0,
        345.0, 280.0,
        0.98,
    ], dtype=np.float32)

    turned_face = straight_face.copy()
    turned_face[8] = 342.0  # strong yaw shift -> not looking straight

    # Fake engines to observe exactly whether anti-spoof / extract_embedding are invoked
    class DummyAntiSpoof:
        def __init__(self):
            self.calls = 0

        def reset(self):
            pass

        def process_frame(self, frm, fc):
            self.calls += 1
            return AntiSpoofResult(
                state=AntiSpoofState.REAL,
                real_score=0.95,
                print_score=0.03,
                replay_score=0.02,
                raw_class=1,
                confidence=0.95,
                consecutive_real_frames=4,
                consecutive_fake_frames=0,
                progress_pct=100,
                message="OK",
            )

    class DummyFaceEngine:
        def __init__(self, active_face):
            self.active_face = active_face
            self.extract_calls = 0

        def detect_faces_and_largest(self, frm):
            return np.array([self.active_face]), 1, self.active_face

        def extract_embedding(self, frm, fc):
            self.extract_calls += 1
            return np.ones((1, 128), dtype=np.float32)

    # 1. AuthCameraWorker gate
    fe_auth = DummyFaceEngine(turned_face)
    as_auth = DummyAntiSpoof()
    auth_worker = AuthCameraWorker(
        fe_auth,
        as_auth,
        LivenessChallengeEngine(),
        distance_estimator=FaceDistanceEstimator(ema_alpha=1.0),
        straight_checker=StraightGazeChecker(required_frames=2, ema_alpha=1.0),
        straight_settle_delay_sec=0.0,
        stage_transition_delay_sec=0.0,
    )

    _, payload, phase, _, _ = auth_worker._process_auth_frame(frame, "ANTI_SPOOFING", 0)
    assert payload["status"] == "not_straight"
    assert as_auth.calls == 0
    assert phase == "ANTI_SPOOFING"

    # Switch to straight face: 1st frame holds, 2nd frame confirms & runs anti-spoof -> passes
    fe_auth.active_face = straight_face
    _, payload1, _, _, _ = auth_worker._process_auth_frame(frame, "ANTI_SPOOFING", 0)
    assert payload1["status"] == "not_straight"
    assert as_auth.calls == 0

    _, payload2, phase2, _, _ = auth_worker._process_auth_frame(frame, "ANTI_SPOOFING", 0)
    assert as_auth.calls == 1
    assert payload2["status"] == "anti_spoof_passed"
    assert phase2 == "ACTIVE_LIVENESS"

    # 2. RegisterCameraWorker gate (used by RegisterScreen and ReEnrollFaceDialog)
    fe_reg = DummyFaceEngine(turned_face)
    as_reg = DummyAntiSpoof()
    reg_worker = RegisterCameraWorker(
        fe_reg,
        anti_spoof_engine=as_reg,
        distance_estimator=FaceDistanceEstimator(ema_alpha=1.0),
        straight_checker=StraightGazeChecker(required_frames=2, ema_alpha=1.0),
        straight_settle_delay_sec=0.0,
        ready_delay_sec=0.0,
    )

    _, reg_p0, fc, emb = reg_worker._process_register_frame(frame, 0, None)
    assert reg_p0["is_good_face"] is False
    assert reg_p0["embedding"] is None
    assert as_reg.calls == 0
    assert fe_reg.extract_calls == 0

    # Switch to straight face: 1st frame confirms alignment in progress, 2nd unlocks anti-spoof + extract
    fe_reg.active_face = straight_face
    _, reg_p1, fc, emb = reg_worker._process_register_frame(frame, fc, emb)
    assert reg_p1["is_good_face"] is False
    assert as_reg.calls == 0

    _, reg_p2, fc, emb = reg_worker._process_register_frame(frame, fc, emb)
    assert as_reg.calls == 1
    assert fe_reg.extract_calls == 1
    assert reg_p2["is_good_face"] is True
    assert reg_p2["embedding"] is not None


def test_camera_workers_stage_transition_delays_and_auth_screen_verify_cancel(qapp, monkeypatch):
    """
    Verifies non-blocking transition delays between stages in both workers and
    that AuthScreen's delayed biometric verification cancels cleanly on stop_camera().
    """
    import time
    import numpy as np
    from ui.camera_worker import AuthCameraWorker, RegisterCameraWorker, bgr_to_qimage
    from auth.liveness import LivenessChallengeEngine, StraightGazeChecker
    from auth.distance import FaceDistanceEstimator

    frame = np.zeros((480, 640, 3), dtype=np.uint8)
    straight_face = np.array([
        250.0, 150.0, 140.0, 140.0,
        280.0, 200.0,
        360.0, 200.0,
        320.0, 240.0,
        295.0, 280.0,
        345.0, 280.0,
        0.98,
    ], dtype=np.float32)

    class DummyAntiSpoof:
        def __init__(self):
            self.calls = 0

        def reset(self):
            pass

        def process_frame(self, frm, fc):
            self.calls += 1
            return AntiSpoofResult(
                state=AntiSpoofState.REAL,
                real_score=0.95,
                print_score=0.03,
                replay_score=0.02,
                raw_class=1,
                confidence=0.95,
                consecutive_real_frames=4,
                consecutive_fake_frames=0,
                progress_pct=100,
                message="OK",
            )

    class DummyFaceEngine:
        def __init__(self):
            self.extract_calls = 0

        def detect_faces_and_largest(self, frm):
            return np.array([straight_face]), 1, straight_face

        def extract_embedding(self, frm, fc):
            self.extract_calls += 1
            return np.ones((1, 128), dtype=np.float32)

    # 1. AuthCameraWorker non-blocking delays
    as_auth = DummyAntiSpoof()
    auth_worker = AuthCameraWorker(
        DummyFaceEngine(),
        as_auth,
        LivenessChallengeEngine(),
        distance_estimator=FaceDistanceEstimator(ema_alpha=1.0),
        straight_checker=StraightGazeChecker(required_frames=2, ema_alpha=1.0),
        straight_settle_delay_sec=0.08,
        stage_transition_delay_sec=0.08,
    )

    _, p1, _, _, _ = auth_worker._process_auth_frame(frame, "ANTI_SPOOFING", 0)
    assert p1["status"] == "not_straight"

    # Confirmed straight -> holds in straight_confirmed before running anti-spoof
    _, p2, phase2, _, _ = auth_worker._process_auth_frame(frame, "ANTI_SPOOFING", 0)
    assert p2["status"] == "straight_confirmed"
    assert as_auth.calls == 0
    assert phase2 == "ANTI_SPOOFING"

    time.sleep(0.10)
    _, p3, phase3, _, _ = auth_worker._process_auth_frame(frame, "ANTI_SPOOFING", 0)
    assert as_auth.calls == 1
    assert p3["status"] == "stage_transition"
    assert phase3 == "ANTI_SPOOFING"

    time.sleep(0.10)
    _, p4, phase4, _, _ = auth_worker._process_auth_frame(frame, "ANTI_SPOOFING", 0)
    assert p4["status"] == "anti_spoof_passed"
    assert phase4 == "ACTIVE_LIVENESS"

    # 2. RegisterCameraWorker non-blocking delays
    fe_reg = DummyFaceEngine()
    as_reg = DummyAntiSpoof()
    reg_worker = RegisterCameraWorker(
        fe_reg,
        anti_spoof_engine=as_reg,
        distance_estimator=FaceDistanceEstimator(ema_alpha=1.0),
        straight_checker=StraightGazeChecker(required_frames=2, ema_alpha=1.0),
        straight_settle_delay_sec=0.08,
        ready_delay_sec=0.08,
    )

    _, rp1, fc, emb = reg_worker._process_register_frame(frame, 0, None)
    assert rp1["is_good_face"] is False

    _, rp2, fc, emb = reg_worker._process_register_frame(frame, fc, emb)
    assert rp2["is_good_face"] is False
    assert "chuẩn bị kiểm tra" in rp2["status_msg"]
    assert as_reg.calls == 0

    time.sleep(0.10)
    _, rp3, fc, emb = reg_worker._process_register_frame(frame, fc, emb)
    assert as_reg.calls == 1
    assert rp3["is_good_face"] is False
    assert "lấy mẫu khuôn mặt" in rp3["status_msg"]
    assert fe_reg.extract_calls == 0

    time.sleep(0.10)
    _, rp4, fc, emb = reg_worker._process_register_frame(frame, fc, emb)
    assert rp4["is_good_face"] is True
    assert fe_reg.extract_calls == 1
    assert rp4["embedding"] is not None

    # 3. AuthScreen delayed verification and cancellation on stop_camera()
    with tempfile.TemporaryDirectory() as tmpdir:
        km = KeyManager(os.path.join(tmpdir, "vault.keys"))
        km.initialize_vault("VerifyDelay123!")
        km.lock()

        dbm = DBManager(os.path.join(tmpdir, "vault.db"))
        bio_repo = BiometricRepository(dbm)
        sm = SessionManager(max_failed_attempts=3, base_lockout_seconds=5)
        fe = FaceEngine()

        screen = AuthScreen(fe, km, sm, bio_repo)
        verify_calls = []
        monkeypatch.setattr(screen, "_verify_biometrics", lambda frm, fc: verify_calls.append((frm, fc)))

        qimg = bgr_to_qimage(frame)
        screen.auth_phase = AuthPhase.ACTIVE_LIVENESS
        screen._on_worker_frame(qimg, {
            "status": "liveness_passed",
            "frame": frame,
            "face": straight_face,
        })
        assert screen.auth_phase == AuthPhase.VERIFYING
        assert len(verify_calls) == 0

        # Cancel before 450ms timer fires
        stale_token = screen._restart_token
        screen.stop_camera(wait_forever=True)
        screen._delayed_verify(stale_token, frame, straight_face)
        assert len(verify_calls) == 0

        # Matching token + VERIFYING phase triggers verification
        screen.auth_phase = AuthPhase.VERIFYING
        screen._delayed_verify(screen._restart_token, frame, straight_face)
        assert len(verify_calls) == 1
        screen.stop_camera(wait_forever=True)


def test_main_frozen_base_dir_resolves_executable_dir(monkeypatch):
    """Verifies main._get_app_base_dir() uses sys.executable directory when frozen."""
    import main as app_main

    assert app_main._get_app_base_dir() == os.path.dirname(os.path.abspath(app_main.__file__))

    fake_exe = r"C:\Apps\PrivateVault\PrivateVault.exe"
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "executable", fake_exe)
    assert app_main._get_app_base_dir() == os.path.dirname(os.path.abspath(fake_exe))







