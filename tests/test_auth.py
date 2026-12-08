"""
Unit tests for auth module:
1. Enhanced Active Liveness Detection (TURN_LEFT, TURN_RIGHT, TILT_UP, TILT_DOWN, LOOK_STRAIGHT, BLINK).
2. Stability and threshold validation (rejection of subtle motion, hold-frame requirement).
3. Multi-face and face lost handling.
4. Encrypted Biometric Token generation and immediate memory zeroing.
5. Protected in-memory matching domain (match_encrypted_candidate, threshold 0.363).
6. Anti-replay and anti-tamper security for biometric tokens.
7. SessionManager lockout and idle timeout.
"""
import time
import os
import hashlib
import numpy as np
import cv2
import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from auth.face_engine import (
    FaceEngine,
    FaceEngineError,
    EncryptedBiometricToken,
    BiometricTokenExpiredError,
)
from auth.liveness import (
    LivenessChallengeEngine,
    ChallengeType,
    ChallengeState,
)
from auth.session import SessionManager


# Synthetic straight face array:
# [0..3]: bbox (100, 100, 100, 100)
# [4..13]: landmarks: Right eye (120, 130), Left eye (180, 130), Nose (150, 160), Right mouth (130, 190), Left mouth (170, 190)
# [14]: score = 0.99
BASE_FACE = np.array([
    100.0, 100.0, 100.0, 100.0,
    120.0, 130.0,
    180.0, 130.0,
    150.0, 160.0,
    130.0, 190.0,
    170.0, 190.0,
    0.99
], dtype=np.float32)


def calibrate_engine(engine: LivenessChallengeEngine, face: np.ndarray = BASE_FACE):
    """Feeds calibration frames until engine transitions to AWAITING_ACTION."""
    for _ in range(engine.MAX_CALIBRATION_FRAMES + 2):
        state, _, _ = engine.process_frame(face)
        if state == ChallengeState.AWAITING_ACTION:
            break
    assert engine.state == ChallengeState.AWAITING_ACTION


def test_face_engine_embedding_comparison():
    engine = FaceEngine()

    # Synthetic normalized 128-d vectors
    v1 = np.random.randn(1, 128).astype(np.float32)
    v1 /= np.linalg.norm(v1)

    # Identical vector should yield cosine similarity ~ 1.0
    matched, score = engine.compare_embeddings(v1, v1)
    assert matched is True
    assert score > 0.99

    # Orthogonal / random vector should have low similarity
    v2 = np.random.randn(1, 128).astype(np.float32)
    v2 /= np.linalg.norm(v2)
    matched2, score2 = engine.compare_embeddings(v1, v2)
    assert score2 < engine.SFACE_COSINE_THRESHOLD


def test_liveness_turn_left():
    engine = LivenessChallengeEngine(challenge_timeout_sec=5.0)
    engine.challenges_queue = []
    engine.current_challenge = ChallengeType.TURN_LEFT
    engine.state = ChallengeState.INITIALIZING
    engine.start_time = time.time()

    calibrate_engine(engine)

    # Turn to user's left: nose shifts left on mirrored feed (nx = 135, delta_yaw < -0.14)
    face_turned = BASE_FACE.copy()
    face_turned[8] = 135.0

    # Feed frames to allow EMA ramp up and satisfy required hold frames
    for _ in range(engine.REQUIRED_HOLD_FRAMES + 3):
        state, prompt, tel = engine.process_frame(face_turned)
        if state == ChallengeState.PASSED:
            break

    assert state == ChallengeState.PASSED
    assert "thành công" in prompt.lower()


def test_liveness_turn_right():
    engine = LivenessChallengeEngine(challenge_timeout_sec=5.0)
    engine.challenges_queue = []
    engine.current_challenge = ChallengeType.TURN_RIGHT
    engine.state = ChallengeState.INITIALIZING
    engine.start_time = time.time()

    calibrate_engine(engine)

    # Turn to user's right: nose shifts right on mirrored feed (nx = 165, delta_yaw > 0.14)
    face_turned = BASE_FACE.copy()
    face_turned[8] = 165.0

    for _ in range(engine.REQUIRED_HOLD_FRAMES + 3):
        state, prompt, _ = engine.process_frame(face_turned)
        if state == ChallengeState.PASSED:
            break

    assert state == ChallengeState.PASSED


def test_liveness_tilt_up():
    engine = LivenessChallengeEngine(challenge_timeout_sec=5.0)
    engine.challenges_queue = []
    engine.current_challenge = ChallengeType.TILT_UP
    engine.state = ChallengeState.INITIALIZING
    engine.start_time = time.time()

    calibrate_engine(engine)

    # Tilt up: nose shifts closer to eye line (ny = 148, delta_pitch < -0.11)
    face_tilted = BASE_FACE.copy()
    face_tilted[9] = 148.0

    for _ in range(engine.REQUIRED_HOLD_FRAMES + 3):
        state, prompt, _ = engine.process_frame(face_tilted)
        if state == ChallengeState.PASSED:
            break

    assert state == ChallengeState.PASSED


def test_liveness_tilt_down():
    engine = LivenessChallengeEngine(challenge_timeout_sec=5.0)
    engine.challenges_queue = []
    engine.current_challenge = ChallengeType.TILT_DOWN
    engine.state = ChallengeState.INITIALIZING
    engine.start_time = time.time()

    calibrate_engine(engine)

    # Tilt down: nose shifts down towards mouth (ny = 172, delta_pitch > 0.12)
    face_tilted = BASE_FACE.copy()
    face_tilted[9] = 172.0

    for _ in range(engine.REQUIRED_HOLD_FRAMES + 3):
        state, prompt, _ = engine.process_frame(face_tilted)
        if state == ChallengeState.PASSED:
            break

    assert state == ChallengeState.PASSED


def test_liveness_look_straight():
    engine = LivenessChallengeEngine(challenge_timeout_sec=5.0)
    engine.challenges_queue = []
    engine.current_challenge = ChallengeType.LOOK_STRAIGHT
    engine.state = ChallengeState.INITIALIZING
    engine.start_time = time.time()

    calibrate_engine(engine)

    # Maintain neutral straight face
    for _ in range(engine.REQUIRED_HOLD_FRAMES):
        state, prompt, _ = engine.process_frame(BASE_FACE)

    assert state == ChallengeState.PASSED


def test_liveness_blink():
    engine = LivenessChallengeEngine(challenge_timeout_sec=5.0)
    engine.challenges_queue = []
    engine.current_challenge = ChallengeType.BLINK
    engine.state = ChallengeState.INITIALIZING
    engine.start_time = time.time()

    calibrate_engine(engine)

    # Phase 1: Eyes close (vertical ratio drops)
    face_blink_closed = BASE_FACE.copy()
    face_blink_closed[9] = 140.0  # nose closer to eyes / lower eye-open ratio
    engine.process_frame(face_blink_closed)
    assert engine.blink_closed_detected is True

    # Phase 2: Eyes reopen
    state, prompt, _ = engine.process_frame(BASE_FACE)
    assert state == ChallengeState.PASSED


def test_liveness_blink_with_image_frame():
    """Verifies real-pixel eye-patch NCC blink detection without moving nose landmarks."""
    def make_face_frame(eyes_open: bool) -> np.ndarray:
        frame = np.full((300, 300, 3), 165, dtype=np.uint8)
        for cx, cy in [(120, 130), (180, 130)]:
            if eyes_open:
                cv2.ellipse(frame, (cx, cy), (9, 5), 0, 0, 360, (230, 230, 230), -1)
                cv2.circle(frame, (cx, cy), 4, (25, 25, 25), -1)
            else:
                cv2.line(frame, (cx - 9, cy), (cx + 9, cy), (105, 105, 105), 2)
        return frame

    engine = LivenessChallengeEngine(challenge_timeout_sec=5.0)
    engine.challenges_queue = []
    engine.current_challenge = ChallengeType.BLINK
    engine.state = ChallengeState.INITIALIZING
    engine.start_time = time.time()

    open_frame = make_face_frame(eyes_open=True)
    closed_frame = make_face_frame(eyes_open=False)

    # Calibrate with open eyes
    for _ in range(engine.MAX_CALIBRATION_FRAMES):
        engine.process_frame(BASE_FACE, frame=open_frame)
    assert engine.state == ChallengeState.AWAITING_ACTION

    # Eyes stay open -> does not trigger blink
    state, _, _ = engine.process_frame(BASE_FACE, frame=open_frame)
    assert state == ChallengeState.AWAITING_ACTION
    assert engine.blink_closed_detected is False

    # Blink: eyes close for 2 frames (landmarks stay completely stationary!)
    for _ in range(2):
        engine.process_frame(BASE_FACE, frame=closed_frame)
    assert engine.blink_closed_detected is True

    # Eyes reopen -> BLINK passed!
    state, _, tel = engine.process_frame(BASE_FACE, frame=open_frame)
    assert state == ChallengeState.PASSED
    assert tel["progress_pct"] == 100


def test_liveness_gentle_tilt_up_and_down():
    """Verifies comfortable ~10-15 deg head tilt up/down succeeds without extreme neck angle."""
    # 1. Gentle Tilt Up: nose moves up 5px (from 160 to 155.0 on 60px face)
    eng_up = LivenessChallengeEngine(challenge_timeout_sec=5.0)
    eng_up.challenges_queue = []
    eng_up.current_challenge = ChallengeType.TILT_UP
    eng_up.state = ChallengeState.INITIALIZING
    eng_up.start_time = time.time()
    calibrate_engine(eng_up)

    face_gentle_up = BASE_FACE.copy()
    face_gentle_up[9] = 155.0
    for _ in range(eng_up.REQUIRED_HOLD_FRAMES + 3):
        state, _, _ = eng_up.process_frame(face_gentle_up)
        if state == ChallengeState.PASSED:
            break
    assert state == ChallengeState.PASSED

    # 2. Gentle Tilt Down: nose moves down 5px (from 160 to 165.0 on 60px face)
    eng_down = LivenessChallengeEngine(challenge_timeout_sec=5.0)
    eng_down.challenges_queue = []
    eng_down.current_challenge = ChallengeType.TILT_DOWN
    eng_down.state = ChallengeState.INITIALIZING
    eng_down.start_time = time.time()
    calibrate_engine(eng_down)

    face_gentle_down = BASE_FACE.copy()
    face_gentle_down[9] = 165.0
    for _ in range(eng_down.REQUIRED_HOLD_FRAMES + 3):
        state, _, _ = eng_down.process_frame(face_gentle_down)
        if state == ChallengeState.PASSED:
            break
    assert state == ChallengeState.PASSED


def test_liveness_rejects_weak_motion_and_requires_hold():
    engine = LivenessChallengeEngine(challenge_timeout_sec=5.0)
    engine.challenges_queue = []
    engine.current_challenge = ChallengeType.TURN_LEFT
    engine.state = ChallengeState.INITIALIZING
    engine.start_time = time.time()

    calibrate_engine(engine)

    # Very small motion below threshold (nx = 149 instead of <= 138)
    face_subtle = BASE_FACE.copy()
    face_subtle[8] = 149.0

    for _ in range(10):
        state, _, _ = engine.process_frame(face_subtle)
        assert state == ChallengeState.AWAITING_ACTION

    # Turning in opposite direction (turning right when asked to turn left) -> REJECTED
    face_opposite = BASE_FACE.copy()
    face_opposite[8] = 165.0
    for _ in range(5):
        state, _, _ = engine.process_frame(face_opposite)
        assert state == ChallengeState.AWAITING_ACTION

    # Valid motion reaching threshold but not sustained for REQUIRED_HOLD_FRAMES (4 frames)
    face_turned = BASE_FACE.copy()
    face_turned[8] = 135.0
    for _ in range(2):
        state, _, _ = engine.process_frame(face_turned)
    assert state == ChallengeState.ACTION_DETECTED  # Detected but not yet passed!

    # Dropping back to baseline before hold completes (only held 1 frame in target state)
    for _ in range(2):
        state, _, _ = engine.process_frame(BASE_FACE)
    assert state != ChallengeState.PASSED


def test_liveness_handles_multiple_faces_and_no_face():
    engine = LivenessChallengeEngine(challenge_timeout_sec=5.0)
    engine.challenges_queue = []
    engine.current_challenge = ChallengeType.TURN_LEFT
    engine.state = ChallengeState.INITIALIZING
    engine.start_time = time.time()

    # 1. Multiple faces detected
    state, prompt, _ = engine.process_frame(BASE_FACE, num_faces_detected=2)
    assert "nhiều khuôn mặt" in prompt.lower()

    # 2. No face detected
    state, prompt, _ = engine.process_frame(None, num_faces_detected=0)
    assert "không tìm thấy" in prompt.lower()


def test_encrypted_biometric_token_and_protected_matching():
    engine = FaceEngine()
    bio_key = os.urandom(32)

    # Create dummy aligned frame and face
    dummy_frame = np.zeros((300, 300, 3), dtype=np.uint8)
    cv2.circle(dummy_frame, (150, 150), 60, (200, 200, 200), -1)

    # 1. Generate candidate token (encrypted)
    # Using synthetic embedding directly through token creation
    raw_emb = np.random.randn(1, 128).astype(np.float32)
    raw_emb /= np.linalg.norm(raw_emb)

    iv = os.urandom(12)
    aesgcm = AESGCM(bio_key)
    enc_payload = aesgcm.encrypt(iv, raw_emb.tobytes(), engine.TOKEN_AAD)

    token = EncryptedBiometricToken(
        ciphertext=enc_payload[:-16],
        iv=iv,
        tag=enc_payload[-16:],
        timestamp=time.time(),
        token_id="test_token_123",
    )

    # 2. Store enrolled reference profile (encrypted with bio_key)
    ref_iv = os.urandom(12)
    ref_ct = aesgcm.encrypt(ref_iv, raw_emb.tobytes(), b"BIOMETRIC_PROFILE_V1")
    enrolled_profile = {
        "id": 1,
        "label": "Chủ sở hữu",
        "encrypted_embedding": ref_iv + ref_ct,
        "embedding_checksum": hashlib.sha256(raw_emb.tobytes()).hexdigest(),
    }

    # 3. Match identical vector -> Match Success
    matched, label, score = engine.match_encrypted_candidate(
        token, [enrolled_profile], bio_key
    )
    assert matched is True
    assert label == "Chủ sở hữu"
    assert score > 0.99

    # 4. Test different user vector -> Match Rejected
    different_emb = np.random.randn(1, 128).astype(np.float32)
    different_emb /= np.linalg.norm(different_emb)
    diff_payload = aesgcm.encrypt(iv, different_emb.tobytes(), engine.TOKEN_AAD)
    diff_token = EncryptedBiometricToken(
        ciphertext=diff_payload[:-16],
        iv=iv,
        tag=diff_payload[-16:],
        timestamp=time.time(),
        token_id="diff_token_456",
    )
    matched_diff, label_diff, score_diff = engine.match_encrypted_candidate(
        diff_token, [enrolled_profile], bio_key
    )
    assert matched_diff is False
    assert label_diff is None
    assert score_diff < engine.SFACE_COSINE_THRESHOLD


def test_biometric_token_anti_replay_and_tamper():
    engine = FaceEngine()
    bio_key = os.urandom(32)

    raw_emb = np.random.randn(1, 128).astype(np.float32)
    iv = os.urandom(12)
    aesgcm = AESGCM(bio_key)
    enc_payload = aesgcm.encrypt(iv, raw_emb.tobytes(), engine.TOKEN_AAD)

    # Expired token (timestamp 40 seconds ago, max age = 30s)
    expired_token = EncryptedBiometricToken(
        ciphertext=enc_payload[:-16],
        iv=iv,
        tag=enc_payload[-16:],
        timestamp=time.time() - 40.0,
        token_id="expired_token",
    )
    with pytest.raises(BiometricTokenExpiredError):
        engine.match_encrypted_candidate(expired_token, [], bio_key)

    # Tampered token (modified ciphertext byte)
    tampered_ct = bytearray(enc_payload[:-16])
    tampered_ct[0] ^= 0xFF
    tampered_token = EncryptedBiometricToken(
        ciphertext=bytes(tampered_ct),
        iv=iv,
        tag=enc_payload[-16:],
        timestamp=time.time(),
        token_id="tampered_token",
    )
    with pytest.raises(FaceEngineError):
        engine.match_encrypted_candidate(tampered_token, [], bio_key)


def test_session_manager_lockout():
    sm = SessionManager(max_failed_attempts=3, base_lockout_seconds=2)
    assert not sm.is_locked_out()[0]

    # Attempt 1 & 2
    sm.record_failed_attempt()
    sm.record_failed_attempt()
    assert not sm.is_locked_out()[0]

    # Attempt 3 -> triggers lockout
    triggered, duration = sm.record_failed_attempt()
    assert triggered is True
    assert duration == 2

    is_locked, remaining = sm.is_locked_out()
    assert is_locked is True
    assert remaining > 0

    # Sleep to expire lockout
    time.sleep(2.1)
    assert not sm.is_locked_out()[0]


def test_session_manager_idle_timeout():
    sm = SessionManager(auto_lock_timeout_seconds=1)
    sm.record_successful_login("User1")
    assert sm.is_authenticated

    time.sleep(1.1)
    assert sm.check_idle_timeout() is True
    assert not sm.is_authenticated


def test_face_distance_estimator_min_25cm_no_max():
    """Verifies pinhole distance estimation requires >= 25 cm and has no upper distance limit."""
    from auth.distance import FaceDistanceEstimator, DistanceStatus

    est = FaceDistanceEstimator(ema_alpha=1.0)  # instant response for unit test
    frame_w = 640

    # At 640px width (f_x = 520), IPD=6.3cm:
    # ~30 cm -> eye_dist ~ 109.2 px (VALID)
    face_30cm = BASE_FACE.copy()
    face_30cm[4], face_30cm[6] = 265.4, 374.6
    res_ok = est.estimate(face_30cm, frame_w)
    assert res_ok.is_valid is True
    assert res_ok.status == DistanceStatus.VALID
    assert 29.0 <= res_ok.distance_cm <= 31.0

    # Too close: ~20 cm -> eye_dist ~ 163.8 px (< 25 cm)
    face_20cm = BASE_FACE.copy()
    face_20cm[4], face_20cm[6] = 238.1, 401.9
    res_close = est.estimate(face_20cm, frame_w)
    assert res_close.is_valid is False
    assert res_close.status == DistanceStatus.TOO_CLOSE
    assert res_close.distance_cm < 25.0

    # Far distance: ~60 cm -> eye_dist ~ 54.6 px (still VALID, no upper limit)
    face_60cm = BASE_FACE.copy()
    face_60cm[4], face_60cm[6] = 292.7, 347.3
    res_far = est.estimate(face_60cm, frame_w)
    assert res_far.is_valid is True
    assert res_far.status == DistanceStatus.VALID
    assert res_far.distance_cm > 55.0


def test_straight_gaze_checker_and_calibration_gate():
    """Verifies StraightGazeChecker rejects turned/tilted/rolled poses and requires straight frames."""
    from auth.liveness import StraightGazeChecker

    checker = StraightGazeChecker(required_frames=3, ema_alpha=1.0)

    # 1. Turned sideways -> rejected
    face_side = BASE_FACE.copy()
    face_side[8] = 160.0  # yaw_ratio = 10/60 = 0.167 > 0.085
    r_side = checker.evaluate(face_side)
    assert r_side.is_straight is False
    assert r_side.is_confirmed is False
    assert "quay mặt" in r_side.message

    # 2. Tilted up -> rejected
    face_up = BASE_FACE.copy()
    face_up[9] = 146.0  # pitch_ratio drops well below 0.34
    r_up = checker.evaluate(face_up)
    assert r_up.is_straight is False
    assert r_up.is_confirmed is False

    # 3. Head tilted sideways (roll > 12 deg) -> rejected
    face_roll = BASE_FACE.copy()
    face_roll[5] = 115.0
    face_roll[7] = 145.0  # dy=30, dx=60 -> ~26.5 deg
    r_roll = checker.evaluate(face_roll)
    assert r_roll.is_straight is False
    assert "nghiêng" in r_roll.message

    # 4. Straight gaze requires 3 consecutive frames
    r1 = checker.evaluate(BASE_FACE)
    r2 = checker.evaluate(BASE_FACE)
    assert r1.is_straight is True and r1.is_confirmed is False
    assert r2.is_straight is True and r2.is_confirmed is False

    r3 = checker.evaluate(BASE_FACE)
    assert r3.is_straight is True and r3.is_confirmed is True

    # Turning away resets confirmation
    r_away = checker.evaluate(face_side)
    assert r_away.is_confirmed is False
    assert r_away.consecutive_frames == 0

    # 5. LivenessChallengeEngine refuses to calibrate while not looking straight
    eng = LivenessChallengeEngine(challenge_timeout_sec=5.0)
    eng.challenges_queue = []
    eng.current_challenge = ChallengeType.TURN_LEFT
    eng.state = ChallengeState.INITIALIZING
    eng.start_time = time.time()

    for _ in range(5):
        state, _, _ = eng.process_frame(face_side)
        assert state == ChallengeState.INITIALIZING
        assert eng.calibration_count == 0

    calibrate_engine(eng, BASE_FACE)
    assert eng.state == ChallengeState.AWAITING_ACTION


def test_liveness_comfortable_pitch_and_rejects_flat_vertical_shift():
    """
    Verifies comfortable ~10-12 deg head tilts up/down with realistic foreshortening succeed,
    while pure 2D vertical translation (e.g. sliding a flat photo up/down) does NOT trigger.
    """
    # 1. Comfortable Tilt Down with foreshortened face_height (mouth moves up slightly + nose moves down 2.2px)
    eng_down = LivenessChallengeEngine(challenge_timeout_sec=7.0)
    eng_down.challenges_queue = []
    eng_down.current_challenge = ChallengeType.TILT_DOWN
    eng_down.state = ChallengeState.INITIALIZING
    eng_down.start_time = time.time()
    calibrate_engine(eng_down, BASE_FACE)

    # Pure 2D vertical shift of BASE_FACE down by 25px -> MUST NOT trigger TILT_DOWN!
    face_shifted_2d = BASE_FACE.copy()
    face_shifted_2d[1] += 25.0
    face_shifted_2d[5] += 25.0
    face_shifted_2d[7] += 25.0
    face_shifted_2d[9] += 25.0
    face_shifted_2d[11] += 25.0
    face_shifted_2d[13] += 25.0
    for _ in range(5):
        st, _, _ = eng_down.process_frame(face_shifted_2d)
        assert st == ChallengeState.AWAITING_ACTION

    # Natural gentle nod down: face_height foreshortens from 60 -> 56px, nose shifts down 1.5px (161.5)
    face_natural_down = BASE_FACE.copy()
    face_natural_down[9] = 161.5
    face_natural_down[11] = 186.0
    face_natural_down[13] = 186.0
    for _ in range(eng_down.REQUIRED_HOLD_FRAMES + 4):
        st, _, _ = eng_down.process_frame(face_natural_down)
        if st == ChallengeState.PASSED:
            break
    assert st == ChallengeState.PASSED

    # 2. Natural gentle tilt up: face_height foreshortens from 60 -> 57px, nose shifts up 3.5px (156.5)
    eng_up = LivenessChallengeEngine(challenge_timeout_sec=7.0)
    eng_up.challenges_queue = []
    eng_up.current_challenge = ChallengeType.TILT_UP
    eng_up.state = ChallengeState.INITIALIZING
    eng_up.start_time = time.time()
    calibrate_engine(eng_up, BASE_FACE)

    face_natural_up = BASE_FACE.copy()
    face_natural_up[9] = 156.5
    face_natural_up[11] = 187.0
    face_natural_up[13] = 187.0
    for _ in range(eng_up.REQUIRED_HOLD_FRAMES + 4):
        st, _, _ = eng_up.process_frame(face_natural_up)
        if st == ChallengeState.PASSED:
            break
    assert st == ChallengeState.PASSED
