"""
Unit tests for auth module: FaceEngine, LivenessChallengeEngine state machine,
SessionManager lockout and idle timeout.
"""
import time
import numpy as np
import pytest

from auth.face_engine import FaceEngine
from auth.liveness import (
    LivenessChallengeEngine,
    ChallengeType,
    ChallengeState,
)
from auth.session import SessionManager


def test_face_engine_embedding_comparison():
    engine = FaceEngine()

    # Synthetic normalized 128-d vectors
    v1 = np.random.randn(1, 128).astype(np.float32)
    v1 /= np.linalg.norm(v1)

    # Identical vector should yield cosine similarity ~ 1.0
    matched, score = engine.compare_embeddings(v1, v1)
    assert matched is True
    assert score > 0.99

    # Orthogonal or random different vector should have low similarity
    v2 = np.random.randn(1, 128).astype(np.float32)
    v2 /= np.linalg.norm(v2)
    matched2, score2 = engine.compare_embeddings(v1, v2)
    # Cosine score between random high-dimensional vectors is near 0
    assert score2 < engine.SFACE_COSINE_THRESHOLD


def test_liveness_challenge_state_transitions():
    engine = LivenessChallengeEngine(challenge_timeout_sec=5.0)
    engine.challenges_queue = []
    engine.current_challenge = ChallengeType.TURN_LEFT
    engine.state = ChallengeState.INITIALIZING
    engine.start_time = time.time()

    # Simulated face with 15 values:
    # bbox: x=100, y=100, w=100, h=100
    # landmarks:
    # Right eye: (120, 130), Left eye: (180, 130) -> mid_x = 150, dist = 60
    # Nose: (150, 160) -> yaw = (150 - 150) / 60 = 0.0
    # Mouth: (125, 190), (175, 190) -> mid_y = 190, face_height = 60
    # Score: 0.99
    face_straight = np.array([
        100, 100, 100, 100,
        120, 130, 180, 130,
        150, 160,
        125, 190, 175, 190,
        0.99
    ], dtype=np.float32)

    # Feed 5 calibration frames
    for _ in range(5):
        state, _ = engine.process_frame(face_straight)

    assert state == ChallengeState.AWAITING_ACTION

    # Feed turned face: nose shifted right (nx = 165 -> delta_yaw = (165 - 150) / 60 = 0.25 > 0.16)
    face_turned = face_straight.copy()
    face_turned[8] = 165.0  # nose x

    engine.process_frame(face_turned)
    state, prompt = engine.process_frame(face_turned)
    assert state == ChallengeState.PASSED
    assert "thành công" in prompt.lower()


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
