"""
Unit tests for AI Face Anti-Spoofing MiniFASNetV2 module.
Verifies ONNX CPU inference, 2.7x crop margin, multi-frame temporal smoothing,
and REAL / FAKE detection state machine.
"""
from __future__ import annotations

import os
import pytest
import numpy as np
import cv2

from auth.anti_spoof import (
    AntiSpoofEngine,
    AntiSpoofState,
    AntiSpoofResult,
    AntiSpoofError,
)


@pytest.fixture
def anti_spoof_engine():
    """Initializes AntiSpoofEngine with CPU provider."""
    model_path = "models/2.7_80x80_MiniFASNetV2.onnx"
    assert os.path.exists(model_path), f"Model file missing: {model_path}"
    engine = AntiSpoofEngine(
        model_path=model_path,
        real_threshold=0.80,
        fake_threshold=0.60,
        required_real_frames=3,
        required_fake_frames=2,
        ema_alpha=0.6,
    )
    return engine


def test_anti_spoof_engine_initialization(anti_spoof_engine):
    assert anti_spoof_engine.session is not None
    assert anti_spoof_engine.input_name == "input"
    assert anti_spoof_engine.output_name == "output"
    assert anti_spoof_engine.state == AntiSpoofState.IDLE


def test_missing_model_raises_error():
    with pytest.raises(AntiSpoofError):
        AntiSpoofEngine(model_path="models/non_existent_model.onnx")


def test_crop_face_scale_and_dimensions(anti_spoof_engine):
    frame = np.zeros((480, 640, 3), dtype=np.uint8)
    bbox = [200, 150, 100, 120]  # [x, y, w, h]

    cropped = anti_spoof_engine.crop_face(frame, bbox)
    assert cropped.shape == (80, 80, 3)
    assert cropped.dtype == np.uint8


def test_crop_face_boundary_clipping(anti_spoof_engine):
    frame = np.zeros((480, 640, 3), dtype=np.uint8)
    # Bbox located right at the edge
    bbox = [10, 10, 120, 140]

    cropped = anti_spoof_engine.crop_face(frame, bbox)
    assert cropped.shape == (80, 80, 3)


def test_predict_single_frame_probabilities(anti_spoof_engine):
    dummy_crop = np.random.randint(0, 256, (80, 80, 3), dtype=np.uint8)
    pred_class, probs = anti_spoof_engine.predict_single_frame(dummy_crop)

    assert pred_class in (0, 1, 2)
    assert len(probs) == 3
    assert np.isclose(np.sum(probs), 1.0, atol=1e-5)
    assert all(0.0 <= p <= 1.0 for p in probs)


def test_predict_single_frame_preserves_255_range(monkeypatch, anti_spoof_engine):
    """Verify upstream ToTensor() pixel range [0.0, 255.0] is preserved (not divided by 255)."""
    captured_inputs = []

    def mock_run(output_names, feed_dict):
        captured_inputs.append(feed_dict[anti_spoof_engine.input_name])
        return [np.array([[0.0, 5.0, 0.0]], dtype=np.float32)]

    monkeypatch.setattr(anti_spoof_engine.session, "run", mock_run)
    crop = np.full((80, 80, 3), 200, dtype=np.uint8)
    anti_spoof_engine.predict_single_frame(crop)

    assert len(captured_inputs) == 1
    assert captured_inputs[0].dtype == np.float32
    assert np.isclose(captured_inputs[0].max(), 200.0)


def test_process_frame_no_face_handling(anti_spoof_engine):
    frame = np.zeros((480, 640, 3), dtype=np.uint8)
    res = anti_spoof_engine.process_frame(frame, face=None)

    assert res.state == AntiSpoofState.NO_FACE
    assert res.progress_pct == 0
    assert "Không tìm thấy khuôn mặt" in res.message


def test_process_frame_face_too_far(anti_spoof_engine):
    frame = np.zeros((480, 640, 3), dtype=np.uint8)
    # Very small face (w=30, h=30)
    small_face = np.array([100, 100, 30, 30, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0.9])
    res = anti_spoof_engine.process_frame(frame, face=small_face)

    assert res.state == AntiSpoofState.FACE_TOO_FAR
    assert "lại gần" in res.message


def test_multi_frame_real_detection(monkeypatch, anti_spoof_engine):
    """Simulate consecutive high-confidence REAL predictions."""
    frame = np.zeros((480, 640, 3), dtype=np.uint8)
    valid_face = np.array([200, 150, 120, 150, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0.95])

    # Mock predict_single_frame to simulate REAL face (class 1, prob 0.95)
    def mock_predict_real(crop):
        return 1, np.array([0.02, 0.95, 0.03], dtype=np.float32)

    monkeypatch.setattr(anti_spoof_engine, "predict_single_frame", mock_predict_real)

    # Frame 1: Calibrating
    res1 = anti_spoof_engine.process_frame(frame, valid_face)
    assert res1.state == AntiSpoofState.CALIBRATING
    assert res1.consecutive_real_frames == 1

    # Frame 2: Calibrating
    res2 = anti_spoof_engine.process_frame(frame, valid_face)
    assert res2.state == AntiSpoofState.CALIBRATING
    assert res2.consecutive_real_frames == 2

    # Frame 3: Confirmed REAL (required_real_frames=3)
    res3 = anti_spoof_engine.process_frame(frame, valid_face)
    assert res3.state == AntiSpoofState.REAL
    assert res3.progress_pct == 100
    assert "xác nhận" in res3.message.lower()


def test_multi_frame_fake_attack_detection(monkeypatch, anti_spoof_engine):
    """Simulate consecutive presentation attack (print/screen replay) predictions."""
    frame = np.zeros((480, 640, 3), dtype=np.uint8)
    valid_face = np.array([200, 150, 120, 150, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0.95])

    # Mock predict_single_frame to simulate FAKE replay attack (class 2, prob 0.92)
    def mock_predict_fake(crop):
        return 2, np.array([0.05, 0.03, 0.92], dtype=np.float32)

    monkeypatch.setattr(anti_spoof_engine, "predict_single_frame", mock_predict_fake)

    # Frame 1: Uncertain / tracking
    res1 = anti_spoof_engine.process_frame(frame, valid_face)
    assert res1.state in (AntiSpoofState.UNCERTAIN, AntiSpoofState.CALIBRATING)
    assert res1.consecutive_fake_frames == 1

    # Frame 2: Confirmed FAKE (required_fake_frames=2)
    res2 = anti_spoof_engine.process_frame(frame, valid_face)
    assert res2.state == AntiSpoofState.FAKE
    assert "giả mạo" in res2.message.lower()


def test_engine_reset(anti_spoof_engine):
    anti_spoof_engine.consecutive_real_count = 5
    anti_spoof_engine.consecutive_fake_count = 2
    anti_spoof_engine.state = AntiSpoofState.REAL

    anti_spoof_engine.reset()
    assert anti_spoof_engine.consecutive_real_count == 0
    assert anti_spoof_engine.consecutive_fake_count == 0
    assert anti_spoof_engine.state == AntiSpoofState.IDLE
