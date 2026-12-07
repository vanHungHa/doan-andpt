"""
Model Downloader Utility.
Downloads official OpenCV YuNet face detector, SFace recognizer,
and MiniFASNetV2 anti-spoofing ONNX models into models/.
"""
from __future__ import annotations

import os
import sys
import urllib.request

PROJECT_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))

MODELS = {
    "models/face_detection_yunet_2023mar.onnx": "https://github.com/opencv/opencv_zoo/raw/main/models/face_detection_yunet/face_detection_yunet_2023mar.onnx",
    "models/face_recognition_sface_2021dec.onnx": "https://github.com/opencv/opencv_zoo/raw/main/models/face_recognition_sface/face_recognition_sface_2021dec.onnx",
    "models/2.7_80x80_MiniFASNetV2.onnx": "https://github.com/QingHeYang/Silent-Face-Anti-Spoofing-onnx/raw/main/onnx/2.7_80x80_MiniFASNetV2.onnx",
}


def download_models() -> bool:
    models_dir = os.path.join(PROJECT_ROOT, "models")
    os.makedirs(models_dir, exist_ok=True)
    all_ok = True

    for rel_path, url in MODELS.items():
        local_path = os.path.join(PROJECT_ROOT, rel_path)
        if os.path.exists(local_path):
            print(f"[OK] Model already exists: {rel_path}")
            continue

        print(f"Downloading {rel_path} from {url}...")
        try:
            urllib.request.urlretrieve(url, local_path)
            print(f"[OK] Downloaded {rel_path}")
        except Exception as e:
            all_ok = False
            print(f"[ERROR] Failed to download {rel_path}: {e}", file=sys.stderr)

    return all_ok


if __name__ == "__main__":
    success = download_models()
    sys.exit(0 if success else 1)
