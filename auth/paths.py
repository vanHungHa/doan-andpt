"""
Shared path resolution helper for bundled AI models and project resources.
"""
from __future__ import annotations

import os
import sys


def resolve_resource_path(path: str) -> str:
    """
    Resolves a relative resource path against the current working directory first,
    then falls back to the PyInstaller bundle root or repository root.
    """
    if os.path.isabs(path) or os.path.isfile(path):
        return path
    base = getattr(sys, "_MEIPASS", os.path.abspath(os.path.join(os.path.dirname(__file__), "..")))
    candidate = os.path.join(base, path)
    return candidate if os.path.isfile(candidate) else path
