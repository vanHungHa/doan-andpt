"""
Application Entry Point for Private Vault.
Desktop application for private photo/video management with facial recognition,
active liveness challenge, and AES-256-GCM chunked encryption.
"""
from __future__ import annotations

import sys
import os
import ctypes
import argparse

from PySide6.QtWidgets import QApplication
from PySide6.QtCore import Qt, QLoggingCategory

from ui.app_window import MainWindow, UserActivityFilter
from ui.icon_helper import get_app_icon, get_smooth_app_font


def _get_app_base_dir() -> str:
    """Returns directory containing the executable when frozen, or script root otherwise."""
    if getattr(sys, "frozen", False):
        return os.path.dirname(os.path.abspath(sys.executable))
    return os.path.dirname(os.path.abspath(__file__))


def parse_args():
    default_data_dir = os.path.join(_get_app_base_dir(), "vault_data")
    parser = argparse.ArgumentParser(description="Private Media Vault with Face Authentication")
    parser.add_argument(
        "--data-dir",
        type=str,
        default=default_data_dir,
        help="Path to vault data store directory (default: vault_data)",
    )
    return parser.parse_args()


def main():
    args = parse_args()

    # Configure high-DPI attributes
    os.environ["QT_ENABLE_HIGHDPI_SCALING"] = "1"
    os.environ["QT_AUTO_SCREEN_SCALE_FACTOR"] = "1"
    QLoggingCategory.setFilterRules("qt.multimedia.ffmpeg.info=false")

    if sys.platform.startswith("win"):
        try:
            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("SecureMediaLab.PrivateVault.App")
        except Exception:
            pass

    app = QApplication(sys.argv)
    app.setFont(get_smooth_app_font(10))
    app.setApplicationName("PrivateVault")
    app.setApplicationDisplayName("Private Vault")
    app.setOrganizationName("SecureMediaLab")
    app.setWindowIcon(get_app_icon())

    # Instantiate main window
    window = MainWindow(vault_data_dir=args.data_dir)

    # Install user activity event filter on QApplication for global idle auto-lock tracking
    activity_filter = UserActivityFilter(window.session_manager)
    app.installEventFilter(activity_filter)

    window.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    main()

