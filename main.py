"""
Application Entry Point for Private Vault.
Desktop application for private photo/video management with facial recognition,
active liveness challenge, and AES-256-GCM chunked encryption.
"""
from __future__ import annotations

import sys
import os
import argparse

from PySide6.QtWidgets import QApplication
from PySide6.QtCore import Qt

from ui.app_window import MainWindow, UserActivityFilter


def parse_args():
    parser = argparse.ArgumentParser(description="Private Media Vault with Face Authentication")
    parser.add_argument(
        "--data-dir",
        type=str,
        default="vault_data",
        help="Path to vault data store directory (default: vault_data)",
    )
    return parser.parse_args()


def main():
    args = parse_args()

    # Configure high-DPI attributes
    os.environ["QT_ENABLE_HIGHDPI_SCALING"] = "1"
    os.environ["QT_AUTO_SCREEN_SCALE_FACTOR"] = "1"

    app = QApplication(sys.argv)
    app.setApplicationName("PrivateVault")
    app.setApplicationDisplayName("Private Media Vault")
    app.setOrganizationName("SecureMediaLab")

    # Instantiate main window
    window = MainWindow(vault_data_dir=args.data_dir)

    # Install user activity event filter on QApplication for global idle auto-lock tracking
    activity_filter = UserActivityFilter(window.session_manager)
    app.installEventFilter(activity_filter)

    window.show()
    sys.exit(app.exec())


if __name__ == "__main__":
    main()

