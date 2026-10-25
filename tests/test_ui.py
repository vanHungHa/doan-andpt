"""
Integration tests for UI and Screen flow using offscreen Qt platform.
"""
import os
import sys
import tempfile
import pytest
from PySide6.QtWidgets import QApplication

from ui.app_window import MainWindow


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

