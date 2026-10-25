"""
Dark theme stylesheet and UI style constants for PySide6 application.
"""

DARK_THEME_QSS = """
/* Global Application Style */
QWidget {
    background-color: #121316;
    color: #E2E8F0;
    font-family: "Segoe UI", -apple-system, BlinkMacSystemFont, Roboto, sans-serif;
    font-size: 13px;
}

QMainWindow {
    background-color: #121316;
}

/* ScrollBar */
QScrollBar:vertical {
    border: none;
    background: #181A20;
    width: 8px;
    margin: 0px 0px 0px 0px;
    border-radius: 4px;
}
QScrollBar::handle:vertical {
    background: #323846;
    min-height: 25px;
    border-radius: 4px;
}
QScrollBar::handle:vertical:hover {
    background: #4B5563;
}
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {
    height: 0px;
}

/* Sidebar & Panels */
QFrame#sidebar {
    background-color: #181A20;
    border-right: 1px solid #232730;
}

QListWidget#albumList {
    background-color: transparent;
    border: none;
    outline: none;
    padding: 8px;
}

QListWidget#albumList::item {
    height: 38px;
    padding-left: 12px;
    border-radius: 6px;
    color: #94A3B8;
    margin-bottom: 4px;
}

QListWidget#albumList::item:hover {
    background-color: #232730;
    color: #F8FAFC;
}

QListWidget#albumList::item:selected {
    background-color: #2563EB;
    color: #FFFFFF;
    font-weight: bold;
}

/* Headers and Titles */
QLabel#headerTitle {
    font-size: 18px;
    font-weight: 700;
    color: #FFFFFF;
}

QLabel#sectionTitle {
    font-size: 14px;
    font-weight: 600;
    color: #94A3B8;
    text-transform: uppercase;
    letter-spacing: 0.5px;
}

/* Buttons */
QPushButton {
    background-color: #232730;
    color: #F8FAFC;
    border: 1px solid #323846;
    border-radius: 6px;
    padding: 8px 16px;
    font-weight: 500;
}

QPushButton:hover {
    background-color: #2E3440;
    border-color: #4B5563;
}

QPushButton:pressed {
    background-color: #1E232A;
}

QPushButton:disabled {
    background-color: #181A20;
    color: #64748B;
    border-color: #232730;
}

/* Primary Action Buttons */
QPushButton#primaryBtn {
    background-color: #2563EB;
    color: #FFFFFF;
    border: none;
    font-weight: 600;
}

QPushButton#primaryBtn:hover {
    background-color: #1D4ED8;
}

QPushButton#primaryBtn:pressed {
    background-color: #1E40AF;
}

/* Danger / Lock Buttons */
QPushButton#dangerBtn {
    background-color: #DC2626;
    color: #FFFFFF;
    border: none;
    font-weight: 600;
}

QPushButton#dangerBtn:hover {
    background-color: #B91C1C;
}

QPushButton#dangerBtn:pressed {
    background-color: #991B1B;
}

/* Inputs & Search */
QLineEdit {
    background-color: #181A20;
    border: 1px solid #2E3440;
    border-radius: 6px;
    padding: 8px 12px;
    color: #F8FAFC;
    selection-background-color: #2563EB;
}

QLineEdit:focus {
    border-color: #3B82F6;
    background-color: #1C1F26;
}

/* ComboBox */
QComboBox {
    background-color: #181A20;
    border: 1px solid #2E3440;
    border-radius: 6px;
    padding: 6px 12px;
    color: #F8FAFC;
    min-width: 120px;
}

QComboBox:hover {
    border-color: #4B5563;
}

QComboBox::drop-down {
    border: none;
    width: 24px;
}

QComboBox QAbstractItemView {
    background-color: #181A20;
    border: 1px solid #2E3440;
    selection-background-color: #2563EB;
    color: #F8FAFC;
}

/* Dialogs */
QDialog {
    background-color: #181A20;
    border: 1px solid #2E3440;
}

/* Cards */
QFrame#mediaCard {
    background-color: #181A20;
    border: 1px solid #232730;
    border-radius: 8px;
}

QFrame#mediaCard:hover {
    border: 1px solid #3B82F6;
    background-color: #1E222B;
}

/* Webcam View */
QLabel#webcamView {
    background-color: #0A0B0D;
    border: 2px dashed #2E3440;
    border-radius: 12px;
}
"""

