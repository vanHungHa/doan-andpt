"""
Modern Light & Dark Theme Stylesheets and Palette Tokens for PySide6 UI.
Uses Windows-native Vietnamese-complete font stacks and point sizes to keep
font rendering smooth and anti-aliased without Qt pointSize(-1) warnings.
"""
from __future__ import annotations

import os
from typing import Dict

from ui.icon_helper import get_chevron_path


THEME_PALETTES: Dict[str, Dict[str, str]] = {
    "dark": {
        "bg": "#0B0E14",
        "surface": "#131822",
        "sidebar": "#10141D",
        "elevated": "#1B2230",
        "hover": "#232C3D",
        "border": "#232B3A",
        "border_strong": "#334155",
        "text": "#F8FAFC",
        "text_secondary": "#CBD5E1",
        "muted": "#94A3B8",
        "subtle": "#64748B",
        "accent": "#38BDF8",
        "primary": "#2563EB",
        "primary_hover": "#3B82F6",
        "primary_pressed": "#1D4ED8",
        "danger": "#DC2626",
        "danger_hover": "#EF4444",
        "danger_pressed": "#B91C1C",
        "error": "#F87171",
        "thumb_bg": "#0A0D12",
        "icon": "#E2E8F0",
        "icon_muted": "#94A3B8",
        "banner_info_bg": "#172033",
        "banner_info_fg": "#38BDF8",
        "banner_info_bd": "#283A5A",
        "banner_success_bg": "#063D2E",
        "banner_success_fg": "#34D399",
        "banner_success_bd": "#059669",
        "banner_warn_bg": "#45230A",
        "banner_warn_fg": "#FBBF24",
        "banner_warn_bd": "#B45309",
        "banner_danger_bg": "#450A0A",
        "banner_danger_fg": "#F87171",
        "banner_danger_bd": "#991B1B",
        "scrollbar": "#2E384B",
        "scrollbar_hover": "#475569",
    },
    "light": {
        "bg": "#F1F5F9",
        "surface": "#FFFFFF",
        "sidebar": "#F8FAFC",
        "elevated": "#F8FAFC",
        "hover": "#EEF2F7",
        "border": "#E2E8F0",
        "border_strong": "#CBD5E1",
        "text": "#0F172A",
        "text_secondary": "#334155",
        "muted": "#64748B",
        "subtle": "#64748B",
        "accent": "#0284C7",
        "primary": "#2563EB",
        "primary_hover": "#1D4ED8",
        "primary_pressed": "#1E40AF",
        "danger": "#DC2626",
        "danger_hover": "#B91C1C",
        "danger_pressed": "#991B1B",
        "error": "#DC2626",
        "thumb_bg": "#F1F5F9",
        "icon": "#1E293B",
        "icon_muted": "#64748B",
        "banner_info_bg": "#EFF6FF",
        "banner_info_fg": "#1D4ED8",
        "banner_info_bd": "#BFDBFE",
        "banner_success_bg": "#ECFDF5",
        "banner_success_fg": "#047857",
        "banner_success_bd": "#A7F3D0",
        "banner_warn_bg": "#FFFBEB",
        "banner_warn_fg": "#B45309",
        "banner_warn_bd": "#FDE68A",
        "banner_danger_bg": "#FEF2F2",
        "banner_danger_fg": "#B91C1C",
        "banner_danger_bd": "#FECACA",
        "scrollbar": "#CBD5E1",
        "scrollbar_hover": "#94A3B8",
    },
}


def normalize_theme(theme: str | None) -> str:
    return "light" if str(theme).lower() == "light" else "dark"


def get_theme_palette(theme: str = "dark") -> Dict[str, str]:
    return THEME_PALETTES[normalize_theme(theme)]


def get_banner_style(theme: str = "dark", state: str = "info") -> str:
    p = get_theme_palette(theme)
    key = state if state in ("info", "success", "warn", "danger") else "info"
    return (
        f"background-color: {p[f'banner_{key}_bg']}; "
        f"color: {p[f'banner_{key}_fg']}; "
        f"border: 1px solid {p[f'banner_{key}_bd']}; "
        "font-weight: 600; font-size: 10.5pt; padding: 10px 14px; border-radius: 10px;"
    )


def get_theme_qss(theme: str = "dark") -> str:
    p = get_theme_palette(theme)
    chevron_url = get_chevron_path(theme)
    down_arrow_rule = (
        f'image: url("{chevron_url}"); width: 14px; height: 14px;'
        if os.path.isfile(chevron_url)
        else "width: 0px;"
    )
    return f"""
/* Global Application Style */
QWidget {{
    background-color: {p['bg']};
    color: {p['text']};
    font-family: "Segoe UI Variable Text", "Segoe UI", "Tahoma", sans-serif;
    font-size: 10pt;
}}

QMainWindow, QDialog {{
    background-color: {p['bg']};
}}

QLabel {{
    background-color: transparent;
}}

/* ScrollBar */
QScrollBar:vertical {{
    border: none;
    background: transparent;
    width: 8px;
    margin: 2px 0px;
}}
QScrollBar::handle:vertical {{
    background: {p['scrollbar']};
    min-height: 28px;
    border-radius: 4px;
}}
QScrollBar::handle:vertical:hover {{
    background: {p['scrollbar_hover']};
}}
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical,
QScrollBar::add-page:vertical, QScrollBar::sub-page:vertical {{
    height: 0px;
    background: none;
}}

/* Auth & Registration Cards */
QFrame#authCard, QFrame#registerCard {{
    background-color: {p['surface']};
    border: 1px solid {p['border']};
    border-radius: 16px;
}}

/* Sidebar & Navigation */
QFrame#sidebar {{
    background-color: {p['sidebar']};
    border-right: 1px solid {p['border']};
}}

QLabel#appBrand {{
    font-size: 12pt;
    font-weight: 700;
    color: {p['text']};
    letter-spacing: 0.2px;
}}

QListWidget#albumList {{
    background-color: transparent;
    border: none;
    outline: none;
    padding: 4px;
}}

QListWidget#albumList::item {{
    height: 38px;
    padding: 0px 10px;
    border-radius: 8px;
    color: {p['text_secondary']};
    margin-bottom: 3px;
}}

QListWidget#albumList::item:hover {{
    background-color: {p['hover']};
    color: {p['text']};
}}

QListWidget#albumList::item:selected {{
    background-color: {p['primary']};
    color: #FFFFFF;
    font-weight: 600;
}}

/* Headers & Semantic Text */
QLabel#headerTitle {{
    font-size: 14pt;
    font-weight: 700;
    color: {p['text']};
}}

QLabel#galleryTitle {{
    font-size: 13pt;
    font-weight: 700;
    color: {p['text']};
}}

QLabel#sectionTitle {{
    font-size: 9pt;
    font-weight: 700;
    color: {p['muted']};
    text-transform: uppercase;
    letter-spacing: 0.8px;
}}

QLabel#stepTitle {{
    font-size: 10pt;
    font-weight: 600;
    color: {p['accent']};
}}

QLabel#mutedText {{
    color: {p['muted']};
    font-size: 9.5pt;
}}

QLabel#accentText {{
    color: {p['accent']};
    font-size: 10pt;
    font-weight: 500;
}}

QLabel#errorText {{
    color: {p['error']};
    font-size: 9.5pt;
}}

QLabel#statusBarLabel {{
    color: {p['muted']};
    font-size: 9.5pt;
    padding-top: 4px;
}}

/* Buttons */
QPushButton {{
    background-color: {p['elevated']};
    color: {p['text']};
    border: 1px solid {p['border_strong']};
    border-radius: 8px;
    padding: 8px 16px;
    font-weight: 500;
}}

QPushButton:hover {{
    background-color: {p['hover']};
    border-color: {p['muted']};
}}

QPushButton:pressed {{
    background-color: {p['border']};
}}

QPushButton:disabled {{
    background-color: {p['surface']};
    color: {p['subtle']};
    border-color: {p['border']};
}}

QPushButton#iconToggleBtn {{
    background-color: {p['elevated']};
    border: 1px solid {p['border_strong']};
    border-radius: 8px;
    padding: 0px;
}}
QPushButton#iconToggleBtn:hover {{
    background-color: {p['hover']};
    border-color: {p['primary']};
}}

/* Primary Action Buttons */
QPushButton#primaryBtn {{
    background-color: {p['primary']};
    color: #FFFFFF;
    border: none;
    font-weight: 600;
}}

QPushButton#primaryBtn:hover {{
    background-color: {p['primary_hover']};
}}

QPushButton#primaryBtn:pressed {{
    background-color: {p['primary_pressed']};
}}

QPushButton#primaryBtn:disabled {{
    background-color: {p['border']};
    color: {p['subtle']};
}}

/* Danger / Lock Buttons */
QPushButton#dangerBtn {{
    background-color: {p['danger']};
    color: #FFFFFF;
    border: none;
    font-weight: 600;
}}

QPushButton#dangerBtn:hover {{
    background-color: {p['danger_hover']};
}}

QPushButton#dangerBtn:pressed {{
    background-color: {p['danger_pressed']};
}}

/* Inputs & Search */
QLineEdit {{
    background-color: {p['surface']};
    border: 1px solid {p['border_strong']};
    border-radius: 8px;
    padding: 8px 12px;
    color: {p['text']};
    selection-background-color: {p['primary']};
    selection-color: #FFFFFF;
}}

QLineEdit:focus {{
    border: 1.5px solid {p['primary']};
}}

/* ComboBox */
QComboBox {{
    background-color: {p['surface']};
    border: 1px solid {p['border_strong']};
    border-radius: 8px;
    padding: 6px 12px;
    color: {p['text']};
    font-size: 10pt;
    min-width: 120px;
}}

QComboBox:hover {{
    border-color: {p['muted']};
}}

QComboBox:focus {{
    border-color: {p['primary']};
}}

QComboBox::drop-down {{
    border: none;
    width: 28px;
}}

QComboBox::down-arrow {{
    {down_arrow_rule}
}}

QComboBox QAbstractItemView {{
    background-color: {p['surface']};
    border: 1px solid {p['border_strong']};
    border-radius: 8px;
    padding: 4px;
    selection-background-color: {p['primary']};
    selection-color: #FFFFFF;
    color: {p['text']};
    font-size: 10pt;
    outline: none;
}}

/* Tabs */
QTabWidget::pane {{
    background-color: {p['surface']};
    border: 1px solid {p['border']};
    border-radius: 10px;
    padding: 12px;
    top: -1px;
}}

QTabBar::tab {{
    background-color: transparent;
    color: {p['muted']};
    padding: 8px 18px;
    margin-right: 4px;
    border-top-left-radius: 8px;
    border-top-right-radius: 8px;
    font-weight: 600;
}}

QTabBar::tab:hover {{
    color: {p['text']};
    background-color: {p['hover']};
}}

QTabBar::tab:selected {{
    color: {p['primary']};
    background-color: {p['surface']};
    border: 1px solid {p['border']};
    border-bottom: 2px solid {p['primary']};
}}

/* Tables */
QTableWidget {{
    background-color: {p['surface']};
    border: 1px solid {p['border']};
    border-radius: 8px;
    gridline-color: {p['border']};
    color: {p['text']};
    selection-background-color: {p['primary']};
    selection-color: #FFFFFF;
}}

QHeaderView::section {{
    background-color: {p['elevated']};
    color: {p['text_secondary']};
    border: none;
    border-bottom: 1px solid {p['border']};
    padding: 8px 10px;
    font-weight: 600;
}}

/* Context Menus */
QMenu {{
    background-color: {p['surface']};
    color: {p['text']};
    border: 1px solid {p['border_strong']};
    border-radius: 8px;
    padding: 6px;
}}

QMenu::item {{
    padding: 7px 16px;
    border-radius: 6px;
}}

QMenu::item:selected {{
    background-color: {p['primary']};
    color: #FFFFFF;
}}

QMenu::separator {{
    height: 1px;
    background-color: {p['border']};
    margin: 4px 8px;
}}

/* Progress & Sliders */
QProgressBar {{
    background-color: {p['border']};
    border: none;
    border-radius: 3px;
}}

QProgressBar::chunk {{
    background-color: {p['primary']};
    border-radius: 3px;
}}

QSlider::groove:horizontal {{
    height: 5px;
    background: {p['border_strong']};
    border-radius: 2px;
}}

QSlider::handle:horizontal {{
    background: {p['primary']};
    width: 14px;
    height: 14px;
    margin: -5px 0;
    border-radius: 7px;
}}

/* Media Cards */
QFrame#mediaCard {{
    background-color: {p['surface']};
    border: 1px solid {p['border']};
    border-radius: 12px;
}}

QFrame#mediaCard:hover {{
    border: 1.5px solid {p['primary']};
    background-color: {p['hover']};
}}

QLabel#thumbPreview {{
    background-color: {p['thumb_bg']};
    border-radius: 8px;
}}

QLabel#mediaTitle {{
    font-weight: 600;
    font-size: 9.5pt;
    color: {p['text']};
}}

QLabel#mediaMeta {{
    color: {p['muted']};
    font-size: 8.5pt;
}}

/* Webcam View */
QLabel#webcamView {{
    background-color: {p['thumb_bg']};
    border: 2px solid {p['border_strong']};
    border-radius: 12px;
    color: {p['muted']};
}}
"""


DARK_THEME_QSS = get_theme_qss("dark")
LIGHT_THEME_QSS = get_theme_qss("light")
