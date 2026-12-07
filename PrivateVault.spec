# -*- mode: python ; coding: utf-8 -*-
from PyInstaller.utils.hooks import collect_data_files, collect_submodules

block_cipher = None

datas = [
    ('models/face_detection_yunet_2023mar.onnx', 'models'),
    ('models/face_recognition_sface_2021dec.onnx', 'models'),
    ('models/2.7_80x80_MiniFASNetV2.onnx', 'models'),
    ('assets/app_icon.ico', 'assets'),
    ('assets/app_icon.png', 'assets'),
    ('assets/app_icon.svg', 'assets'),
    ('assets/chevron_dark.svg', 'assets'),
    ('assets/chevron_light.svg', 'assets'),
]

hiddenimports = [
    'sqlcipher3',
    'win32crypt',
    'cryptography',
    'cryptography.hazmat.primitives.ciphers.aead',
    'cryptography.hazmat.primitives.keywrap',
    'cryptography.hazmat.primitives.kdf.hkdf',
    'PIL',
    'cv2',
    'numpy',
    'PySide6.QtMultimedia',
    'PySide6.QtMultimediaWidgets',
]

a = Analysis(
    ['main.py'],
    pathex=['.'],
    binaries=[],
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=[],
    win_no_prefer_redirects=False,
    win_private_assemblies=False,
    cipher=block_cipher,
    noarchive=False,
)
pyz = PYZ(a.pure, a.zipped_data, cipher=block_cipher)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name='PrivateVault',
    icon='assets/app_icon.ico',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=True,
    console=False,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)
coll = COLLECT(
    exe,
    a.binaries,
    a.zipfiles,
    a.datas,
    strip=False,
    upx=True,
    upx_exclude=[],
    name='PrivateVault',
)

