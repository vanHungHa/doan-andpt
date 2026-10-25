"""
Unit and integration tests for VaultService: file import, export verification,
tamper rejection on export, thumbnail encryption, deletion, and unsupported file handling.
"""
import os
import tempfile
import pytest
from PIL import Image

from crypto.key_manager import KeyManager
from database.db_manager import DBManager
from vault.vault_service import (
    VaultService,
    UnsupportedFileTypeError,
    IntegrityVerificationError,
)


@pytest.fixture
def test_vault():
    with tempfile.TemporaryDirectory() as tmpdir:
        key_store = os.path.join(tmpdir, "vault.keys")
        db_path = os.path.join(tmpdir, "vault.db")
        vault_root = os.path.join(tmpdir, "vault_store")

        km = KeyManager(key_store)
        km.initialize_vault("MasterPass123!")

        db = DBManager(db_path)
        db.connect(km.db_key_hex)

        vs = VaultService(vault_root, km, db)
        yield vs, km, db, tmpdir

        db.close()
        km.lock()


def test_import_image_and_export(test_vault):
    vs, km, db, tmpdir = test_vault

    # Create dummy PNG
    src_img_path = os.path.join(tmpdir, "sample.png")
    img = Image.new("RGB", (100, 100), color=(73, 109, 137))
    img.save(src_img_path)

    # Import
    item = vs.import_file(src_img_path, album_id=None, delete_original=False)
    assert item is not None
    assert item.display_name == "sample.png"
    assert item.original_ext == ".png"
    assert item.file_size > 0

    # Verify encrypted file exists
    enc_path = os.path.join(vs.files_dir, item.encrypted_filename)
    assert os.path.isfile(enc_path)

    # Verify thumbnail is generated and can be decrypted
    thumb_bytes = vs.get_thumbnail_bytes(item)
    assert thumb_bytes is not None
    assert len(thumb_bytes) > 0

    # Export
    export_dir = os.path.join(tmpdir, "exported")
    out_path = vs.export_file(item.file_uuid, export_dir)
    assert os.path.isfile(out_path)
    assert os.path.getsize(out_path) == os.path.getsize(src_img_path)


def test_import_unsupported_file(test_vault):
    vs, km, db, tmpdir = test_vault

    unsupported_file = os.path.join(tmpdir, "malicious.exe")
    with open(unsupported_file, "wb") as f:
        f.write(b"NOT_A_MEDIA_FILE")

    with pytest.raises(UnsupportedFileTypeError):
        vs.import_file(unsupported_file)


def test_tampered_export_detection(test_vault):
    vs, km, db, tmpdir = test_vault

    src_img_path = os.path.join(tmpdir, "sample.jpg")
    img = Image.new("RGB", (60, 60), color=(255, 0, 0))
    img.save(src_img_path)

    item = vs.import_file(src_img_path)
    enc_path = os.path.join(vs.files_dir, item.encrypted_filename)

    # Corrupt a byte in the encrypted file payload
    with open(enc_path, "r+b") as f:
        f.seek(100)
        b = f.read(1)[0]
        f.seek(-1, os.SEEK_CUR)
        f.write(bytes([b ^ 0x02]))

    # Export should fail authentication tag check
    export_dir = os.path.join(tmpdir, "exported_tampered")
    with pytest.raises(Exception):
        vs.export_file(item.file_uuid, export_dir)


def test_delete_file(test_vault):
    vs, km, db, tmpdir = test_vault

    src_img_path = os.path.join(tmpdir, "to_delete.png")
    img = Image.new("RGB", (50, 50), color=(0, 255, 0))
    img.save(src_img_path)

    item = vs.import_file(src_img_path)
    enc_path = os.path.join(vs.files_dir, item.encrypted_filename)
    assert os.path.isfile(enc_path)

    deleted = vs.delete_file(item.file_uuid)
    assert deleted is True
    assert not os.path.isfile(enc_path)
    assert vs.media_repo.get_by_uuid(item.file_uuid) is None

