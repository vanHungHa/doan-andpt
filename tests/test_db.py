"""
Unit tests for database module: SQLCipher encryption, table creation,
biometric vector encryption with bio_key, wrong key rejection, and repositories.
"""
import os
import tempfile
import pytest

from database.db_manager import DBManager, DatabaseError
from database.repositories import (
    BiometricRepository,
    MediaRepository,
    AlbumRepository,
    SettingsRepository,
    AuditLogRepository,
)


def test_sqlcipher_encryption_and_repositories():
    with tempfile.TemporaryDirectory() as tmpdir:
        db_path = os.path.join(tmpdir, "vault.db")
        db_key_hex = os.urandom(32).hex()
        bio_key = os.urandom(32)

        # 1. Connect and initialize schema
        mgr = DBManager(db_path)
        mgr.connect(db_key_hex)
        assert mgr.is_connected

        # 2. Test BiometricRepository with double-layer encryption
        bio_repo = BiometricRepository(mgr)
        raw_embedding = os.urandom(128 * 4)  # 128 float32 values
        profile_id = bio_repo.save_embedding("PrimaryUser", raw_embedding, bio_key)
        assert profile_id > 0
        assert bio_repo.has_enrolled_profiles()

        loaded = bio_repo.load_all_embeddings(bio_key)
        assert len(loaded) == 1
        assert loaded[0]["embedding_bytes"] == raw_embedding
        assert loaded[0]["label"] == "PrimaryUser"

        # 3. Test Albums and MediaRepository
        album_repo = AlbumRepository(mgr)
        album_id = album_repo.create_album("Gia đình", "Ảnh kỷ niệm gia đình")
        assert album_id > 0

        albums = album_repo.list_albums()
        assert len(albums) == 1
        assert albums[0].name == "Gia đình"

        media_repo = MediaRepository(mgr)
        item_id = media_repo.add_media(
            file_uuid="uuid-1234-abcd",
            display_name="ky_niem.jpg",
            original_ext=".jpg",
            mime_type="image/jpeg",
            file_size=1024000,
            encrypted_filename="enc_1234.enc",
            encrypted_thumbnail=b"fake_enc_thumb",
            album_id=album_id,
            duration_sec=0.0,
            checksum_sha256="abcdef123456",
        )
        assert item_id > 0

        items = media_repo.list_media()
        assert len(items) == 1
        assert items[0].display_name == "ky_niem.jpg"
        assert items[0].album_id == album_id

        # Search filter
        search_res = media_repo.list_media(search_query="ky_niem")
        assert len(search_res) == 1
        empty_search = media_repo.list_media(search_query="non_existent")
        assert len(empty_search) == 0

        # Rename
        media_repo.rename_media("uuid-1234-abcd", "ky_niem_moi.jpg")
        updated_item = media_repo.get_by_uuid("uuid-1234-abcd")
        assert updated_item.display_name == "ky_niem_moi.jpg"

        # 4. Settings and Audit logs
        settings_repo = SettingsRepository(mgr)
        assert settings_repo.get_setting("auto_lock_minutes") == "5"
        settings_repo.set_setting("auto_lock_minutes", "10")
        assert settings_repo.get_setting("auto_lock_minutes") == "10"

        audit_repo = AuditLogRepository(mgr)
        audit_repo.log("VAULT_INIT", "SUCCESS", "Vault initialized with master key")

        mgr.close()
        assert not mgr.is_connected

        # 5. Verify database cannot be read with wrong key
        wrong_mgr = DBManager(db_path)
        wrong_key = os.urandom(32).hex()
        with pytest.raises(DatabaseError):
            wrong_mgr.connect(wrong_key)

        # 6. Verify database can be reopened with correct key
        reopened_mgr = DBManager(db_path)
        reopened_mgr.connect(db_key_hex)
        reopened_media = MediaRepository(reopened_mgr).list_media()
        assert len(reopened_media) == 1

        # 7. Verify atomic biometric profile replacement
        reopened_bio = BiometricRepository(reopened_mgr)
        old_emb = os.urandom(512)
        new_emb = os.urandom(512)
        reopened_bio.save_embedding("OldUser", old_emb, bio_key)
        reopened_bio.replace_embedding("NewUser", new_emb, bio_key)
        loaded = reopened_bio.load_all_embeddings(bio_key)
        assert len(loaded) == 1
        assert loaded[0]["label"] == "NewUser"
        assert loaded[0]["embedding_bytes"] == new_emb
        reopened_mgr.close()

