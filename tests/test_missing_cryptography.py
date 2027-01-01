import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from brushpass import audit, credentials


def test_missing_cryptography_leaves_no_empty_key(tmp_path, monkeypatch):
    def missing():
        raise credentials.CredentialError("missing")

    monkeypatch.setattr(credentials, "_fernet_types", missing)
    with pytest.raises(credentials.CredentialError):
        credentials.load_data_key(tmp_path)
    assert not (tmp_path / "credentials.key").exists()


def test_missing_cryptography_leaves_no_empty_audit_log(tmp_path, monkeypatch):
    def missing():
        raise audit.AuditError("missing")

    monkeypatch.setattr(audit, "_ed25519", missing)
    with pytest.raises(audit.AuditError):
        audit.AuditLog(tmp_path).record("test")
    assert not (tmp_path / "audit.log").exists()
