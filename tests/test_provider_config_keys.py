import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from brushpass.providers.base import ConfigError
from brushpass.providers.generic_http import GenericHttpProvider
from brushpass.providers.github_app import GitHubAppProvider
from brushpass.providers.manual import ManualProvider


def test_typo_revoke_url_is_rejected():
    with pytest.raises(ConfigError, match="revoke_urll"):
        GenericHttpProvider().validate_config(
            {
                "url": "https://example.com/rotate",
                "revoke_urll": "https://example.com/revoke",
            }
        )


def test_typo_repository_and_expires_in_are_rejected(tmp_path):
    key = tmp_path / "key.pem"
    key.write_text("-----BEGIN PRIVATE KEY-----\nx\n")
    key.chmod(0o600)
    with pytest.raises(ConfigError, match="repositry"):
        GitHubAppProvider().validate_config(
            {
                "app_id": 1,
                "installation_id": 2,
                "private_key_path": str(key),
                "repositry": "only-this-repo",
                "expires_inn": 60,
            }
        )


def test_unknown_key_on_manual_is_rejected():
    with pytest.raises(ConfigError, match="instruction"):
        ManualProvider().validate_config({"instruction": "do it in the UI"})


def test_known_keys_still_validate(tmp_path):
    key = tmp_path / "key.pem"
    key.write_text("-----BEGIN PRIVATE KEY-----\nx\n")
    key.chmod(0o600)
    assert GenericHttpProvider().validate_config(
        {"url": "https://example.com/rotate", "revoke_url": "https://example.com/revoke"}
    )
    assert GitHubAppProvider().validate_config(
        {
            "app_id": 1,
            "installation_id": 2,
            "private_key_path": str(key),
            "repository": "only-this-repo",
            "expires_in": 60,
        }
    )
    assert ManualProvider().validate_config({"instructions": ["step"]}) == {
        "instructions": ["step"]
    }
    assert ManualProvider().validate_config({}) == {}
