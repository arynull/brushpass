import os
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from brushpass.config import Config, ConfigFileError


def _write(tmp_path, content):
    if isinstance(content, bytes):
        (tmp_path / "config.yaml").write_bytes(content)
    else:
        (tmp_path / "config.yaml").write_text(content)
    return tmp_path


@pytest.mark.parametrize(
    "content",
    [
        "- max_ttl: 1h\n",
        "hello\n",
        "42\n",
        "true\n",
        "max_ttl: [unclosed\n",
        b"\xff\xfe\x00bad",
    ],
)
def test_unusable_config_is_a_clean_error(tmp_path, content):
    with pytest.raises(ConfigFileError, match="config"):
        Config(_write(tmp_path, content))


@pytest.mark.parametrize("content", ["", "~\n", "max_ttl: 1h\n"])
def test_empty_and_mapping_config_still_load(tmp_path, content):
    config = Config(_write(tmp_path, content))
    assert config.max_ttl in ("24h", "1h")


@pytest.mark.parametrize(
    "content",
    [
        "max-ttl: 1h\n",
        "maxttl: 1h\n",
        "default-ttl: 30m\n",
        "max_ttl: 1h\nextra_key: true\n",
        "1: one\n",
        "notifications:\n  webhook: https://example.com/hook\n",
        "notifications: https://example.com/hook\n",
    ],
)
def test_unknown_config_key_is_a_clean_error(tmp_path, content):
    with pytest.raises(ConfigFileError, match="config"):
        Config(_write(tmp_path, content))


@pytest.mark.parametrize(
    "content",
    [
        "default_ttl: 30m\nmax_ttl: 1h\n",
        "notifications:\n  webhook_url: https://example.com/hook\n",
        "notifications:\n",
        "notifications: {}\n",
    ],
)
def test_known_config_keys_still_load(tmp_path, content):
    config = Config(_write(tmp_path, content))
    assert config.max_ttl in ("24h", "1h")


@pytest.mark.parametrize("key", ["default_ttl", "max_ttl"])
def test_empty_ttl_value_is_a_clean_error(tmp_path, key):
    with pytest.raises(ConfigFileError, match=key):
        Config(_write(tmp_path, f"{key}:\n"))


def test_cli_refuses_mint_with_empty_max_ttl(tmp_path):
    _write(tmp_path, "max_ttl:\n")
    env = {
        **os.environ,
        "BRUSHPASS_DATA_DIR": str(tmp_path),
        "PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src"),
    }
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "brushpass.cli",
            "mint",
            "--scope",
            "github:org/repo:read",
            "--ttl",
            "12h",
        ],
        capture_output=True,
        text=True,
        env=env,
    )
    assert result.returncode == 1
    assert "max_ttl" in result.stderr
    assert "Traceback" not in result.stderr


def test_cli_refuses_mint_past_typoed_max_ttl(tmp_path):
    _write(tmp_path, "max-ttl: 1h\n")
    env = {
        **os.environ,
        "BRUSHPASS_DATA_DIR": str(tmp_path),
        "PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src"),
    }
    result = subprocess.run(
        [
            sys.executable,
            "-m",
            "brushpass.cli",
            "mint",
            "--scope",
            "github:org/repo:read",
            "--ttl",
            "12h",
        ],
        capture_output=True,
        text=True,
        env=env,
    )
    assert result.returncode == 1
    assert "max-ttl" in result.stderr
    assert "Traceback" not in result.stderr


def test_cli_reports_bad_config_without_traceback(tmp_path):
    _write(tmp_path, "- max_ttl: 1h\n")
    env = {
        **os.environ,
        "BRUSHPASS_DATA_DIR": str(tmp_path),
        "PYTHONPATH": str(Path(__file__).resolve().parents[1] / "src"),
    }
    result = subprocess.run(
        [sys.executable, "-m", "brushpass.cli", "list"],
        capture_output=True,
        text=True,
        env=env,
    )
    assert result.returncode == 1
    assert "Error:" in result.stderr
    assert "Traceback" not in result.stderr
