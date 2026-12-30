"""Configuration management for brushpass."""

import os
from pathlib import Path

import yaml

DEFAULT_TTL = "2h"
MAX_TTL = "24h"
DEFAULT_CONFIG = {
    "default_ttl": DEFAULT_TTL,
    "max_ttl": MAX_TTL,
}

KNOWN_KEYS = ("default_ttl", "max_ttl", "notifications")
KNOWN_NOTIFICATION_KEYS = ("webhook_url",)


class ConfigFileError(Exception):
    """config.yaml exists but cannot be used as a mapping."""


def resolve_data_dir() -> Path:
    """The state directory: $BRUSHPASS_DATA_DIR, else ~/.brushpass."""
    data_dir = os.environ.get("BRUSHPASS_DATA_DIR")
    if data_dir:
        return Path(data_dir)
    return Path.home() / ".brushpass"


class Config:
    """Configuration loaded from ~/.brushpass/config.yaml."""

    def __init__(self, config_dir: Path | None = None):
        self.config_dir = config_dir or self._default_config_dir()
        self.config_file = self.config_dir / "config.yaml"
        self._data: dict = {}
        self._load()

    @staticmethod
    def _default_config_dir() -> Path:
        """Get default config directory."""
        return resolve_data_dir()

    def _load(self) -> None:
        """Load configuration from file, creating defaults if needed."""
        if self.config_file.exists():
            try:
                with open(self.config_file, encoding="utf-8") as f:
                    data = yaml.safe_load(f)
            except (OSError, UnicodeDecodeError, yaml.YAMLError) as e:
                raise ConfigFileError(f"cannot read config file {self.config_file}: {e}") from e
            if data is None:
                data = {}
            if not isinstance(data, dict):
                raise ConfigFileError(
                    f"config file {self.config_file} must contain a YAML "
                    f"mapping (key: value pairs), got {type(data).__name__}"
                )
            self._reject_unknown_keys(data)
            self._reject_empty_ttl_values(data)
            self._data = data
        else:
            self._data = DEFAULT_CONFIG.copy()
            self._save()

    def _reject_unknown_keys(self, data: dict) -> None:
        # An unknown key is a typo until proven otherwise, and ignoring
        # it fails open: `max-ttl: 1h` would leave the cap at the 24h
        # default while the operator believes mints are capped at 1h.
        unknown = [key for key in data if key not in KNOWN_KEYS]
        if unknown:
            raise ConfigFileError(
                f"config file {self.config_file} has unknown "
                f"key(s): {', '.join(repr(key) for key in unknown)}. "
                f"Expected only: {', '.join(KNOWN_KEYS)}"
            )
        notifications = data.get("notifications")
        if notifications is None:
            return
        if not isinstance(notifications, dict):
            raise ConfigFileError(
                f"config file {self.config_file}: 'notifications' must be a "
                f"YAML mapping (key: value pairs), got {type(notifications).__name__}"
            )
        unknown = [key for key in notifications if key not in KNOWN_NOTIFICATION_KEYS]
        if unknown:
            raise ConfigFileError(
                f"config file {self.config_file} has unknown "
                f"notifications key(s): {', '.join(repr(key) for key in unknown)}. "
                f"Expected only: {', '.join(KNOWN_NOTIFICATION_KEYS)}"
            )

    def _reject_empty_ttl_values(self, data: dict) -> None:
        for key in ("default_ttl", "max_ttl"):
            if key in data and data[key] is None:
                raise ConfigFileError(
                    f"config file {self.config_file}: '{key}' has no value. "
                    f"Give it a duration like '2h', or remove the key to "
                    f"use the default"
                )

    def _save(self) -> None:
        """Save configuration to file."""
        self.config_dir.mkdir(parents=True, exist_ok=True)
        self.config_file.parent.mkdir(parents=True, exist_ok=True)
        with open(self.config_file, "w") as f:
            yaml.dump(self._data, f, default_flow_style=False)
        # Set restrictive permissions
        self.config_file.chmod(0o600)

    @property
    def default_ttl(self) -> str:
        return self._data.get("default_ttl", DEFAULT_TTL)

    @property
    def max_ttl(self) -> str:
        return self._data.get("max_ttl", MAX_TTL)

    @property
    def webhook_url(self) -> str | None:
        """Rotation webhook URL, or None when unset.

        Read from ``notifications.webhook_url`` so the top level of the
        config stays about token minting and rotation notifications live
        under their own heading.
        """
        notifications = self._data.get("notifications") or {}
        if not isinstance(notifications, dict):
            return None
        url = notifications.get("webhook_url")
        return str(url).strip() if url else None

    @property
    def data_dir(self) -> Path:
        """Get the data directory path."""
        return self.config_dir
