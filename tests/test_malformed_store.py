import json
import os
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from brushpass.store import StorageError, TokenStore


def _write_store(tmp_path, payload):
    tokens_file = tmp_path / "tokens.json"
    tokens_file.write_text(json.dumps(payload))
    os.chmod(tokens_file, 0o600)


def _record(**overrides):
    record = {
        "id": "abc12345",
        "token_hash": "0" * 64,
        "scope": "github:org/repo:read",
        "label": None,
        "issued_at": "2027-01-01T00:00:00+00:00",
        "expires_at": "2027-01-02T00:00:00+00:00",
    }
    record.update(overrides)
    return record


@pytest.mark.parametrize("payload", [[], "oops", 42, None])
def test_non_object_store_is_a_clean_error(tmp_path, payload):
    _write_store(tmp_path, payload)
    with pytest.raises(StorageError, match="must contain a JSON object"):
        TokenStore(tmp_path)


@pytest.mark.parametrize(
    "payload, message",
    [
        ({"tokens": {"abc12345": {}}}, "tokens must be a list"),
        ({"tokens": ["oops"]}, "each token must be a JSON object"),
    ],
)
def test_malformed_tokens_container_is_a_clean_error(tmp_path, payload, message):
    _write_store(tmp_path, payload)
    with pytest.raises(StorageError, match=message):
        TokenStore(tmp_path)


@pytest.mark.parametrize("field", ["issued_at", "expires_at"])
def test_naive_timestamp_is_rejected_at_load(tmp_path, field):
    _write_store(tmp_path, {"tokens": [_record(**{field: "2027-01-01T00:00:00"})]})
    with pytest.raises(StorageError, match=f"{field} must include a timezone offset"):
        TokenStore(tmp_path)


def test_aware_timestamps_still_load(tmp_path):
    _write_store(tmp_path, {"tokens": [_record()], "revocation_epoch": 3})
    store = TokenStore(tmp_path)
    assert [record.id for record in store.list_all()] == ["abc12345"]
    assert store.epoch == 3
