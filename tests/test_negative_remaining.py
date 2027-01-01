import argparse
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from brushpass.cli import cmd_list
from brushpass.envout import EnvError, find_live_by_token
from brushpass.handoff import HandoffError, mint_handoff_token
from brushpass.models import TokenRecord
from brushpass.scope import Scope
from brushpass.store import TokenStore


def _overdrawn(store):
    now = datetime.now(UTC)
    plaintext = TokenRecord.generate_token()
    record, _ = TokenRecord.create(
        plaintext_token=plaintext,
        scope="github:org/repo:read",
        label=None,
        issued_at=now,
        expires_at=now + timedelta(hours=2),
        max_uses=1,
    )
    record.remaining = -1
    store.add(record)
    return record, plaintext


def test_env_refuses_overdrawn_token(tmp_path):
    store = TokenStore(tmp_path)
    _, plaintext = _overdrawn(store)
    with pytest.raises(EnvError, match="no uses left"):
        find_live_by_token(store, plaintext)


def test_overdrawn_parent_cannot_derive(tmp_path):
    store = TokenStore(tmp_path)
    parent, _ = _overdrawn(store)
    with pytest.raises(HandoffError, match="no uses left"):
        mint_handoff_token(
            store,
            scope=Scope.parse("github:org/repo:read"),
            ttl_delta=timedelta(hours=1),
            parent_id=parent.id,
        )
    assert [r.id for r in store.list_all()] == [parent.id]


def test_list_shows_overdrawn_as_exhausted(tmp_path, capsys):
    store = TokenStore(tmp_path)
    _overdrawn(store)
    assert cmd_list(argparse.Namespace(json=False), None, store, None) == 0
    out = capsys.readouterr().out
    assert "exhausted" in out
    assert "active" not in out


def test_prune_sweeps_overdrawn(tmp_path):
    store = TokenStore(tmp_path)
    record, _ = _overdrawn(store)
    assert store.prune() == 1
    assert store.find_by_id(record.id) is None
