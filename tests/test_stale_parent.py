import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from brushpass.envout import EnvError, find_live_by_token
from brushpass.handoff import HandoffError, mint_handoff_token
from brushpass.models import TokenRecord
from brushpass.scope import Scope
from brushpass.store import TokenStore


def _parent(store, **kwargs):
    now = datetime.now(UTC)
    plaintext = TokenRecord.generate_token()
    record, _ = TokenRecord.create(
        plaintext_token=plaintext,
        scope="github:org/repo:read",
        label=None,
        issued_at=now,
        expires_at=now + timedelta(hours=2),
        **kwargs,
    )
    store.add(record)
    return record, plaintext


def _derive(store, parent):
    return mint_handoff_token(
        store,
        scope=Scope.parse("github:org/repo:read"),
        ttl_delta=timedelta(hours=1),
        parent_id=parent.id,
    )


def test_live_parent_still_derives(tmp_path):
    store = TokenStore(tmp_path)
    parent, _ = _parent(store)
    session, _ = _derive(store, parent)
    assert session.record.parent_id == parent.id


def test_stale_parent_cannot_derive(tmp_path):
    store = TokenStore(tmp_path)
    parent, _ = _parent(store)
    store.bump_epoch()
    assert store.is_stale(store.find_by_id(parent.id))
    assert not store.find_by_id(parent.id).revoked
    with pytest.raises(HandoffError, match="retired generation"):
        _derive(store, parent)
    assert [r.id for r in store.list_all()] == [parent.id]


def test_spent_parent_cannot_derive(tmp_path):
    store = TokenStore(tmp_path)
    parent, _ = _parent(store, max_uses=1)
    parent.remaining = 0
    store.add(parent)
    assert not store.find_by_id(parent.id).revoked
    with pytest.raises(HandoffError, match="no uses left"):
        _derive(store, parent)
    assert [r.id for r in store.list_all()] == [parent.id]


def test_env_refuses_stale_token(tmp_path):
    store = TokenStore(tmp_path)
    _, plaintext = _parent(store)
    assert find_live_by_token(store, plaintext)
    store.bump_epoch()
    with pytest.raises(EnvError, match="retired generation"):
        find_live_by_token(store, plaintext)
