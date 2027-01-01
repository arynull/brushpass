import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from brushpass.handoff import mint_handoff_token
from brushpass.models import TokenRecord
from brushpass.scope import Scope
from brushpass.store import TokenStore


def _parent(store, credential_label=None):
    now = datetime.now(UTC)
    record, _ = TokenRecord.create(
        plaintext_token=TokenRecord.generate_token(),
        scope="github:org/*:read",
        label=None,
        issued_at=now,
        expires_at=now + timedelta(hours=2),
        credential_label=credential_label,
    )
    store.add(record)
    return record


def _derive(store, parent):
    session, _ = mint_handoff_token(
        store,
        scope=Scope.parse("github:org/repo:read"),
        ttl_delta=timedelta(hours=1),
        parent_id=parent.id,
    )
    return session.record


def test_child_inherits_parent_credential_linkage(tmp_path):
    store = TokenStore(tmp_path)
    parent = _parent(store, credential_label="ci-deploy")
    child = _derive(store, parent)
    assert child.credential_label == "ci-deploy"
    assert store.find_by_id(child.id).credential_label == "ci-deploy"


def test_rotation_revoke_selection_catches_child(tmp_path):
    store = TokenStore(tmp_path)
    parent = _parent(store, credential_label="ci-deploy")
    child = _derive(store, parent)
    epoch = store.epoch
    linked = [
        record.id
        for record in store.list_all()
        if record.credential_label == "ci-deploy" and record.is_live(epoch)
    ]
    assert sorted(linked) == sorted([parent.id, child.id])


def test_child_of_untethered_parent_stays_untethered(tmp_path):
    store = TokenStore(tmp_path)
    parent = _parent(store)
    child = _derive(store, parent)
    assert child.credential_label is None


def test_handoff_without_parent_has_no_credential_linkage(tmp_path):
    store = TokenStore(tmp_path)
    session, parent = mint_handoff_token(
        store,
        scope=Scope.parse("github:org/repo:read"),
        ttl_delta=timedelta(hours=1),
    )
    assert parent is None
    assert session.record.credential_label is None
