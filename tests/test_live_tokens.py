import argparse
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from brushpass import nuke
from brushpass.cli import cmd_list
from brushpass.models import TokenRecord
from brushpass.scan import exit_code, fix_findings, scan_blobs
from brushpass.scanner import Scanner
from brushpass.sources import Blob
from brushpass.store import TokenStore


def _mint(store, scanner=None, **kwargs):
    now = datetime.now(UTC)
    plaintext = TokenRecord.generate_token()
    record, _ = TokenRecord.create(
        plaintext_token=plaintext,
        scope="github:org/repo:read",
        label=None,
        issued_at=now,
        expires_at=now + timedelta(hours=2),
        fingerprint=scanner.fingerprint(plaintext) if scanner else None,
        **kwargs,
    )
    store.add(record)
    return record, plaintext


def test_stale_token_is_not_live(tmp_path):
    store = TokenStore(tmp_path)
    record, _ = _mint(store)
    assert store.is_live(store.find_by_id(record.id))
    store.bump_epoch()
    assert not store.is_live(store.find_by_id(record.id))


def test_spent_token_is_not_live(tmp_path):
    store = TokenStore(tmp_path)
    record, _ = _mint(store, max_uses=1)
    record.remaining = 0
    store.add(record)
    assert not store.find_by_id(record.id).revoked
    assert not store.is_live(store.find_by_id(record.id))


def test_nuke_plan_and_revoke_all_skip_stale(tmp_path):
    store = TokenStore(tmp_path)
    record, _ = _mint(store)
    store.bump_epoch()
    assert nuke.plan(store)["live_tokens"] == []
    assert store.revoke_all_live() == []
    assert store.epoch == 1
    assert not store.find_by_id(record.id).revoked


def test_revoke_all_live_still_kills_live(tmp_path):
    store = TokenStore(tmp_path)
    stale, _ = _mint(store)
    store.bump_epoch()
    live, _ = _mint(store)
    assert nuke.plan(store)["live_tokens"] == [live.id]
    assert store.revoke_all_live() == [live.id]
    assert store.epoch == 2
    assert store.find_by_id(live.id).revoked
    assert not store.find_by_id(stale.id).revoked


def test_scan_reports_stale_leak_as_dead(tmp_path):
    store = TokenStore(tmp_path)
    scanner = Scanner(key=b"x" * 32, path=tmp_path / "scanner.key")
    record, plaintext = _mint(store, scanner=scanner)
    blob = Blob(location="notes.md", source="file", data=f"token {plaintext}\n".encode())

    report = scan_blobs([blob], store, scanner)
    assert [f.live for f in report.findings] == [True]
    assert exit_code(report) == 2

    store.bump_epoch()
    report = scan_blobs([blob], store, scanner)
    assert [f.live for f in report.findings] == [False]
    assert exit_code(report) == 0
    fix_findings(store, report)
    assert report.revoked == []
    assert not store.find_by_id(record.id).revoked


def test_list_shows_stale_not_active(tmp_path, capsys):
    store = TokenStore(tmp_path)
    record, _ = _mint(store)
    store.bump_epoch()
    assert cmd_list(argparse.Namespace(json=False), None, store, None) == 0
    out = capsys.readouterr().out
    assert record.id in out
    assert "stale" in out
    assert "active" not in out
