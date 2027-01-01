import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from brushpass.cli import _agent_cmd


def test_only_leading_separator_is_stripped():
    assert _agent_cmd(["--", "my-agent", "--", "--flag"]) == ["my-agent", "--", "--flag"]


def test_no_separator_keeps_argv():
    assert _agent_cmd(["my-agent", "--"]) == ["my-agent", "--"]
    assert _agent_cmd([]) == []
    assert _agent_cmd(None) == []
