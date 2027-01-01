"""The historical CLI demonstrations are retired (not migrated). They must refuse to run and must not reach Core.

The demonstrations recorded a generic ``human_approved`` event as approval. Core no longer accepts that (Decision B), so the commands
depend on an obsolete authorization contract. Their earlier tests covered that contract, so they are replaced by these retirement
tests. The earlier tests remain in git history.
"""

from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from aigov_py import cli, cli_exit
from aigov_py.cli import main

RETIRED = ["run demo", "run demo-deterministic"]


@pytest.mark.parametrize("argv", [["run", "demo"], ["run", "demo-deterministic"]])
def test_retired_demo_refuses_with_a_stable_message_and_exit_status(
    argv: list[str], capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("AIGOV_AUDIT_BASE_URL", "https://audit.example.test")
    monkeypatch.setenv("AIGOV_API_KEY", "secret")
    code = main(argv)
    assert code == cli_exit.EX_USAGE
    err = capsys.readouterr().err
    assert "is retired" in err and "not a migration" in err
    assert "examples/model-promotion-quickstart" in err


@pytest.mark.parametrize("argv", [["run", "demo"], ["run", "demo-deterministic"], ["demo-golden-path", "--output-dir", "x"]])
def test_retired_demo_sends_nothing_and_runs_no_demo_code(argv: list[str], monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AIGOV_AUDIT_BASE_URL", "https://audit.example.test")
    monkeypatch.setenv("AIGOV_API_KEY", "secret")
    with (
        patch("aigov_py.cli.AIGovClient") as client_cls,
        patch("aigov_py.cli.submit_event") as submit,
        patch("aigov_py.cli.run_demo", side_effect=AssertionError("retired demo ran")),
        patch("aigov_py.cli.run_demo_deterministic", side_effect=AssertionError("retired demo ran")),
        patch("aigov_py.cli.generate_demo_golden_path", side_effect=AssertionError("retired demo ran")),
    ):
        client_cls.return_value = MagicMock()
        code = main(argv)
    assert code == cli_exit.EX_USAGE
    submit.assert_not_called()
    client_cls.assert_not_called()


def test_the_retirement_table_names_every_retired_command() -> None:
    assert set(cli.RETIRED_COMMANDS) == {"run demo", "run demo-deterministic", "demo-golden-path"}
    assert all(reason for reason in cli.RETIRED_COMMANDS.values())


def test_retired_demo_writes_no_files(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(tmp_path)
    assert main(["demo-golden-path", "--output-dir", str(tmp_path / "out")]) == cli_exit.EX_USAGE
    assert not (tmp_path / "out").exists()
    assert list(tmp_path.iterdir()) == []
