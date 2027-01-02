"""Tests of the header, the help colours and the spinner."""

import io
import sys

import pytest

from copper.cli import build_parser, main
from copper.ui import show_header, spinner, warn


class Terminal(io.TextIOWrapper):
    """A stream that a person reads."""

    def __init__(self, encoding: str = "utf-8") -> None:
        """Keep what is written in memory."""
        super().__init__(io.BytesIO(), encoding=encoding, write_through=True)

    def isatty(self) -> bool:
        """Pretend to be a terminal."""
        return True

    def text(self) -> str:
        """Everything written so far."""
        buffer = self.buffer
        assert isinstance(buffer, io.BytesIO)
        return buffer.getvalue().decode(self.encoding)


@pytest.fixture(autouse=True)
def plain_terminal(monkeypatch: pytest.MonkeyPatch) -> None:
    """A wide terminal without colour, outside CI."""
    monkeypatch.delenv("CI", raising=False)
    for name in ("FORCE_COLOR", "COLORTERM", "WT_SESSION", "TERM_PROGRAM"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("NO_COLOR", "1")
    monkeypatch.setenv("TERM", "dumb")
    monkeypatch.setenv("COLUMNS", "100")


def test_header_is_a_tile_with_the_name() -> None:
    """The logo says what the tool is."""
    terminal = Terminal()
    show_header(terminal)
    lines = terminal.text().splitlines()
    assert len(lines) == 8
    assert lines[3].endswith("[Cu]pel")
    assert "copper" in lines[6]


@pytest.mark.parametrize(("encoding", "columns"), [("ascii", "100"), ("utf-8", "30")])
def test_header_falls_back_to_one_line(
    encoding: str, columns: str, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A terminal that cannot show the logo still gets the name."""
    # A "dumb" terminal has no size for rich.
    monkeypatch.setenv("TERM", "xterm")
    monkeypatch.setenv("COLUMNS", columns)
    terminal = Terminal(encoding)
    show_header(terminal)
    assert "copper" in terminal.text()
    assert "▄" not in terminal.text()
    assert len(terminal.text().splitlines()) == 1


def test_compact_header_colours_the_symbol_only(monkeypatch: pytest.MonkeyPatch) -> None:
    """One line, in 24-bit colour where the terminal is known to have it."""
    monkeypatch.delenv("NO_COLOR")
    monkeypatch.setenv("TERM", "xterm-256color")
    monkeypatch.setenv("TERM_PROGRAM", "vscode")
    terminal = Terminal()
    show_header(terminal, compact=True)
    coloured, _, plain = terminal.text().partition("[Cu]")
    assert coloured.endswith("38;2;203;109;81m")
    assert "38;2" not in plain
    assert len(terminal.text().splitlines()) == 1


def test_nothing_outside_a_terminal(monkeypatch: pytest.MonkeyPatch) -> None:
    """Pipes, files and CI jobs get no decoration."""
    pipe = io.StringIO()
    show_header(pipe)
    assert pipe.getvalue() == ""
    monkeypatch.setenv("CI", "true")
    job = Terminal()
    show_header(job)
    assert job.text() == ""


def test_help_keeps_its_layout(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The decorated help says the same as the plain one, under the logo for the main one."""
    parser = build_parser()
    parser.print_help()
    assert capsys.readouterr().out == parser.format_help()
    terminal = Terminal()
    monkeypatch.setattr(sys, "stdout", terminal)
    parser.print_help()
    assert "[Cu]pel" in terminal.text()
    assert terminal.text().endswith(parser.format_help())


def test_argparse_does_not_colour_on_its_own(monkeypatch: pytest.MonkeyPatch) -> None:
    """The colours of the help are ours, whatever the Python version."""
    monkeypatch.delenv("NO_COLOR")
    monkeypatch.setenv("TERM", "xterm")
    monkeypatch.setenv("FORCE_COLOR", "1")
    monkeypatch.setattr(sys, "stdout", Terminal())
    assert "\x1b" not in build_parser().format_help()


def test_no_command_shows_the_help(capsys: pytest.CaptureFixture[str]) -> None:
    """It explains itself and still fails, so that a pipeline does not pass silently."""
    assert main([]) == 2
    assert "positional arguments" in capsys.readouterr().out


def test_spinner_is_silent_without_terminal(capsys: pytest.CaptureFixture[str]) -> None:
    """Steps are accepted and not shown."""
    with spinner() as step:
        step("Scanning")
    assert capsys.readouterr() == ("", "")


def test_untrusted_messages_cannot_forge_lines(capsys: pytest.CaptureFixture[str]) -> None:
    """No control character, and no line that a CI would read as a command."""
    warn("bad key\n::error::forged\r\x1b[31m##[add-mask]x")
    lines = capsys.readouterr().err.splitlines()
    assert lines[0] == "copper: bad key"
    assert all(line.startswith("  | ") and "\x1b" not in line for line in lines[1:])
    assert "##[" not in "".join(lines)
