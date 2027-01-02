"""Visual identity of the command line: header, copper colour and spinner.

Decorations are for people: none of them appears in a pipe, a file or a CI job.
"""

import os
import sys
from collections.abc import Iterator
from contextlib import contextmanager
from importlib.metadata import version
from typing import Literal, TextIO

from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn, TimeElapsedColumn
from rich.text import Text
from rich.theme import Theme

from copper.sast_scan import Step, silent

# "Copper red". A 256-colour terminal only shows an approximation of it.
COPPER = "#cb6d51"
# The copper box of the periodic table.
_TILE = (
    "┌──────────────┐",
    "│ 29           │",
    "│  ▄███▄       │",
    "│ ██▀ ▀▀ ██ ██ │",
    "│ ██▄ ▄▄ ██ ██ │",
    "│  ▀███▀ ▀███▀ │",
    "│    copper    │",
    "└──────────────┘",
)
_MIN_WIDTH = 40
# Section titles, command names and option flags of an argparse help.
_HEADINGS = r"(?m)^(usage:|positional arguments:|options:)"
_COMMANDS = r"(?m)^    [a-z]+(?=\s{2,}|$)"
_FLAGS = r"(?<![\w-])--?[A-Za-z][\w-]*"


def decorated(stream: TextIO) -> bool:
    """Tell whether a person is reading this stream."""
    return stream.isatty() and not os.environ.get("CI")


def _colours() -> Literal["auto", "truecolor"]:
    """Keep the exact copper in terminals that have 24-bit colour without saying so."""
    known = os.environ.get("WT_SESSION") or os.environ.get("TERM_PROGRAM") == "vscode"
    return "truecolor" if known else "auto"


def _console(stream: TextIO) -> Console:
    """Console writing to a stream, with our colours and nothing highlighted on its own."""
    return Console(
        file=stream,
        highlight=False,
        color_system=_colours(),
        theme=Theme({"progress.elapsed": "dim"}),
    )


def _mark(text: Text, label: str) -> None:
    """Append a name starting with the symbol of copper, the only part in colour."""
    text.append("[Cu]", style=f"bold {COPPER}")
    text.append(label.removeprefix("[Cu]"), style="bold")


def _can_draw(stream: TextIO) -> bool:
    """Tell whether the encoding of a stream has the box and block characters."""
    try:
        "".join(_TILE).encode(stream.encoding or "ascii")
    except (UnicodeEncodeError, LookupError):
        return False
    return True


def _header(release: str) -> Text:
    """The tile, with the name of the tool next to it."""
    side = {
        4: ("SAST & SCA companion", ""),
        6: (f"v{release}", "dim"),
    }
    text = Text()
    for index, line in enumerate(_TILE):
        text.append(line, style=COPPER)
        if index == 3:
            text.append("   ")
            _mark(text, "[Cu]pel")
        elif index in side:
            label, style = side[index]
            text.append("   ")
            text.append(label, style=style)
        text.append("\n")
    return text


def _line(release: str) -> Text:
    """The header on one line."""
    text = Text()
    _mark(text, "[Cu] copper")
    text.append(f" {release}", style="dim")
    return text


def show_header(stream: TextIO, compact: bool = False) -> None:
    """Print the logo, or a single line when asked or when it does not fit."""
    if not decorated(stream):
        return
    console = _console(stream)
    release = version("copper-cli")
    if compact or console.width < _MIN_WIDTH or not _can_draw(stream):
        console.print(_line(release))
    else:
        console.print(_header(release), end="")


def print_help(help_text: str, stream: TextIO) -> None:
    """Print a help message, with what can be typed in copper."""
    if not decorated(stream):
        stream.write(help_text)
        return
    text = Text(help_text)
    text.highlight_regex(_HEADINGS, f"bold {COPPER}")
    text.highlight_regex(_COMMANDS, COPPER)
    text.highlight_regex(_FLAGS, COPPER)
    _console(stream).print(text, end="", soft_wrap=True)


@contextmanager
def spinner(quiet: bool = False) -> Iterator[Step]:
    """Show the current step and the elapsed time while something slow runs.

    The engines give no reliable progress, so there is no progress bar.
    """
    if quiet or not decorated(sys.stderr):
        yield silent
        return
    columns = (
        SpinnerColumn(style=COPPER),
        TextColumn("{task.description}", style=COPPER, markup=False),
        TimeElapsedColumn(),
    )
    with Progress(*columns, console=_console(sys.stderr), transient=True) as progress:
        task = progress.add_task("Starting", total=None)

        def step(description: str) -> None:
            """Name what is running now."""
            progress.update(task, description=description)

        yield step


def warn(message: str) -> None:
    """Print a message built from untrusted text to the error output.

    Control characters are dropped and no line can be read as a CI workflow command.
    """
    lines = [
        "".join(c if c.isprintable() else " " for c in line).replace("##[", "## [")
        for line in message.splitlines() or [""]
    ]
    print("copper: " + "\n  | ".join(lines), file=sys.stderr)
