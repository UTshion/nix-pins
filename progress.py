"""Progress bar and spinner for the slow parts (stdlib only, Python 3.9+).

    with Progress("compiling", "Building foo", keep=True):
        ...                # leaves "✔ Building foo  12.3s" behind, or ✖ on an error

    with Progress("searching", "Checking upstream versions", total=len(entries)) as p:
        p.note(entry)      # what is being worked on
        p.advance()
        p.say("found it")  # print() that does not break the line

Without ``total`` it is a spinner with the elapsed time: a share nobody knows is
never made up.

It draws on stderr, and only on a terminal. In a pipe or a log, with ``CI`` set or
with ``TERM=dumb``, nothing is written. ``NO_COLOR`` drops the colours. Nothing is
drawn in the first 0.3 s, so short work does not flicker.

The title of the window or tab says the same, so a long run can be followed from
another tab. It is put back at the end.

The frames, their speed, the smooth bar, the ticks with a time and the title are
from cli-kit (https://github.com/benjilx/cli-kit, MIT, (c) 2026 Ben Gordon), as
of 1.23.0.
"""
from __future__ import annotations

import atexit
from contextlib import contextmanager
import os
import signal
import sys
import threading
import time
from typing import Any, Callable, Iterable, Iterator, List, Optional, TextIO, Tuple
import unicodedata

from lang import L

DELAY_SECONDS = 0.3
BAR_WIDTH = 26
BAR_MIN = 8

# kind of work -> (ms per frame, frames), as in cli-kit's spinners.json.
SPINNERS = {
    "searching": (100, ["●···", "·●··", "··●·", "···●", "···●", "··●·", "·●··", "●···"]),
    "reading": (200, ["▬╍╍╍", "╍▬╍╍", "╍╍▬╍", "╍╍╍▬", "╍╍╍╍"]),
    "installing": (100, ["▁▁▁▁", "▔▁▁▁", "▀▁▁▁", "▄▁▁▁", "▄▔▁▁", "▄▀▁▁", "▄▄▁▁", "▄▄▔▁",
                         "▄▄▀▁", "▄▄▄▁", "▄▄▄▔", "▄▄▄▀", "▄▄▄▄", "▄▄▄▄", "▄▄▄▄", "▄▄▄▄"]),
    "testing": (200, ["○○○○", "○○○○", "○●○○", "○●○●", "●●○●", "●●●●", "●●●●", "●●●●"]),
    "compiling": (100, ["▌  ▐", "▌  ▐", "▌  ▐", "▐  ▌", " ▌▐ ", " ▐▌ ", " ▐▌ ", " ▐▌ "]),
    "connecting": (100, ["●──○", "○•─○", "○─•○", "○──●", "○──●", "○─•○", "○•─○", "●──○"]),
    "rateLimited": (500, ["◷", "◶", "◵", "◴"]),
}
PARTS = ["", "▏", "▎", "▍", "▌", "▋", "▊", "▉"]

ACCENT, DIM, RED, GREEN, RESET = "\x1b[36m", "\x1b[2m", "\x1b[31m", "\x1b[32m", "\x1b[0m"
ERASE, HIDE, SHOW = "\r\x1b[2K", "\x1b[?25l", "\x1b[?25h"

TITLE_KEEP, TITLE_BACK = "\x1b[22;0t", "\x1b]0;\x07\x1b[23;0t"  # xterm's title stack

Segment = Tuple[str, str]  # (text, style)


# ── text ─────────────────────────────────────────────────────────────────────


def width(text: str) -> int:
    """Columns on the terminal: a full-width character takes two."""
    return sum(0 if unicodedata.combining(c) else 2 if unicodedata.east_asian_width(c) in "WF" else 1 for c in text)


def pad(text: str, columns: int) -> str:
    """``ljust``, by columns on the terminal."""
    return text + " " * (columns - width(text))


def clip(text: str, room: int) -> str:
    """``text`` in at most ``room`` columns, with … where it was cut."""
    if width(text) <= room:
        return text
    out, used = "", 0
    for c in text:
        used += width(c)
        if used > room - 1:
            break
        out += c
    return out + "…" if room > 0 else ""


def one_line(text: str) -> str:
    """No line break, tab or escape: a name from a disk must not move the cursor."""
    return " ".join("".join(c if c.isprintable() else " " for c in text).split())


def bar(share: float, size: int) -> Tuple[str, str]:
    """(filled part, rest) of a bar that grows by eighths of a character."""
    eighths = int(min(max(share, 0.0), 1.0) * size * 8)
    if share > 0 and eighths == 0:
        eighths = 1
    filled = "█" * (eighths // 8) + PARTS[eighths % 8]
    return filled, "·" * (size - len(filled))


def human_size(size: float) -> str:
    for unit in ("B", "KB", "MB"):
        if size < 1000:
            return f"{size:.0f} {unit}"
        size /= 1000
    return f"{size:.1f} GB"


def clock(seconds: float) -> str:
    minutes, secs = divmod(int(seconds), 60)
    return f"{minutes}:{secs:02d}"


def took(seconds: float) -> str:
    """How long a finished step took: 2.4s, 1:07."""
    return clock(seconds) if seconds >= 60 else f"{int(max(seconds, 0) * 10) / 10:.1f}s"


def layout(columns: int, spinner: str, label: str, detail: str, done: float, total: Optional[float],
           elapsed: float, in_bytes: bool = False) -> List[Segment]:
    """One line that fits in ``columns``. The detail goes first, then the bar gets narrower, then the label is cut."""
    room = max(columns - 1, 1)  # the last column would wrap on some terminals
    if total:
        done = min(done, total)
        share = done / total
        sizes = f"{human_size(done)}/{human_size(total)}" if in_bytes else f"{int(done)}/{int(total)}"
        tail = f"{int(share * 100):3d}%  {sizes}"
        spare = room - width(spinner) - width(label) - width(tail) - 6
        size = min(BAR_WIDTH, max(BAR_MIN, spare))
        label = clip(label, max(room - width(spinner) - width(tail) - size - 6, 0))
        filled, rest = bar(share, size)
        line = [(spinner, ACCENT), (f"  {label}  ", ""), (filled, ACCENT), (rest, DIM), (f"  {tail}", "")]
    else:
        tail = clock(elapsed)
        label = clip(label, max(room - width(spinner) - width(tail) - 4, 0))
        line = [(spinner, ACCENT), (f"  {label}  ", ""), (tail, DIM)]
    spare = room - sum(width(text) for text, _ in line) - 2
    if detail and spare >= 6:
        line.append((f"  {clip(detail, spare)}", DIM))
    kept: List[Segment] = []
    for text, style in line:  # a terminal too narrow for even the shortest form
        text = clip(text, room)
        room -= width(text)
        kept.append((text, style))
    return kept


# ── the terminal ─────────────────────────────────────────────────────────────


def animated(stream: TextIO, spinner: str = "") -> bool:
    """May this stream get control characters?"""
    if os.environ.get("CI") or os.environ.get("TERM") == "dumb":
        return False
    try:
        if not stream.isatty():
            return False
        "".join([*PARTS, "█·…✘✔✖", spinner]).encode(getattr(stream, "encoding", None) or "utf-8")
    except (OSError, ValueError, LookupError):  # closed, or a code page without these characters
        return False
    return os.name != "nt" or _windows_escapes(stream)


def _windows_escapes(stream: TextIO) -> bool:
    """The Windows console handles escape sequences only when asked to."""
    try:
        import ctypes
        import msvcrt

        kernel, mode = ctypes.windll.kernel32, ctypes.c_uint32()
        handle = ctypes.c_void_p(msvcrt.get_osfhandle(stream.fileno()))
        return bool(kernel.GetConsoleMode(handle, ctypes.byref(mode)) and kernel.SetConsoleMode(handle, mode.value | 4))
    except (ImportError, AttributeError, OSError, ValueError):
        return False


def _columns(stream: TextIO) -> int:
    try:
        return os.get_terminal_size(stream.fileno()).columns or 80
    except (OSError, ValueError):
        return 80


class _Title:
    """The title of the window or tab. Kept once and put back when the program
    ends, not after each line: that would flicker."""

    def __init__(self) -> None:
        self.stream: Optional[TextIO] = None
        self.text = ""

    def set(self, stream: TextIO, text: str) -> None:
        if text == self.text and stream is self.stream:
            return
        if self.stream is not stream:
            self.back()
            stream.write(TITLE_KEEP)
            self.stream = stream
            atexit.register(self.back)
        self.text = text
        stream.write(f"\x1b]0;{text}\x07")

    def back(self) -> None:
        stream, self.stream, self.text = self.stream, None, ""
        atexit.unregister(self.back)
        if stream is not None:
            try:
                stream.write(TITLE_BACK)
                stream.flush()
            except (OSError, ValueError):  # the terminal went away
                pass


TITLE = _Title()


class Progress:
    """The line of one piece of work. Use it as a context manager; two at once would fight over the line."""

    def __init__(self, kind: str, label: str, total: Optional[float] = None, *, done: float = 0, in_bytes: bool = False,
                 keep: bool = False, stream: Optional[TextIO] = None) -> None:
        self.interval, self.frames = SPINNERS[kind][0] / 1000, SPINNERS[kind][1]
        self.label, self.total, self.done, self.in_bytes = one_line(label), total, done, in_bytes
        self.detail = ""
        self.keep = keep
        self._waits: List[str] = []  # pauses going on now (lookups run in parallel)
        self.stream = stream or sys.stderr
        self.active = animated(self.stream, "".join(self.frames))
        self.colour = not os.environ.get("NO_COLOR")
        self.drawn = False  # the line is on the screen now
        self.shown = False  # it was, at some point
        self._lock = threading.RLock()  # a signal handler may run inside say()
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._handlers: dict = {}
        self._started = 0.0

    # what the work reports

    def note(self, detail: object) -> None:
        self.detail = one_line(str(detail)) if self.active else ""

    def advance(self, by: float = 1) -> None:
        with self._lock:  # the parallel lookups report from their own threads
            self.done += by

    @contextmanager
    def waiting(self, why: str) -> Iterator[None]:
        """Nothing moves until a pause is over: show why instead of the detail."""
        with self._lock:
            self._waits.append(one_line(why))
        try:
            yield
        finally:
            with self._lock:
                self._waits.remove(one_line(why))

    def track(self, items: Iterable[Any], name: Callable[[Any], object] = str) -> Iterator[Any]:
        """The items one by one, naming each and counting it when the next is asked for."""
        for item in items:
            self.note(name(item))
            yield item
            self.advance()

    def turn(self, kind: str, label: str, total: Optional[float] = None, *, in_bytes: bool = False) -> None:
        """Go on with the next piece of work on the same line."""
        with self._lock:
            self.interval, self.frames = SPINNERS[kind][0] / 1000, SPINNERS[kind][1]
            self.label, self.total, self.detail = one_line(label), total, ""
            self.done, self.in_bytes = 0, in_bytes
            self._started = time.monotonic()

    def say(self, text: object, file: Optional[TextIO] = None) -> None:
        """print() above the line. Off a terminal it is print()."""
        with self.quiet():
            print(text, file=file or sys.stdout, flush=True)

    @contextmanager
    def quiet(self) -> Iterator[None]:
        """Take the line away while something else writes; the next frame draws it again."""
        with self._lock:
            self._erase()
            yield

    # drawing

    def _write(self, text: str) -> None:
        try:
            self.stream.write(text)
            self.stream.flush()
        except (OSError, ValueError):  # the terminal went away
            self.active = False
            self._stop.set()

    def _paint(self, segments: List[Segment]) -> str:
        return "".join(f"{style}{text}{RESET}" if style and text and self.colour else text for text, style in segments)

    def _draw(self) -> None:
        elapsed = time.monotonic() - self._started
        interval, frames = self.interval, self.frames
        if self._waits:
            interval, frames = SPINNERS["rateLimited"][0] / 1000, SPINNERS["rateLimited"][1]
        frame = frames[int(elapsed / interval) % len(frames)]
        detail = self._waits[-1] if self._waits else self.detail
        line = layout(_columns(self.stream), frame, self.label, detail, self.done, self.total, elapsed, self.in_bytes)
        self._write((ERASE if self.drawn else HIDE + ERASE) + self._paint(line))
        self.drawn = self.shown = True
        share = f" {int(min(self.done / self.total, 1) * 100)}%" if self.total else ""
        try:
            TITLE.set(self.stream, f"{self.label}{share}")
        except (OSError, ValueError):  # the terminal went away
            self.active = False

    def _erase(self) -> None:
        if self.drawn:
            self.drawn = False
            self._write(ERASE + SHOW)

    def _loop(self) -> None:
        wait = DELAY_SECONDS
        while not self._stop.wait(wait):
            with self._lock:
                if not self._stop.is_set():
                    self._draw()
            wait = self.interval

    # start and end

    def __enter__(self) -> "Progress":
        self._started = time.monotonic()
        if self.active:
            self._catch_signals()
            atexit.register(self.close)
            self._thread = threading.Thread(target=self._loop, name="progress", daemon=True)
            self._thread.start()
        return self

    def __exit__(self, kind: Any, value: Any, _trace: Any) -> None:
        shown = self.shown
        seconds = time.monotonic() - self._started
        self.close()
        stopped = isinstance(value, KeyboardInterrupt) or (
            isinstance(value, SystemExit) and isinstance(value.code, int) and value.code >= 128)
        if stopped and shown:
            self._write(self._paint([("✘", RED), (f"  {self.label}  {L('interrupted', '中断しました')}\n", "")]))
        elif self.keep and self.active:
            mark = ("   ✖", RED) if kind else ("   ✔", GREEN)
            label = clip(self.label, max(_columns(self.stream) - 14, 1))
            self._write(self._paint([mark, (f" {label}", ""), (f"  {took(seconds)}", DIM)]) + "\n")

    def close(self) -> None:
        """Take the line away for good and give the cursor back. Calling it twice is fine."""
        self._stop.set()
        with self._lock:
            self._erase()
        if self._thread is not None and self._thread is not threading.current_thread():
            self._thread.join(timeout=1)
            self._thread = None
        for number, handler in self._handlers.items():
            signal.signal(number, handler)
        self._handlers = {}
        atexit.unregister(self.close)

    def _catch_signals(self) -> None:
        """SIGTERM and SIGHUP end a script without any finally: give the cursor back first.
        A script that handles them itself keeps its own handler (it unwinds, and __exit__ runs)."""
        if threading.current_thread() is not threading.main_thread():
            return
        for name in ("SIGTERM", "SIGHUP"):
            number = getattr(signal, name, None)
            if number is not None and signal.getsignal(number) is signal.SIG_DFL:
                self._handlers[number] = signal.signal(number, self._die)

    def _die(self, number: int, _frame: Any) -> None:
        self.close()  # puts the default action back
        TITLE.back()  # atexit does not run
        os.kill(os.getpid(), number)
