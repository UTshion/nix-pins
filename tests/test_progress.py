"""The progress line (no network, no nix).

Run: python3 -m unittest discover -s tests
"""

import importlib.util
import io
import os
import re
import sys
import unittest
from unittest import mock

ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, ROOT)
import progress  # noqa: E402

_spec = importlib.util.spec_from_file_location("nix_pins", os.path.join(ROOT, "nix-pins.py"))
nix_pins = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(nix_pins)


class Terminal(io.StringIO):
    encoding = "utf-8"

    def isatty(self):
        return True


class Layout(unittest.TestCase):
    def test_line_never_wraps(self):
        for columns in (10, 20, 40, 80, 200):
            for total in (None, 1000):
                line = progress.layout(
                    columns, "▬╍╍╍", "Evaluating .#nix-pins.とても長い名前", "詳細", 420, total, 3
                )
                self.assertLess(progress.width("".join(t for t, _ in line)), columns)

    def test_bar_grows_by_eighths(self):
        self.assertEqual(progress.bar(0, 4), ("", "····"))
        self.assertEqual(progress.bar(0.5, 4), ("██", "··"))
        self.assertEqual(progress.bar(0.28125, 4), ("█▏", "··"))
        self.assertEqual(progress.bar(1, 4), ("████", ""))


class Drawing(unittest.TestCase):
    def draw(self, env):
        out = Terminal()
        with mock.patch.dict(os.environ, env, clear=True), mock.patch.object(progress, "DELAY_SECONDS", 0):
            with progress.Progress("reading", "Reading", total=4, stream=out) as p:
                p.done = 2
                if p.active:
                    p._draw()
        return out.getvalue()

    def test_cursor_comes_back(self):
        text = self.draw({"TERM": "xterm"})
        self.assertIn(" 50%", text)
        self.assertTrue(text.endswith(progress.SHOW))

    def test_quiet_in_ci_and_dumb_terminals(self):
        self.assertEqual(self.draw({"TERM": "xterm", "CI": "true"}), "")
        self.assertEqual(self.draw({"TERM": "dumb"}), "")

    def test_no_color(self):
        text = self.draw({"TERM": "xterm", "NO_COLOR": "1"})
        self.assertNotIn(progress.ACCENT, text)
        self.assertNotIn(progress.DIM, text)


class Steps(unittest.TestCase):
    def finished(self, error=None, env=None, **kw):
        out = Terminal()
        with mock.patch.dict(os.environ, env or {"TERM": "xterm", "NO_COLOR": "1"}, clear=True):
            try:
                with progress.Progress("reading", "eval x", stream=out, **kw):
                    if error:
                        raise error
            except type(error) if error else ():
                pass
        return out.getvalue()

    def test_a_kept_step_leaves_its_result(self):
        self.assertRegex(self.finished(keep=True), r"^   ✔ eval x  \d+\.\ds\n$")
        self.assertRegex(self.finished(RuntimeError(), keep=True), r"^   ✖ eval x  \d+\.\ds\n$")
        self.assertEqual(self.finished(), "")
        self.assertEqual(self.finished(env={"CI": "true", "TERM": "xterm"}, keep=True), "")

    def test_took(self):
        self.assertEqual([progress.took(s) for s in (0, 2.49, 59.99, 67)], ["0.0s", "2.4s", "59.9s", "1:07"])

    def test_title_is_set_and_put_back_once(self):
        out = Terminal()
        with mock.patch.dict(os.environ, {"TERM": "xterm"}, clear=True):
            for done in (1, 2):
                with progress.Progress("reading", "Reading", total=4, done=done, stream=out) as p:
                    p._draw()
        progress.TITLE.back()
        progress.TITLE.back()
        text = out.getvalue()
        self.assertIn("\x1b]0;Reading 25%\x07", text)
        self.assertIn("\x1b]0;Reading 50%\x07", text)
        self.assertEqual((text.count(progress.TITLE_KEEP), text.count(progress.TITLE_BACK)), (1, 1))

    def test_a_pause_is_shown_and_goes_away(self):
        out = Terminal()
        with mock.patch.dict(os.environ, {"TERM": "xterm", "NO_COLOR": "1"}, clear=True):
            with progress.Progress("searching", "Checking", total=4, stream=out) as p, \
                    mock.patch.object(progress, "_columns", return_value=120):
                p.note("foo")
                with p.waiting("rate limited, retrying in 4s"):
                    p._draw()
                self.assertIn("rate limited, retrying in 4s", out.getvalue())
                p._draw()
                self.assertTrue(out.getvalue().rstrip("\x07").count("foo"))
        progress.TITLE.back()

    def test_off_a_terminal_a_step_is_a_plain_line(self):
        out = io.StringIO()
        with mock.patch.object(sys, "stdout", out), nix_pins.step("reading", "eval x"):
            pass
        self.assertIn("   eval x", out.getvalue())
        self.assertNotIn("✔", out.getvalue())


class Busy(unittest.TestCase):
    def test_every_spinner_in_use_exists(self):
        for name in ("nix-pins.py", "nixpkgs_gate.py"):
            with open(os.path.join(ROOT, name), encoding="utf-8") as f:
                used = re.findall(r'(?:busy|step|waiting=)\("(\w+)"', f.read())
            self.assertTrue(used)
            self.assertLessEqual(set(used), set(progress.SPINNERS))

    def test_one_line_at_a_time(self):
        with nix_pins.busy("reading", "outer", total=2) as outer:
            with nix_pins.busy("reading", "inner") as inner:
                self.assertIs(inner, outer)
            self.assertEqual((outer.label, outer.total), ("outer", 2))
        self.assertIsNone(nix_pins._line)

    def test_the_line_goes_away_on_errors(self):
        with self.assertRaises(RuntimeError):
            with nix_pins.busy("reading", "outer"):
                raise RuntimeError
        self.assertIsNone(nix_pins._line)


if __name__ == "__main__":
    unittest.main()
