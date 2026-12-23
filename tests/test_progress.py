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


class Busy(unittest.TestCase):
    def test_every_spinner_in_use_exists(self):
        for name in ("nix-pins.py", "nixpkgs_gate.py"):
            with open(os.path.join(ROOT, name), encoding="utf-8") as f:
                used = re.findall(r'(?:busy|waiting=)\("(\w+)"', f.read())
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
