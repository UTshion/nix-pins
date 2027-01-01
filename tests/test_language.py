"""Japanese and English: which one is used, and that only the text differs.

The CLI runs for real against a throwaway repository; a stand-in `nix` answers
the flake evaluations, and no entry has an upstream source, so nothing goes out
to the network.
"""

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
import lang  # noqa: E402
import nixpkgs_gate as g  # noqa: E402

JAPANESE = r"[ぁ-んァ-ヶ一-龠]"

NIX = '''#!{python}
import json, sys
def entry(name, **more):
    return dict(name=name, purpose=["packaging"], kind="package", file=f"packages/{{name}}/default.nix",
                platform="linux", systems=["x86_64-linux"], versionVar="version", enable=True, update=True, **more)
answers = {{
    "nix-pins.layout": dict(manifest="nix-pins.nix", overlays="overlays", packages="packages", autoPins=None,
                            caskModule=None, brewApiInput=None),
    "nix-pins.gate": None,
    "nix-pins.manifest": dict(platforms=["linux"], entries=[
        entry("alpha", notes="a note"), entry("gone"), dict(entry("beta"), enable=False)]),
    "nix-pins.report": {{}},
}}
print(json.dumps(answers[next(a for a in sys.argv if a.startswith(".#"))[2:]]))
'''


class Choice(unittest.TestCase):
    def setUp(self):
        self.addCleanup(setattr, lang, "LANG", "en")
        system = mock.patch.object(lang, "system_language", return_value=None)
        self.system = system.start()
        self.addCleanup(system.stop)

    def choose(self, *argv, **env):
        return lang.choose(list(argv), "NIX_PINS_LANG", env)

    def test_names(self):
        for name, want in {"ja": "ja", "ja_JP.UTF-8": "ja", "ja-JP": "ja", "Japanese_Japan.932": "ja", "JA": "ja",
                           "en_US.UTF-8": "en", "C.UTF-8": "en", "jav_ID": "en", "fr": "en", "": None, "auto": None}.items():
            self.assertEqual(lang.language_of(name), want, name)

    def test_order(self):
        self.assertEqual(self.choose("check", "--lang", "en", NIX_PINS_LANG="ja"), "en")
        self.assertEqual(self.choose("--lang=ja", "check", LANG="en_US.UTF-8"), "ja")
        self.assertEqual(self.choose("--lang=auto", NIX_PINS_LANG="ja", LANG="en_US.UTF-8"), "ja")
        self.assertEqual(self.choose(NIX_PINS_LANG="auto", LANG="ja_JP.UTF-8"), "ja")
        self.assertEqual(self.choose(LC_ALL="C", LANG="ja_JP.UTF-8"), "en")
        self.assertEqual(self.choose(LC_MESSAGES="ja_JP.UTF-8", LANG="en_US.UTF-8"), "ja")
        self.assertEqual(self.choose(LANGUAGE="ja:en", LANG="en_US.UTF-8"), "ja")
        self.assertEqual(self.choose(LANGUAGE="ja", LANG="C.UTF-8"), "en")

    def test_the_system_is_asked_last(self):
        self.assertEqual(self.choose(), "en")
        self.system.return_value = "ja"
        self.assertEqual(self.choose(), "ja")
        self.assertEqual(self.choose(LANG="en_US.UTF-8"), "en")

    def test_wrap_counts_columns(self):
        for line in lang.wrap("長い説明文です。" * 9 + " nix build " + "検証を省く" * 9, 40):
            self.assertLessEqual(lang._width(line), 42)  # a closing mark may hang over the edge


class Cli(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.repo = Path(tmp.name) / "repo"
        for name in ("alpha", "beta"):
            (self.repo / "packages" / name).mkdir(parents=True)
            (self.repo / "packages" / name / "default.nix").write_text('{ version = "1.0"; }\n')
        (self.repo / "overlays").mkdir()
        (self.repo / "flake.nix").write_text("{ }\n")
        (self.repo / "nix-pins.nix").write_text('[ { name = "alpha"; enable = true; } { name = "beta"; enable = false; } ]\n')
        nix = Path(tmp.name) / "bin" / "nix"
        nix.parent.mkdir()
        nix.write_text(NIX.format(python=sys.executable))
        nix.chmod(0o755)
        git = ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false"]
        for args in (["init", "-q"], ["add", "."], ["commit", "-q", "-m", "x"]):
            subprocess.run(git + args, cwd=self.repo, check=True)
        self.path = f"{nix.parent}{os.pathsep}{os.environ['PATH']}"

    def run_cli(self, *args, **env):
        clean = {k: v for k, v in os.environ.items() if not k.startswith(("LC_", "LANG", "NIX_PINS"))}
        p = subprocess.run([sys.executable, str(ROOT / "nix-pins.py"), *args], capture_output=True, encoding="utf-8",
                           cwd=self.repo, env={**clean, "PATH": self.path, "LANG": "C.UTF-8", "PYTHONUTF8": "1", **env})
        return p.returncode, p.stdout, p.stderr

    def both(self, *args):
        en, ja = self.run_cli(*args, "--lang", "en"), self.run_cli(*args, "--lang", "ja")
        self.assertEqual(en[0], ja[0], (en, ja))
        self.assertNotRegex(en[1] + en[2], JAPANESE)
        self.assertRegex(ja[1] + ja[2], JAPANESE)
        return en, ja

    def test_dashboard(self):
        en, ja = self.both("check")
        self.assertEqual(en[0], 1)
        self.assertIn("⚠ drift: packages/gone/default.nix is referenced by manifest entry `gone`", en[1])
        self.assertIn("⚠ ずれ: マニフェストの項目 `gone` が参照する packages/gone/default.nix がありません", ja[1])
        header, row = ja[1].splitlines()[0], next(x for x in ja[1].splitlines() if x.startswith("alpha"))
        columns = [lang._width(header[:header.index("状態")]), lang._width(row[:row.index("UNKNOWN")])]
        self.assertEqual(columns[0], columns[1])

    def test_the_environment_decides_without_the_option(self):
        self.assertRegex(self.run_cli("list", LANG="ja_JP.UTF-8")[1], "有効")
        self.assertRegex(self.run_cli("list", NIX_PINS_LANG="ja")[1], "有効")
        self.assertNotRegex(self.run_cli("list", NIX_PINS_LANG="en", LANG="ja_JP.UTF-8")[1], JAPANESE)

    def test_json_does_not_depend_on_the_language(self):
        en, ja = self.run_cli("check", "--json", "--lang", "en"), self.run_cli("check", "--json", "--lang", "ja")
        self.assertEqual(en, ja)
        self.assertEqual(len(json.loads(ja[1])["drift"]), 1)

    def test_toggle_writes_the_same(self):
        manifest = self.repo / "nix-pins.nix"
        before, after = manifest.read_text(), []
        for code in ("en", "ja"):
            self.assertEqual(self.run_cli("disable", "alpha", "--lang", code)[0], 0)
            after.append(manifest.read_text())
            manifest.write_text(before)
        self.assertEqual(after[0], after[1])
        self.assertNotEqual(before, after[0])

    def test_help_and_wrong_arguments(self):
        for command in ([], ["check"], ["update"], ["sync"], ["disable"], ["nixpkgs"], ["nixpkgs", "update"]):
            en, ja = self.both(*command, "--help")
            self.assertEqual(en[0], 0)
            self.assertIn("usage:", en[1])
            self.assertEqual(ja[1].count("使い方:"), 1)
        self.assertEqual(self.both("check", "--nope")[1][0], 2)
        self.assertEqual(self.both("update", "nothing")[1][0], 2)
        self.assertEqual(self.run_cli("check", "--lang", "fr")[0], 2)


class Record(unittest.TestCase):
    def test_reasons_are_recorded_in_english(self):
        self.addCleanup(setattr, lang, "LANG", "en")
        lang.LANG = "ja"
        skipped = []
        g.search([{"release": "r"}], lambda _: {"ok": False, "why": "blocked: x", "shown": "採用できません: x"}, skipped)
        self.assertEqual(skipped, [{"release": "r", "why": "blocked: x", "shown": "採用できません: x", "error": False}])


if __name__ == "__main__":
    unittest.main()
