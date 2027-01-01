"""Which language the messages are in: Japanese or English.

    L("already enabled", "すでに有効です")

The first of these that names a language decides; anything but Japanese is
English:

  1. --lang ja | en        (`auto` moves on)
  2. the tool's own variable, e.g. NIX_PINS_LANG
  3. LC_ALL, LC_MESSAGES, LANG (LANGUAGE goes first, unless the locale is C)
  4. only when none of those is set: what the system is set to (the preferred
     languages of macOS, the display language of Windows, /etc/locale.conf or
     /etc/default/locale)

Until `choose` runs, messages are English. Stdlib only.
"""

import argparse
import os
import re
import subprocess
import sys
import unicodedata

LANG = "en"
CHOICES = ("auto", "ja", "en")


def L(en, ja):
    return ja if LANG == "ja" else en


def language_of(name):
    """`ja_JP.UTF-8`, `ja-JP`, `Japanese_Japan.932` → "ja"; "" / "auto" → None;
    everything else, `C` included → "en"."""
    name = (name or "").strip().lower()
    if name in ("", "auto"):
        return None
    return "ja" if re.match(r"ja([-_.@]|$)|japanese", name) else "en"


def environment_language(env):
    locale = env.get("LC_ALL") or env.get("LC_MESSAGES") or env.get("LANG") or ""
    if not locale:
        return None
    if re.match(r"(C|POSIX)([.@]|$)", locale):
        return "en"
    return language_of((env.get("LANGUAGE") or "").split(":")[0]) or language_of(locale)


def system_language():
    try:
        if sys.platform == "win32":
            import ctypes

            primary = ctypes.windll.kernel32.GetUserDefaultUILanguage() & 0x3FF
            return "ja" if primary == 0x11 else "en"
        if sys.platform == "darwin":
            p = subprocess.run(["defaults", "read", "-g", "AppleLanguages"],
                               capture_output=True, text=True, timeout=5)
            first = re.search(r"[A-Za-z][A-Za-z_-]*", p.stdout)
            return language_of(first.group()) if first else None
    except (OSError, AttributeError, ValueError, subprocess.SubprocessError):
        return None
    for path in ("/etc/locale.conf", "/etc/default/locale"):
        try:
            with open(path, encoding="utf-8", errors="replace") as f:
                m = re.search(r'^\s*(?:export\s+)?LANG=["\']?([^"\'\s]*)', f.read(), re.M)
        except OSError:
            continue
        if m and language_of(m.group(1)):
            return language_of(m.group(1))
    return None


def chosen_in(argv):
    """The value of --lang, read before argparse runs, so --help follows it too."""
    found = None
    for i, arg in enumerate(argv):
        if arg == "--":
            break
        if arg.startswith("--lang="):
            found = arg[len("--lang="):]
        elif arg == "--lang" and i + 1 < len(argv):
            found = argv[i + 1]
    return found if found in CHOICES else None


def choose(argv, variable, env=None):
    global LANG
    env = os.environ if env is None else env
    LANG = (language_of(chosen_in(argv)) or language_of(env.get(variable))
            or environment_language(env) or system_language() or "en")
    return LANG


# ── argparse in both languages ───────────────────────────────────────────────


def _width(text):
    return sum(2 if unicodedata.east_asian_width(c) in "WF" else 1 for c in text)


def wrap(text, room):
    """Break at spaces, and anywhere in Japanese, by width on the screen."""
    lines, line = [], ""
    for piece in re.findall(r"[!-~]+[。、）]*|\s+|.[。、）]*", " ".join(text.split())):
        if line and _width((line + piece).rstrip()) > room:
            lines.append(line.rstrip())
            line = piece.lstrip()
        else:
            line += piece
    return lines + [line.rstrip()] if line.strip() else lines or [""]


class _Help(argparse.HelpFormatter):
    def add_usage(self, usage, actions, groups, prefix=None):
        super().add_usage(usage, actions, groups, "使い方: " if prefix is None else prefix)

    def _split_lines(self, text, width):
        return wrap(text, width)

    def _fill_text(self, text, width, indent):
        return "\n".join(indent + line for line in wrap(text, width - len(indent)))


# What argparse says about wrong arguments. Anything else stays as it is.
_ERRORS = [
    (r"the following arguments are required: (.*)", r"次の引数が必要です: \1"),
    (r"unrecognized arguments: (.*)", r"知らない引数です: \1"),
    (r"ambiguous option: (\S+) could match (.*)", r"\1 だけでは決まりません。候補: \2"),
    (r"argument (.*?): invalid choice: (.*) \(choose from (.*)\)", r"\1: \2 は指定できません（使える値: \3）"),
    (r"argument (.*?): expected one argument", r"\1: 値を 1 つ指定してください"),
    (r"argument (.*?): expected at least one argument", r"\1: 値を 1 つ以上指定してください"),
    (r"argument (.*?): invalid \S+ value: (.*)", r"\1: \2 は正しい値ではありません"),
    (r"argument (.*?): not allowed with argument (.*)", r"\1 は \2 と一緒に使えません"),
    (r"one of the arguments (.*) is required", r"次のどれか 1 つが必要です: \1"),
]


class Parser(argparse.ArgumentParser):
    def __init__(self, *args, **kwargs):
        if LANG == "ja":
            kwargs.setdefault("formatter_class", _Help)
        super().__init__(*args, **kwargs)
        if LANG == "ja":
            self._positionals.title = "引数"
            self._optionals.title = "オプション"
            for action in self._actions:
                if "--help" in action.option_strings:
                    action.help = "このヘルプを表示して終了する"

    def error(self, message):
        if LANG != "ja":
            super().error(message)
        for pattern, japanese in _ERRORS:
            if re.fullmatch(pattern, message, re.S):
                message = re.sub(pattern, japanese, message, flags=re.S)
                break
        self.print_usage(sys.stderr)
        self.exit(2, f"{self.prog}: エラー: {message}\n")


def add_option(parser):
    """--lang. `choose` has read it already; argparse checks the value and lists it."""
    parser.add_argument("--lang", choices=CHOICES, default=argparse.SUPPRESS,
                        help=L("language of the messages (default: auto, the language of the system)",
                               "表示する言語（既定は auto で、システムの言語に合わせます）"))
