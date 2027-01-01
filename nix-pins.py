#!/usr/bin/env python3
"""nix-pins — dashboard + auto-updater for the Entries a flake maintains on top
of nixpkgs (overlays, custom packages, pinned flake inputs, brew-nix casks).

Vocabulary: an *Entry* is one tracked unit; a *Pin* is an Entry that fixes a
version (derived from versionVar/versionRegex); *Purpose* says why the Entry
exists (version-lag | compat | packaging) and thus when it can be deleted;
*Enabled* means the flake applies it (≠ installed on a host).

Subcommands:
  check   (default) compare every Pin against the upstream latest and the
          flake-locked nixpkgs, evaluate compat Entries' stillNeeded predicates,
          lint for Drift (overlay/package files missing from the manifest, and
          manifest entries whose file is gone), print a dashboard.
  update  bump version + hash(es) in place, then verify with `nix build` where the
          current platform can. On build failure the file is reverted (the attempted
          diff and the build log are printed so the phases can be fixed by hand).
          Under --all, major version bumps are skipped unless --major is given.
  sync    warn → pick by number → run the batch (adopt / update / disable / input).
  list    show the entries.
  disable/enable  flip an Entry off/on, reversibly.
  nixpkgs  the nixpkgs Gate (nixpkgs_gate.py): cooldown + vulnerability-gated
          updates of the nixpkgs inputs, per-attr Holds and Latest Pins.

Exit codes: 0 = clean, 1 = work to do (outdated pin, drift, review), 2 = the tool
or its configuration is broken (bad manifest entry, failed eval).

The Nix half lives in eval.nix (`lib.mkNixPins`), exposed by the consuming
flake as its `nix-pins` output; this script never composes Nix expressions in
strings. Evaluation is pure and uses the flake's own locked inputs
(report/src/drv/installed/overlays all come from `.#nix-pins.*`), and so does
the repo layout (`.#nix-pins.layout`: manifest, Auto Pin dir, cask module, …).
Everything the updater needs (URLs, hash mode, artifact names) is derived by
evaluating the overlay/package itself, so no URL templates are duplicated here.
Entries come from two places: the manifest (via the flake, so `stillNeeded` is a
real function and `enable` is the actual wiring), and the self-describing Auto
Pin data files (<autoPins>/<token>.json) — those are the entry, so they are
never listed in the manifest.

Environment:
  NIX_PINS_REPO  flake to operate on (default: the nearest directory at or
                 above the working directory that contains flake.nix)
  NIX_PINS_PROG  how to spell this command in hints (default: nix-pins)
  NIX_PINS_LANG  ja | en, the language of the messages (see lang.py; `--lang` wins)

Stdlib only. Requires: nix (flakes enabled), git, network; `gh` is used for the
GitHub API when available (falls back to plain HTTPS, honoring $GITHUB_TOKEN).
"""

import argparse
import base64
import concurrent.futures
import contextlib
import datetime
import difflib
import json
import os
import platform as _platform
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.realpath(__file__)))
import lang  # noqa: E402  (these ship next to this script)
import nixpkgs_gate  # noqa: E402
from lang import L  # noqa: E402
from progress import Progress, animated, pad  # noqa: E402
from progress import width as text_width  # noqa: E402

def find_repo():
    """$NIX_PINS_REPO, else the nearest flake at or above the working directory."""
    env = os.environ.get("NIX_PINS_REPO")
    if env:
        return Path(env).resolve()
    here = Path.cwd().resolve()
    for d in (here, *here.parents):
        if (d / "flake.nix").is_file():
            return d
    return here


REPO = find_repo()
PROG = os.environ.get("NIX_PINS_PROG") or "nix-pins"

# Platform names known to the flake (`.#nix-pins.manifest.platforms`), filled in
# by load_entries(). The platform → nixpkgs-input mapping itself lives in
# flake.nix, next to the inputs it names — not here.
PLATFORMS = []

# nixpkgs mirror:// prefixes we may meet when evaluating src URLs (fetchPypi etc.)
MIRRORS = {
    "mirror://pypi/": "https://files.pythonhosted.org/packages/source/",
}

HTTP_TIMEOUT = 20
HTTP_ATTEMPTS = 3
USE_COLOR = True
LINE_COLOR = True  # the same for the progress line on stderr

# `source = "cmd:..."` runs a shell command out of the manifest, so it is opt-in.
ALLOW_CMD = False

# 0 = clean, 1 = work to do, 2 = the tool/config is broken. Keeping these apart
# lets CI tell "postman is outdated" from "the manifest no longer parses".
EXIT_OK = 0
EXIT_ACTION = 1
EXIT_ERROR = 2

# ── cask 監視(brew-nix 経由のインストール)──────────────────────────────────
# layout.caskModule の非コメント `brewCasks.<token>` 行を wired な cask とみなす。
# base は brew-api input(flake.lock で固定されたスナップショット)の cask.json、
# latest は formulae.brew.sh の live API。差分は sync で Auto Pin
# (<layout.autoPins>/<token>.json)として個別に先回りできる。

# Auto Pins: one JSON data file per pin, read by auto-pins.nix
# (lib.autoPinOverlays). The file is the entry — there is no manifest row.
AUTO_SCHEMA = 1  # must match `schema` in auto-pins.nix


class ConfigError(RuntimeError):
    """The manifest / pin data is wrong — exit 2, not 1."""


# ── small helpers ────────────────────────────────────────────────────────────


def color(code, s):
    return f"\x1b[{code}m{s}\x1b[0m" if USE_COLOR else s


def green(s):
    return color("32", s)


def red(s):
    return color("1;31", s)


def yellow(s):
    return color("33", s)


def cyan(s):
    return color("36", s)


def dim(s):
    return color("2", s)


def bold(s):
    return color("1", s)


def current_system():
    m = _platform.machine().lower()
    arch = {"arm64": "aarch64", "aarch64": "aarch64", "x86_64": "x86_64", "amd64": "x86_64"}.get(m, m)
    osname = "darwin" if sys.platform == "darwin" else "linux"
    return f"{arch}-{osname}"


_line = None  # the Progress on the screen, if any


@contextlib.contextmanager
def busy(kind, label, total=None, keep=False):
    """Show that something slow is running (stderr, terminals only — progress.py).

    One line at a time: inside another `busy`, only the detail of the outer line
    changes, so only the outermost one may count. `keep`: see `step`.
    """
    global _line
    if _line is not None:
        _line.note(label)
        yield _line
        return
    _line = Progress(kind, label, total, keep=keep)
    _line.colour = _line.colour and LINE_COLOR
    try:
        with _line:
            yield _line
    finally:
        _line = None


@contextlib.contextmanager
def step(kind, label):
    """`busy` for one step of a longer job. On a terminal it leaves `✔ label  12.3s`
    (or ✖) behind; elsewhere the label is printed once, as a plain log line."""
    keep = _line is None and sys.stdout.isatty() and animated(sys.stderr)
    if not keep:
        print(dim(f"   {label}"))
    with busy(kind, label, keep=keep) as line:
        yield line


def run(cmd, check=True, timeout=None, waiting=None):
    """`waiting`: (kind, label) of the progress line for a command that takes a while."""
    with busy(*waiting) if waiting else contextlib.nullcontext():
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, cwd=REPO)
    if check and p.returncode != 0:
        raise RuntimeError(
            L(f"command failed ({p.returncode}): {' '.join(map(shlex.quote, cmd))}\n",
              f"コマンドが失敗しました（{p.returncode}）: {' '.join(map(shlex.quote, cmd))}\n")
            + p.stderr.strip()[-2000:]
        )
    return p


def require_clean_tree(args):
    """Mutating subcommands want a clean tree for the paths nix-pins writes to,
    so that `git checkout -- <path>` is always a complete undo — including when
    the process is interrupted half-way through a multi-file edit.
    """
    if getattr(args, "allow_dirty", False):
        return True
    p = run(["git", "status", "--porcelain", "--", *owned_paths()], check=False)
    if p.returncode != 0:
        print(yellow(L("warning: could not read git status; skipping the clean-tree check",
                       "警告: git の状態を読めないため、未コミットの変更があるかどうかの確認を省きます")),
              file=sys.stderr)
        return True
    dirty = [line for line in p.stdout.splitlines() if line.strip()]
    if not dirty:
        return True
    print(red(L("✗ the files nix-pins writes to already have uncommitted changes:",
                "✗ nix-pins が書き換えるファイルに、未コミットの変更があります:")))
    for line in dirty[:20]:
        print(red(f"    {line}"))
    if len(dirty) > 20:
        print(red(L(f"    … and {len(dirty) - 20} more", f"    … ほか {len(dirty) - 20} 件")))
    print(L("  commit or stash them first, so `git checkout --` can undo this run,",
            "  先に commit か stash をすると、この実行を `git checkout --` で元に戻せます。"))
    print(L("  or pass --allow-dirty to proceed without that safety net", "  戻せなくてもよければ --allow-dirty を付けてください。"))
    return False


# ── flake evaluation ─────────────────────────────────────────────────────────
# All evaluation goes through the flake's own `nix-pins` output (eval.nix): the
# CLI never composes Nix expressions in strings, evaluation is pure (no
# --impure), and the locked inputs come from the flake itself.


def flake_attr(*parts):
    """Quote an attrpath for the nix CLI: nix-pins.src."raycast-darwin"."aarch64-darwin"."""
    quoted = []
    for part in parts:
        if '"' in part:
            raise ConfigError(L(f"attrpath component contains a quote: {part!r}",
                                f"attrpath の要素に引用符が含まれています: {part!r}"))
        quoted.append(part if re.fullmatch(r"[A-Za-z0-9_-]+[A-Za-z0-9_.-]*", part) and "." not in part else f'"{part}"')
    return ".".join(quoted)


def flake_eval(attrpath, raw=False, apply=None):
    mode = "--raw" if raw else "--json"
    cmd = ["nix", "eval", mode, f".#{attrpath}"]
    if apply:
        cmd += ["--apply", apply]
    p = run(cmd, check=False, waiting=("reading", L(f"Evaluating .#{attrpath}", f".#{attrpath} を評価しています")))
    if p.returncode != 0:
        raise RuntimeError(L(f"nix eval .#{attrpath} failed:\n{p.stderr.strip()[-2000:]}",
                             f"nix eval .#{attrpath} に失敗しました:\n{p.stderr.strip()[-2000:]}"))
    return p.stdout.strip() if raw else json.loads(p.stdout)


_layout = None
_gate = False  # False = not read yet (None = the flake has no nixpkgs Gate)


def gate_info():
    """`.#nix-pins.gate` (policy, pins, layout), or None without a Gate. An
    older flake whose nix-pins output has no `gate` attr counts as None."""
    global _gate
    if _gate is False:
        try:
            _gate = flake_eval(flake_attr("nix-pins", "gate"))
        except RuntimeError as ex:
            if "does not provide attribute" in str(ex) or "attribute 'gate' missing" in str(ex):
                _gate = None
            else:
                raise ConfigError(L(f"the flake's nix-pins.gate does not evaluate:\n{ex}",
                                    f"flake の nix-pins.gate を評価できません:\n{ex}")) from ex
    return _gate


def gate_ctx():
    return nixpkgs_gate.Ctx(
        REPO, PROG, run, flake_eval, flake_attr,
        {"red": red, "green": green, "yellow": yellow, "cyan": cyan, "dim": dim, "bold": bold},
        busy=busy, step=step,
    )


def layout():
    """Repo-relative paths from `.#nix-pins.layout` — the flake, not this script,
    knows where its manifest, Auto Pins and cask module live. null entries mean
    the repo does not use that feature."""
    global _layout
    if _layout is None:
        try:
            _layout = flake_eval(flake_attr("nix-pins", "layout"))
        except RuntimeError as ex:
            raise ConfigError(L(f"the flake's nix-pins output does not evaluate:\n{ex}",
                                f"flake の nix-pins 出力を評価できません:\n{ex}")) from ex
    return _layout


def layout_path(key):
    rel = layout().get(key)
    return REPO / rel if rel else None


def owned_paths():
    """Paths nix-pins may rewrite. Mutating subcommands require these to be
    clean, so that `git checkout --` is always a complete undo."""
    lay = layout()
    paths = [lay["manifest"], lay["overlays"], lay["packages"], lay.get("autoPins"),
             "flake.nix", "flake.lock", *nixpkgs_gate.owned_paths(gate_info())]
    return list(dict.fromkeys(p for p in paths if p))


def installed_map():
    """`.#nix-pins.installed`, one host at a time: a host whose own config no
    longer evaluates (or whose sources are gone) degrades to a warning instead
    of killing the whole column. Host names are forced without their values."""
    hosts = flake_eval(flake_attr("nix-pins", "installed"), apply="builtins.attrNames")
    out = {}
    with busy("reading", L("Evaluating hosts", "ホストを評価しています"), total=len(hosts)) as line:
        for host in hosts:
            try:
                out[host] = flake_eval(flake_attr("nix-pins", "installed", host))
            except RuntimeError as ex:
                tail = str(ex).strip().splitlines()[-1] if str(ex).strip() else "?"
                line.say(yellow(L(f"warning: installed check failed for host {host} — the host itself"
                                f" may not evaluate ({tail})",
                                  f"警告: ホスト {host} のインストール状況を確認できません。ホスト自体を評価できない可能性があります（{tail}）")), file=sys.stderr)
                out[host] = {}
            line.advance()
    return out


KNOWN_KINDS = {"overlay", "package", "flake-input", "auto-pin"}
KNOWN_PURPOSES = {"version-lag", "compat", "packaging"}
SOURCE_SCHEMES = {"github", "gitlab", "pypi", "npm", "brew-cask", "cmd"}

AUTO_NOTES = (
    "Auto Pin (generated data): outruns the brew-api snapshot for one cask. "
    "Delete the JSON once BASE catches up (DROP?)."
)
AUTO_NOTES_JA = (
    "Auto Pin（生成されたデータ）: cask を 1 つだけ、brew-api のスナップショットより先へ進めます。"
    "BASE が追いついたら（DROP?）この JSON を削除してください。"
)


def load_manifest():
    """Manifest entries via `.#nix-pins.manifest` — the flake's own view, with
    `systems` resolved, `stillNeeded` reduced to hasStillNeeded, and the
    platform list (defined next to the inputs in flake.nix) alongside."""
    global PLATFORMS
    try:
        envelope = flake_eval(flake_attr("nix-pins", "manifest"))
    except RuntimeError as ex:
        raise ConfigError(L(f"the flake's nix-pins output does not evaluate:\n{ex}",
                            f"flake の nix-pins 出力を評価できません:\n{ex}")) from ex
    PLATFORMS = envelope["platforms"]
    return envelope["entries"]


def auto_dir():
    """The Auto Pin directory (absolute), or None when the flake has none."""
    return layout_path("autoPins")


def auto_pin_path(token):
    d = auto_dir()
    if d is None:
        raise ConfigError(L("this flake has no Auto Pin directory (mkNixPins autoPinsDir)",
                            "この flake には Auto Pin のディレクトリがありません（mkNixPins の autoPinsDir）"))
    return d / f"{token}.json"


def read_auto_pin(path):
    """Load one <autoPins>/*.json, rejecting whatever the Nix loader would."""
    rel = path.relative_to(REPO).as_posix()
    try:
        data = json.loads(path.read_text())
    except (OSError, ValueError) as ex:
        raise ConfigError(L(f"{rel}: unreadable Auto Pin ({ex})", f"{rel}: Auto Pin を読めません（{ex}）")) from ex
    if data.get("schema") != AUTO_SCHEMA:
        raise ConfigError(
            L(f"{rel}: schema {data.get('schema')!r}, expected {AUTO_SCHEMA}"
            " — regenerate it with `update`",
              f"{rel}: schema が {data.get('schema')!r} です（必要な値は {AUTO_SCHEMA}）。`update` で作り直してください")
        )
    for field, want in (
        ("kind", str),
        ("token", str),
        ("version", str),
        ("url", str),
        ("hash", str),
        ("enabled", bool),
    ):
        if not isinstance(data.get(field), want):
            raise ConfigError(L(f"{rel}: field `{field}` must be a {want.__name__}",
                                f"{rel}: `{field}` は {want.__name__} でなければなりません"))
    if data["kind"] != "brew-cask":
        raise ConfigError(L(f"{rel}: unknown kind {data['kind']!r} (known: brew-cask)",
                            f"{rel}: 未知の kind {data['kind']!r} です（使える値: brew-cask）"))
    if data["token"] != path.stem:
        raise ConfigError(L(f"{rel}: token {data['token']!r} does not match the file name",
                            f"{rel}: token {data['token']!r} がファイル名と一致しません"))
    return data


def auto_entries():
    """<autoPins>/*.json are self-describing Entries — never in the manifest."""
    d = auto_dir()
    if d is None:
        return []
    out = []
    for path in sorted(d.glob("*.json")):
        data = read_auto_pin(path)
        out.append(
            {
                "name": data["token"],
                "purpose": ["version-lag"],
                "kind": "auto-pin",
                "file": path.relative_to(REPO).as_posix(),
                "attr": f"brewCasks.{data['token']}",
                "platform": "darwin",
                "systems": ["aarch64-darwin"],
                "source": f"brew-cask:{data['token']}",
                "tagPattern": None,
                "nixpkgsAttr": None,
                "versionVar": None,
                "versionRegex": None,
                "fixedAgainst": None,
                "update": True,
                "notes": L(AUTO_NOTES, AUTO_NOTES_JA),
                "_auto": data,
            }
        )
    return out


def load_entries():
    entries = load_manifest() + auto_entries()
    validate_entries(entries)
    return entries


def validate_entries(entries):
    """Reject entries the rest of the script cannot handle. A *missing* file is
    not checked here — that is Drift, which `check` reports and works around."""
    problems = []
    seen = {}
    for e in entries:
        name = e.get("name")
        if not name:
            problems.append(L("an entry has no `name`", "`name` のない項目があります"))
            continue
        if name in seen:
            problems.append(L(f"{name}: duplicate entry (already defined by {seen[name]})",
                              f"{name}: 項目が重複しています（{seen[name]} で定義済み）"))
        seen[name] = e.get("file")
        if not re.fullmatch(r"[A-Za-z0-9._-]+", name):
            problems.append(L(f"{name!r}: entry names must match [A-Za-z0-9._-]+ (they become attrpaths)",
                              f"{name!r}: 項目名に使えるのは [A-Za-z0-9._-]+ だけです（attrpath になるため）"))
        if e.get("kind") not in KNOWN_KINDS:
            problems.append(
                L(f"{name}: unknown kind {e.get('kind')!r}"
                f" (known: {', '.join(sorted(KNOWN_KINDS))})",
                  f"{name}: 未知の kind {e.get('kind')!r} です（使える値: {', '.join(sorted(KNOWN_KINDS))}）")
            )
        if not is_auto_entry(e) and not isinstance(e.get("enable"), bool):
            problems.append(L(f"{name}: `enable` must be a boolean — wiring is data",
                              f"{name}: `enable` は真偽値で書いてください。この値で適用するかどうかが決まります"))
        for p in e.get("purpose") or []:
            if p not in KNOWN_PURPOSES:
                problems.append(L(f"{name}: unknown purpose {p!r}", f"{name}: 未知の purpose {p!r} です"))
        if e.get("platform") not in PLATFORMS:
            problems.append(L(f"{name}: unknown platform {e.get('platform')!r}",
                              f"{name}: 未知の platform {e.get('platform')!r} です"))
        if e.get("source"):
            scheme = e["source"].split(":", 1)[0]
            if scheme not in SOURCE_SCHEMES:
                problems.append(L(f"{name}: unknown source scheme {scheme!r}",
                                  f"{name}: 未知の source の種類 {scheme!r} です"))
        rx = e.get("versionRegex")
        if rx:
            try:
                groups = re.compile(rx).groups
            except re.error as ex:
                problems.append(L(f"{name}: versionRegex does not compile ({ex})",
                                  f"{name}: versionRegex が正規表現として正しくありません（{ex}）"))
            else:
                if groups != 1:
                    problems.append(
                        L(f"{name}: versionRegex must have exactly one capture group"
                        f" (it has {groups}) — otherwise the match is not a version",
                          f"{name}: versionRegex のキャプチャグループは 1 つだけにしてください（いまは {groups} 個）。そうでないとバージョンを取り出せません")
                    )
            if not e.get("versionVar") and e.get("update"):
                problems.append(
                    L(f"{name}: update = true, but the version is only readable through"
                    " versionRegex — the updater can only rewrite `versionVar` bindings",
                      f"{name}: update = true ですが、バージョンを versionRegex でしか読めません。書き換えられるのは `versionVar` の値だけです")
                )
    if problems:
        raise ConfigError(L("invalid entries:\n  - ", "正しくない項目があります:\n  - ") + "\n  - ".join(problems))


def locked_input_meta(input_name):
    lock = json.loads((REPO / "flake.lock").read_text())
    node_key = lock["nodes"]["root"]["inputs"][input_name]
    return lock["nodes"][node_key]["locked"]


_flake_input_paths = {}


def flake_input_path(name):
    """flake.lock で固定された input のストアパス(eval で解決、キャッシュ)。

    releaseJson を持つ flake-input Entry(barik)がピン版を読むのに使う。
    brew-api だけは .#nix-pins.brewApiPath で引けるが、こちらは任意の input 用。
    """
    if name not in _flake_input_paths:
        p = run(
            ["nix", "eval", "--impure", "--raw", "--expr",
             f'(builtins.getFlake "git+file://{REPO}").inputs.{name}.outPath'],
            waiting=("reading", L(f"Locating the {name} input", f"input {name} の場所を調べています")),
        )
        _flake_input_paths[name] = Path(p.stdout.strip())
    return _flake_input_paths[name]


_brew_api_cache = None


def brew_api_casks():
    """brew-api input(ロック済みスナップショット)の cask.json → {token: cask}."""
    global _brew_api_cache
    if _brew_api_cache is None:
        store_path = flake_eval(flake_attr("nix-pins", "brewApiPath"), raw=True)
        data = json.loads((Path(store_path) / "cask.json").read_text())
        _brew_api_cache = {c["token"]: c for c in data}
    return _brew_api_cache


def brew_api_input():
    """flake.nix での brew-api input 名(layout.brewApiInput)。"""
    name = layout().get("brewApiInput")
    if not name:
        raise ConfigError(L("this flake passes no brewApi to mkNixPins", "この flake は mkNixPins に brewApi を渡していません"))
    return name


def wired_cask_tokens():
    """layout.caskModule の非コメント brewCasks.<token> 行を列挙(未設定なら空)。"""
    module = layout_path("caskModule")
    if module is None:
        return []
    tokens = []
    for line in module.read_text().splitlines():
        m = re.match(r"^\s*(#\s*)?brewCasks\.([A-Za-z0-9_-]+)", line)
        if m and not m.group(1) and m.group(2) not in tokens:
            tokens.append(m.group(2))
    return tokens


def live_cask(token):
    return http_json(f"https://formulae.brew.sh/api/cask/{token}.json")


def hex_to_sri(digest):
    digest = digest or ""
    if digest.startswith("sha256-"):
        return digest
    if not re.fullmatch(r"[0-9a-fA-F]{64}", digest):
        raise RuntimeError(L(f"expected a 64-character sha256 hex digest, got {digest!r}",
                             f"64 文字の sha256（16 進数）が必要ですが、{digest!r} でした"))
    return "sha256-" + base64.b64encode(bytes.fromhex(digest)).decode()


def is_auto_entry(entry):
    return entry["kind"] == "auto-pin"


def auto_enabled(entry):
    return bool(entry["_auto"]["enabled"])


def auto_cask_token(entry):
    if is_auto_entry(entry):
        return entry["_auto"]["token"]
    src = entry.get("source") or ""
    return src.split(":", 1)[1] if src.startswith("brew-cask:") else None


def adopted_tokens(entries):
    """Tokens whose version an *enabled* Auto Pin governs.

    A disabled pin leaves its cask sitting on BASE, so the cask has to stay in
    the cask table — otherwise disabling a pin would also silence the base-vs-live
    warning for that cask.
    """
    return {
        auto_cask_token(e)
        for e in entries
        if is_auto_entry(e) and auto_enabled(e) and auto_cask_token(e)
    }


def cask_display_version(v):
    """brew の version から表示用の本体を取り出す(",<build>" を落とす)。"""
    return str(v).split(",")[0]


def is_enabled(entry):
    """The `enable` field is the wiring: for overlays flake.nix applies exactly
    the enabled ones (.#nix-pins.overlays), for package/flake-input entries it
    is declared intent. No more grepping flake.nix for uncommented lines."""
    if is_auto_entry(entry):
        return auto_enabled(entry)
    return bool(entry.get("enable"))


def pinned_version(entry):
    """Extract the currently pinned version from the entry's file. → (version, error)."""
    if is_auto_entry(entry):
        # Auto Pins are data: the version is a field, not a regex match.
        return entry["_auto"]["version"], None
    # flake-input with releaseJson: version lives in the locked input's JSON,
    # not in a file of ours — nothing under REPO to read.
    if entry.get("releaseJson"):
        try:
            path = flake_input_path(entry["name"]) / entry["releaseJson"]
            data = json.loads(path.read_text())
            v = data.get("version")
            if not v:
                return None, L(f"no 'version' in {entry['name']}/{entry['releaseJson']}",
                               f"{entry['name']}/{entry['releaseJson']} に 'version' がありません")
            return str(v), None
        except Exception as ex:  # noqa: BLE001
            return None, L(f"releaseJson read failed for {entry['name']}: {ex}",
                           f"{entry['name']} の releaseJson を読めません: {ex}")
    path = REPO / entry["file"]
    if not path.exists():
        return None, L(f"{entry['file']} no longer exists — stale manifest entry",
                       f"{entry['file']} がもうありません。マニフェストの項目が古くなっています")
    text = path.read_text()
    if entry.get("versionRegex"):
        rx = entry["versionRegex"]
    else:
        var = entry.get("versionVar") or "version"
        rx = r"\b" + re.escape(var) + r'\s*=\s*"([^"]+)"'
    found = re.findall(rx, text)
    if not found:
        return None, L(f"no match for version pattern in {entry['file']}", f"{entry['file']} にバージョンのパターンに合う箇所がありません")
    if not all(isinstance(v, str) for v in found):
        return None, L(f"version pattern for {entry['name']} has more than one capture group",
                       f"{entry['name']} のバージョンのパターンに、キャプチャグループが 2 つ以上あります")
    values = sorted(set(found))
    if len(values) > 1:
        return None, L(f"ambiguous versions in {entry['file']}: {', '.join(values)}",
                       f"{entry['file']} に異なるバージョンが複数あります: {', '.join(values)}")
    return values[0], None


def is_pin(entry):
    """An Entry is a Pin when it fixes a version string in its file (or releaseJson)."""
    if is_auto_entry(entry):
        return True
    return bool(entry.get("versionVar") or entry.get("versionRegex") or entry.get("releaseJson"))


def purposes(entry):
    return entry.get("purpose") or []


PURPOSE_SHORT = {"version-lag": "lag", "compat": "compat", "packaging": "pkg"}


def purpose_label(entry):
    return "+".join(PURPOSE_SHORT.get(p, p) for p in purposes(entry)) or "-"


# ── version comparison (mirrors builtins.compareVersions) ────────────────────


def _chunks(v):
    return re.findall(r"\d+|[A-Za-z]+", v or "")


def compare_versions(a, b):
    ca, cb = _chunks(a), _chunks(b)
    for i in range(max(len(ca), len(cb))):
        x = ca[i] if i < len(ca) else ""
        y = cb[i] if i < len(cb) else ""
        if x == y:
            continue
        dx, dy = x.isdigit(), y.isdigit()
        if dx and dy:
            if int(x) != int(y):
                return -1 if int(x) < int(y) else 1
        elif dx:
            return 1  # numbers sort after letters / absence
        elif dy:
            return -1
        else:
            if x == "":
                return 1 if y == "pre" else -1
            if y == "":
                return -1 if x == "pre" else 1
            return -1 if x < y else 1
    return 0


# ── upstream "latest version" lookup ─────────────────────────────────────────


RETRY_CODES = {403, 429, 500, 502, 503, 504}


def pause(seconds, why):
    """Wait before a retry, and say so on the progress line: a lookup that sits
    out a rate limit looks stuck otherwise."""
    if _line is None:
        time.sleep(seconds)
        return
    with _line.waiting(L(f"{why}, retrying in {seconds:.0f}s", f"{why}。{seconds:.0f} 秒後にやり直します")):
        time.sleep(seconds)


def http_json(url):
    """GET + parse JSON, retrying rate limits and transient 5xx with backoff.

    Unauthenticated api.github.com allows 60 requests/hour, which a dashboard of
    ~25 entries can exhaust; without a retry every entry would show as ERROR.
    """
    req = urllib.request.Request(url, headers={"User-Agent": "nix-pins", "Accept": "application/json"})
    token = os.environ.get("GITHUB_TOKEN")
    if token and url.startswith("https://api.github.com/"):
        req.add_header("Authorization", f"Bearer {token}")
    for attempt in range(HTTP_ATTEMPTS):
        last = attempt == HTTP_ATTEMPTS - 1
        try:
            with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT) as r:
                return json.loads(r.read().decode())
        except urllib.error.HTTPError as ex:
            if last or ex.code not in RETRY_CODES:
                raise
            after = ex.headers.get("Retry-After") if ex.headers else None
            try:
                delay = float(after) if after else 0.0
            except ValueError:
                delay = 0.0
            pause(min(delay or 2.0**attempt, 15), L("rate limited", "回数制限に達しました") if ex.code in (403, 429) else f"HTTP {ex.code}")
        except (urllib.error.URLError, TimeoutError):
            if last:
                raise
            time.sleep(2.0**attempt)
    raise RuntimeError(L(f"unreachable: retries exhausted for {url}", f"やり直しの上限に達しました: {url}"))


def strip_v(tag):
    return tag[1:] if len(tag) > 1 and tag[0] in "vV" and tag[1].isdigit() else tag


def _github_latest(owner_repo):
    if shutil.which("gh"):
        p = run(["gh", "api", f"repos/{owner_repo}/releases/latest", "--jq", ".tag_name"], check=False)
        if p.returncode == 0 and p.stdout.strip():
            return p.stdout.strip()
        p = run(["gh", "api", f"repos/{owner_repo}/tags?per_page=1", "--jq", ".[0].name"], check=False)
        if p.returncode == 0 and p.stdout.strip():
            return p.stdout.strip()
        raise RuntimeError(L(f"github: no releases or tags for {owner_repo}", f"github: {owner_repo} にリリースもタグもありません"))
    try:
        return http_json(f"https://api.github.com/repos/{owner_repo}/releases/latest")["tag_name"]
    except urllib.error.HTTPError as e:
        if e.code == 404:
            tags = http_json(f"https://api.github.com/repos/{owner_repo}/tags?per_page=1")
            if tags:
                return tags[0]["name"]
        raise


def upstream_latest(entry):
    source = entry.get("source")
    if not source:
        return None
    scheme, rest = source.split(":", 1)
    if scheme == "github":
        tag = _github_latest(rest)
    elif scheme == "gitlab":
        proj = urllib.parse.quote(rest, safe="")
        rels = http_json(f"https://gitlab.com/api/v4/projects/{proj}/releases?per_page=1")
        if rels:
            tag = rels[0]["tag_name"]
        else:
            tags = http_json(f"https://gitlab.com/api/v4/projects/{proj}/repository/tags?per_page=1")
            tag = tags[0]["name"] if tags else None
    elif scheme == "pypi":
        return http_json(f"https://pypi.org/pypi/{rest}/json")["info"]["version"]
    elif scheme == "npm":
        return http_json(f"https://registry.npmjs.org/{rest}/latest")["version"]
    elif scheme == "brew-cask":
        return str(http_json(f"https://formulae.brew.sh/api/cask/{rest}.json")["version"]).split(",")[0]
    elif scheme == "cmd":
        # A manifest can therefore run arbitrary shell; never implicit.
        if not ALLOW_CMD:
            raise RuntimeError(
                L(f"source `cmd:` runs a shell command ({rest!r}); pass --allow-cmd-sources to permit it",
                  f"source の `cmd:` はシェルコマンドを実行します（{rest!r}）。許可するには --allow-cmd-sources を付けてください")
            )
        return run(["bash", "-c", rest]).stdout.strip() or None
    else:
        raise RuntimeError(L(f"unknown source scheme: {scheme}", f"未知の source の種類です: {scheme}"))
    if tag is None:
        return None
    if entry.get("tagPattern"):
        m = re.search(entry["tagPattern"], tag)
        return m.group(1) if m else tag
    return strip_v(tag)


# ── report / src / drv — all through the flake's nix-pins output ─────────────
# eval.nix owns the Nix side: the nixpkgs comparison column and stillNeeded
# verdicts arrive as one `.#nix-pins.report` eval, an entry's src comes from
# `.#nix-pins.src."<name>"."<system>"` (re-evaluated mid-update against the
# edited working tree — a git+file flake sees tracked files as they are), and
# the verification build targets `.#nix-pins.drv."<name>"."<system>"`.


def nix_pins_report():
    """→ {name: {nixpkgs: version|None, stillNeeded: True|False|None|"error"}}."""
    return flake_eval(flake_attr("nix-pins", "report"))


def eval_src(entry, system):
    info = flake_eval(flake_attr("nix-pins", "src", entry["name"], system))
    # dedupe, preserving order (fetchurl exposes the same URL as url and urls[0])
    seen, urls = set(), []
    for u in info.get("urls") or []:
        if u not in seen:
            seen.add(u)
            urls.append(u)
    info["urls"] = urls
    return info


def build_entry_drv(entry, system):
    """`nix build` the entry's derivation via the flake output (pure eval)."""
    return run(
        ["nix", "build", "--no-link",
         f".#{flake_attr('nix-pins', 'drv', entry['name'], system)}"],
        check=False,
        waiting=("compiling", L(f"Building {entry['name']}", f"{entry['name']} をビルドしています")),
    )


def expand_mirror(url):
    for prefix, base in MIRRORS.items():
        if url.startswith(prefix):
            return base + url[len(prefix):]
    return url


def prefetch(entry, src_info, verified):
    """Fetch the (new) artifact and return its SRI hash, matching the fetcher's hash mode.

    `verified` says whether a `nix build` will re-check the result afterwards. It
    gates recursive (NAR) hashing, where our reconstruction of the fetcher's
    unpacking is a guess — a wrong guess that nothing re-checks would leave a
    plausible but bogus hash committed to the file.
    """
    scheme = (entry.get("source") or ":").split(":", 1)[0]
    if src_info.get("rev") and scheme == "github":
        owner_repo = entry["source"].split(":", 1)[1]
        p = run(["nix", "flake", "prefetch", "--json", f"github:{owner_repo}/{src_info['rev']}"],
                waiting=("installing", L(f"Fetching {owner_repo}", f"{owner_repo} を取得しています")))
        j = json.loads(p.stdout)
        return j.get("hash") or j["locked"]["narHash"]
    urls = [expand_mirror(u) for u in src_info["urls"] if not u.startswith("mirror://")
            or any(u.startswith(k) for k in MIRRORS)]
    if not urls:
        raise RuntimeError(L("src has no fetchable URL", "src に取得できる URL がありません"))
    cmd = ["nix", "store", "prefetch-file", "--json"]
    if src_info.get("mode") == "recursive":
        # `--unpack` only reproduces plain-NAR fetchers; fetchzip/fetchFromGitHub
        # outside the github fast-path may strip directories, giving a different
        # hash than the real build. Only acceptable if the build re-checks it.
        if not verified:
            raise RuntimeError(
                L("src uses recursive (NAR) hashing, whose prefetched hash is only "
                "trustworthy when the `nix build` verification runs — drop --no-build, "
                "or update this entry by hand",
                  "src は再帰的（NAR）ハッシュを使っています。先に取得して得たハッシュは、`nix build` で検証しないかぎり信用できません。--no-build を外すか、この項目を手で更新してください")
            )
        cmd.append("--unpack")
    if src_info.get("name"):
        cmd += ["--name", src_info["name"]]
    last_err = ""
    for u in urls:
        p = run(cmd + [u], check=False, waiting=("installing", L(f"Fetching {entry['name']}",
                                                                 f"{entry['name']} を取得しています")))
        if p.returncode == 0:
            return json.loads(p.stdout)["hash"]
        last_err = p.stderr
    raise RuntimeError(L(f"prefetch failed for {urls}:\n{last_err.strip()[-800:]}",
                         f"{urls} を取得できませんでした:\n{last_err.strip()[-800:]}"))


# ── check ────────────────────────────────────────────────────────────────────


def build_rows(entries):
    rows = []
    for e in entries:
        row = {
            "name": e["name"],
            "purpose": purpose_label(e),
            "pin": is_pin(e),
            "enabled": is_enabled(e),
            "pinned": None,
            "latest": None,
            "nixpkgs": None,
            "stillNeeded": None,
            "status": "?",
            "error": None,
            "entry": e,
        }
        if is_pin(e):
            row["pinned"], err = pinned_version(e)
            if err:
                row["error"] = err
        else:
            row["pinned"] = e.get("fixedAgainst")
        rows.append(row)

    # upstream lookups in parallel
    looked_up = [r for r in rows if r["entry"].get("source")]

    def fetch(row):
        line.note(row["name"])
        try:
            return upstream_latest(row["entry"]), None
        except Exception as ex:  # noqa: BLE001 — record and keep going
            return None, L(f"upstream lookup failed: {ex}", f"上流のバージョンを調べられませんでした: {ex}")
        finally:
            line.advance()

    with busy("searching", L("Checking upstream versions", "上流のバージョンを調べています"), total=len(looked_up)) as line, \
            concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        futs = {pool.submit(fetch, r): r for r in looked_up}
        for fut, r in futs.items():
            latest, err = fut.result()
            r["latest"] = latest
            if err and not r["error"]:
                r["error"] = err

    # nixpkgs comparison column + stillNeeded verdicts: one flake eval for all
    # manifest entries (eval.nix batches them; the predicates run in Nix).
    try:
        report = nix_pins_report()
    except Exception as ex:  # noqa: BLE001
        report = {}
        print(yellow(L(f"warning: .#nix-pins.report eval failed: {ex}", f"警告: .#nix-pins.report を評価できません: {ex}")), file=sys.stderr)
    for r in rows:
        e = r["entry"]
        info = report.get(e["name"]) or {}
        if e.get("nixpkgsAttr"):
            r["nixpkgs"] = info.get("nixpkgs")
        if e.get("hasStillNeeded") and "compat" in purposes(e):
            verdict = info.get("stillNeeded")
            if verdict == "error":
                r["error"] = r["error"] or L("stillNeeded predicate failed to evaluate (see eval.nix)",
                                             "stillNeeded の条件を評価できません（eval.nix を参照）")
            else:
                r["stillNeeded"] = verdict

    # Auto Pin は比較列(NIXPKGS/BASE)に brew-api input が今くれる版を入れる。
    # version-lag の DROP? 判定(base ≥ latest → ピン不要)がそのまま効く。
    auto_rows = [r for r in rows if is_auto_entry(r["entry"]) and auto_cask_token(r["entry"])]
    if auto_rows:
        try:
            base_map = brew_api_casks()
            for r in auto_rows:
                c = base_map.get(auto_cask_token(r["entry"]))
                if c and c.get("version") is not None:
                    r["nixpkgs"] = cask_display_version(c["version"])
        except Exception as ex:  # noqa: BLE001
            print(yellow(L(f"warning: brew-api base lookup failed: {ex}", f"警告: brew-api から base を調べられませんでした: {ex}")), file=sys.stderr)

    for r in rows:
        r["status"] = classify(r)
    return rows


def classify(row):
    e = row["entry"]
    if row["error"]:
        return "ERROR"
    status = None
    if is_pin(e):
        if not row["pinned"] or not row["latest"]:
            status = "UNKNOWN"
        else:
            c = compare_versions(row["pinned"], row["latest"])
            status = "OUTDATED" if c < 0 else ("OK" if c == 0 else "AHEAD")
            # only a version-lag Pin becomes droppable when nixpkgs catches up
            if (
                "version-lag" in purposes(e)
                and status != "OUTDATED"
                and row["nixpkgs"]
                and compare_versions(row["nixpkgs"], row["latest"]) >= 0
            ):
                status += "+DROP?"
        if status != "OK":
            return status
    if "compat" in purposes(e):
        if row.get("stillNeeded") is False:
            return "FIXED-UPSTREAM"
        if row.get("stillNeeded") is True:
            return "FIX-OK"
        if e.get("fixedAgainst") and row["nixpkgs"]:
            return "FIX-OK" if compare_versions(e["fixedAgainst"], row["nixpkgs"]) == 0 else "REVIEW"
    return status or "-"


STATUS_COLOR = {
    "OK": green,
    "OK+DROP?": cyan,
    "AHEAD": cyan,
    "AHEAD+DROP?": cyan,
    "OUTDATED": red,
    "MISMATCH": yellow,
    "UNKNOWN": yellow,
    "ERROR": red,
    "FIX-OK": green,
    "FIXED-UPSTREAM": cyan,
    "REVIEW": yellow,
    "ROLLING": dim,
    "-": dim,
}


def print_table(rows):
    headers = [L("NAME", "名前"), L("PURPOSE", "目的"), L("ENABLED", "有効"), L("PIN/FIX@", "ピン/修正時"),
               L("UPSTREAM", "上流"), "NIXPKGS/BASE", L("STATUS", "状態")]
    show_installed = any(r.get("installed") is not None for r in rows)
    if show_installed:
        headers.append(L("INSTALLED", "導入先"))
    if not rows:
        print(dim(L(f"(no entries — add one to {layout()['manifest']})",
                    f"（項目がありません。{layout()['manifest']} に追加してください）")))
        return
    cells = []
    for r in rows:
        cell = [
            r["name"],
            r["purpose"],
            L("yes", "はい") if r["enabled"] else L("no", "いいえ"),
            r["pinned"] or "-",
            r["latest"] or "-",
            r["nixpkgs"] or "-",
            r["status"],
        ]
        if show_installed:
            cell.append(", ".join(r["installed"]) if r.get("installed") else "-")
        cells.append(cell)
    widths = [max(text_width(h), *(text_width(c[i]) for c in cells)) for i, h in enumerate(headers)]
    print("  ".join(bold(pad(h, widths[i])) for i, h in enumerate(headers)))
    for r, c in zip(rows, cells):
        line = []
        for i, cell in enumerate(c):
            padded = pad(cell, widths[i])
            if i == 6:
                padded = STATUS_COLOR.get(cell, str)(padded)
            elif not r["enabled"]:
                padded = dim(padded)
            line.append(padded)
        print("  ".join(line))


def drift_report(entries):
    """Drift lint in both directions:

    - a file that should have a manifest Entry but has none;
    - an Entry whose file is gone (a stale row that used to crash the dashboard).

    Auto Pins are exempt from the first check — the JSON file *is* the Entry, so
    the two can never disagree.
    """
    lay = layout()
    tracked = {e["file"] for e in entries}
    found = [p.relative_to(REPO).as_posix()
             for p in sorted(layout_path("overlays").glob("*.nix"))]
    found += [p.relative_to(REPO).as_posix()
              for p in sorted(layout_path("packages").glob("*/default.nix"))]
    problems = [
        L(f"{f} has no entry in {lay['manifest']} — add one", f"{f} の項目が {lay['manifest']} にありません。追加してください")
        for f in found
        if f not in tracked
    ]
    # The Auto Pin directory holds JSON data only (the loader ships with
    # nix-pins as lib.autoPinOverlays). A .nix in there is a leftover: a
    # hand-written pin from before Auto Pins became data, or the old in-repo
    # loader.
    if auto_dir() is not None:
        problems += [
            L(f"{lay['autoPins']}/{p.name} is Nix code in the Auto Pin directory — pins are"
            f" {lay['autoPins']}/<token>.json data and the loader is nix-pins'"
            " autoPinOverlays; delete or convert it",
              f"{lay['autoPins']}/{p.name} は、Auto Pin のディレクトリにある Nix コードです。ピンは {lay['autoPins']}/<token>.json のデータで、読み込みは nix-pins の autoPinOverlays が行います。削除するか変換してください")
            for p in sorted(auto_dir().glob("*.nix"))
        ]
    missing = {}
    for e in entries:
        if not is_auto_entry(e) and not (REPO / e["file"]).exists():
            missing.setdefault(e["file"], []).append(e["name"])
    problems += [
        L(f"{f} is referenced by manifest entr{'y' if len(names) == 1 else 'ies'}"
        f" {', '.join('`' + n + '`' for n in names)} but does not exist"
        " — delete the entry, or restore the file",
          f"マニフェストの項目 {', '.join('`' + n + '`' for n in names)} が参照する {f} がありません。項目を消すか、ファイルを戻してください")
        for f, names in sorted(missing.items())
    ]
    return problems


def build_cask_rows(entries):
    """wired cask(Auto Pin 未採用のもの)の base(brew-api input)vs live API。"""
    tokens = [t for t in wired_cask_tokens() if t not in adopted_tokens(entries)]
    if not tokens:
        return []
    try:
        base_map = brew_api_casks()
    except Exception as ex:  # noqa: BLE001
        print(yellow(L(f"warning: brew-api input read failed: {ex}", f"警告: brew-api の input を読めません: {ex}")), file=sys.stderr)
        base_map = {}

    def fetch(t):
        line.note(t)
        try:
            return t, live_cask(t), None
        except Exception as ex:  # noqa: BLE001
            return t, None, str(ex)
        finally:
            line.advance()

    rows = []
    with busy("searching", L("Checking casks", "cask を調べています"), total=len(tokens)) as line, \
            concurrent.futures.ThreadPoolExecutor(max_workers=8) as pool:
        for t, live, err in pool.map(fetch, tokens):
            base = base_map.get(t, {}).get("version")
            row = {
                "token": t,
                "base": str(base) if base is not None else None,
                "live_version": str(live["version"]) if live else None,
                "status": "?",
                "error": err,
                "live": live,
            }
            if err or live is None:
                row["status"] = "UNKNOWN"
            elif live.get("sha256") == "no_check":
                # rebuild のたびに最新を取りにいく(ハッシュ検証なし)cask。
                # 「決定論的に処理できる範囲」の外なので adopt 対象にしない。
                row["status"] = "ROLLING"
            elif row["base"] is None:
                row["status"] = "UNKNOWN"
                row["error"] = row["error"] or L("token not found in the brew-api input",
                                                 "brew-api input 内に token が見つからない")
            elif row["base"] == row["live_version"]:
                row["status"] = "OK"
            elif (
                compare_versions(
                    cask_display_version(row["base"]),
                    cask_display_version(row["live_version"]),
                )
                > 0
            ):
                # Cask versions are not reliably ordered (dates, build suffixes,
                # vendor-specific schemes), and brew is the source of truth for a
                # cask. So "base looks newer than live" is a mismatch to act on,
                # not something to silently pass as OK.
                row["status"] = "MISMATCH"
            else:
                row["status"] = "OUTDATED"
            rows.append(row)
    rank = {"OUTDATED": 0, "MISMATCH": 1}
    rows.sort(key=lambda r: (rank.get(r["status"], 2), r["token"]))
    return rows


def brew_api_age():
    meta = locked_input_meta(brew_api_input())
    dt = datetime.datetime.fromtimestamp(meta["lastModified"])
    days = max(0, (datetime.datetime.now() - dt).days)
    return L(f"fetched {dt:%Y-%m-%d}, {days}d ago", f"{dt:%Y-%m-%d} 取得({days}日前)")


def print_cask_rows(rows):
    if not rows:
        return
    try:
        age = brew_api_age()
    except Exception:  # noqa: BLE001
        age = "?"
    print()
    print(bold(L(f"Casks via brew-nix (base = brew-api input: {age})",
                 f"Casks — brew-nix 経由(base = brew-api input: {age})")))
    headers = ["CASK", "BASE", L("LIVE", "最新"), L("STATUS", "状態")]
    cells = [
        [
            r["token"],
            cask_display_version(r["base"]) if r["base"] else "-",
            cask_display_version(r["live_version"]) if r["live_version"] else "-",
            r["status"],
        ]
        for r in rows
    ]
    widths = [max(text_width(h), *(text_width(c[i]) for c in cells)) for i, h in enumerate(headers)]
    print("  ".join(bold(pad(h, widths[i])) for i, h in enumerate(headers)))
    for c in cells:
        line = [pad(c[i], widths[i]) for i in range(len(headers))]
        line[3] = STATUS_COLOR.get(c[3], str)(line[3])
        print("  ".join(line))


def cmd_check(args):
    entries = load_entries()
    rows = build_rows(entries)
    cask_rows = build_cask_rows(entries)
    drift = drift_report(entries)
    rows.sort(key=lambda r: (not r["pin"], not r["enabled"], r["name"]))

    if getattr(args, "installed", False):
        # Deep reachability: evaluates each host's package list (slow, so opt-in).
        # `installed.<host>.<name>` = true / false / null (not evaluable there).
        try:
            inst = installed_map()
            for r in rows:
                hosts = sorted(h for h, m in inst.items() if m.get(r["name"]) is True)
                r["installed"] = hosts
        except Exception as ex:  # noqa: BLE001
            print(yellow(L(f"warning: .#nix-pins.installed eval failed: {ex}",
                           f"警告: .#nix-pins.installed を評価できません: {ex}")), file=sys.stderr)

    gate_lines, gate_failing, gate_data = [], False, None
    if gate_info() is not None:
        try:
            gate_lines, gate_failing, gate_data = nixpkgs_gate.status(gate_ctx())
        except nixpkgs_gate.GateError as ex:
            raise ConfigError(f"nixpkgs Gate: {ex}") from ex

    if args.json:
        out = {
            "entries": [{k: v for k, v in r.items() if k not in ("entry",)} for r in rows],
            "casks": [{k: v for k, v in c.items() if k != "live"} for c in cask_rows],
            "drift": drift,
            "nixpkgsGate": gate_data,
        }
        print(json.dumps(out, indent=2))
    else:
        print_table(rows)
        print_cask_rows(cask_rows)
        warned = False
        for r in rows:
            e = r["entry"]
            if r["status"] == "ERROR":
                warned = True
                print(red(f"✗ {r['name']}: {r['error']}"))
            if not r["enabled"]:
                continue
            if r["status"] == "OUTDATED":
                warned = True
                if r["entry"].get("releaseJson"):
                    hint = L(f" — run: nix flake lock --update-input {r['name']}  (or {PROG} update {r['name']})",
                             f"。実行するコマンド: nix flake lock --update-input {r['name']}  （または {PROG} update {r['name']}）")
                else:
                    hint = L(f" — run: {PROG} update {r['name']}", f"。実行するコマンド: {PROG} update {r['name']}")
                print(
                    red(L(f"⚠ {r['name']}: pinned {r['pinned']} < upstream {r['latest']}",
                          f"⚠ {r['name']}: ピン {r['pinned']} < 上流 {r['latest']}"))
                    + hint
                )
            if r["status"].startswith("AHEAD"):
                # Never pass this off as OK: it means either a prerelease pin or a
                # source that reports an older version than we hold (and cask
                # version strings are not reliably ordered in the first place).
                warned = True
                print(
                    yellow(L(f"ℹ {r['name']}: pinned {r['pinned']} is ahead of upstream {r['latest']}",
                             f"ℹ {r['name']}: ピン {r['pinned']} が上流の {r['latest']} より新しくなっています"))
                    + L(" — a prerelease pin, or the source lags; confirm which rather than trusting it",
                        "。プレリリース版のピンか、情報元の遅れです。どちらなのかを確かめてください")
                )
            if (
                r["pin"]
                and r["pinned"]
                and r["nixpkgs"]
                and compare_versions(r["nixpkgs"], r["pinned"]) > 0
            ):
                warned = True
                print(
                    yellow(L(f"ℹ {r['name']}: nixpkgs ({r['nixpkgs']}) is newer than the pin ({r['pinned']})",
                             f"ℹ {r['name']}: nixpkgs（{r['nixpkgs']}）がピン（{r['pinned']}）より新しくなっています"))
                    + L(" — the pin is now holding this package back; update it or drop it",
                        "。いまはピンのせいで古いままです。更新するか、外してください")
                )
            if r["status"].endswith("+DROP?"):
                warned = True
                print(
                    cyan(L(f"ℹ {r['name']}: nixpkgs already ships {r['nixpkgs']} (≥ upstream {r['latest']})",
                           f"ℹ {r['name']}: nixpkgs に {r['nixpkgs']} が入りました（上流 {r['latest']} 以上）"))
                    + L(" — this version-lag pin may be removable", "。version-lag のこのピンは外せるかもしれません")
                )
            if r["status"] == "FIXED-UPSTREAM":
                warned = True
                print(
                    cyan(L(f"ℹ {r['name']}: stillNeeded predicate reports nixpkgs fixed this",
                           f"ℹ {r['name']}: stillNeeded の判定では、nixpkgs 側で直っています"))
                    + L(" — the compat overlay can likely be deleted", "。compat のこの overlay は削除できる見込みです")
                )
            if r["status"] == "REVIEW":
                warned = True
                note = f" [{e['notes']}]" if e.get("notes") else ""
                print(
                    yellow(
                        L(f"ℹ {r['name']}: nixpkgs {e['nixpkgsAttr']} moved "
                        f"{e['fixedAgainst']} → {r['nixpkgs']} — re-verify whether the compat overlay is still needed",
                          f"ℹ {r['name']}: nixpkgs の {e['nixpkgsAttr']} が {e['fixedAgainst']} → {r['nixpkgs']} に変わりました。compat のこの overlay がまだ必要かどうかを確かめてください")
                    )
                    + note
                )
        disabled_outdated = [r["name"] for r in rows if r["status"] == "OUTDATED" and not r["enabled"]]
        if disabled_outdated:
            print(dim(L(f"({len(disabled_outdated)} disabled entries are outdated, table only: "
                      f"{', '.join(disabled_outdated)})",
                        f"（無効な {len(disabled_outdated)} 件も古くなっています。表にだけ示します: {', '.join(disabled_outdated)}）")))
        for c in cask_rows:
            if c["status"] == "OUTDATED":
                warned = True
                print(
                    red(
                        f"⚠ cask {c['token']}: base {cask_display_version(c['base'])} "
                        f"< live {cask_display_version(c['live_version'])}"
                    )
                    + L(f" — create an Auto Pin with `{PROG} sync`, or move every cask forward with `nix flake lock --update-input {brew_api_input()}`",
                        f" — `{PROG} sync` で Auto Pin を作るか、"
                    f"`nix flake lock --update-input {brew_api_input()}` で全体を進める")
                )
            elif c["status"] == "MISMATCH":
                warned = True
                print(
                    yellow(
                        L(f"⚠ cask {c['token']}: base {cask_display_version(c['base'])} "
                        f"≠ live {cask_display_version(c['live_version'])} and looks newer",
                          f"⚠ cask {c['token']}: base {cask_display_version(c['base'])} ≠ live {cask_display_version(c['live_version'])}（base のほうが新しく見えます）")
                    )
                    + L(" — brew is authoritative for casks (a rollback, or an unorderable"
                    " version scheme); re-adopt via `sync` after checking",
                        "。cask は brew の値が正です（取り下げか、大小を比べられない番号の付け方）。確かめてから `sync` で取り込み直してください")
                )
            elif c["status"] == "UNKNOWN" and c.get("error"):
                warned = True
                print(yellow(f"⚠ cask {c['token']}: {c['error']}"))
            elif c["status"] == "ROLLING":
                print(dim(L(f"· cask {c['token']}: sha256=no_check — cannot be pinned reproducibly (this cask always fetches the latest)",
                            f"· cask {c['token']}: sha256=no_check — 決定論的にはピン不可(常に最新を取得する cask)")))
        for f in drift:
            warned = True
            print(red(L(f"⚠ drift: {f}", f"⚠ ずれ: {f}")))
        if gate_lines:
            print()
            for line in gate_lines:
                print(line)
            warned = warned or gate_failing
        if not warned:
            print(green(L("✓ all pins up to date, nothing to review, no drift", "✓ ピンはすべて最新です。見直しが必要な項目も、ずれもありません")))

    failing = (
        gate_failing
        or bool(drift)
        or any(r["status"] == "OUTDATED" and r["enabled"] for r in rows)
        or any(c["status"] in ("OUTDATED", "MISMATCH") for c in cask_rows)
    )
    if args.strict:
        failing = failing or any(
            r["status"] in ("UNKNOWN", "ERROR", "REVIEW", "FIXED-UPSTREAM") and r["enabled"] for r in rows
        )
    return EXIT_ACTION if failing else EXIT_OK


# ── update ───────────────────────────────────────────────────────────────────


def bump_version(path, entry, new_version):
    var = entry.get("versionVar") or "version"
    pat = re.compile(r"(\b" + re.escape(var) + r'\s*=\s*")([^"]+)(")')
    text = path.read_text()
    matches = pat.findall(text)
    if not matches:
        raise RuntimeError(L(f"{entry['name']}: `{var} = \"...\"` not found in {entry['file']}",
                             f"{entry['name']}: {entry['file']} に `{var} = \"...\"` がありません"))
    if len({m[1] for m in matches}) > 1:
        raise RuntimeError(L(f"{entry['name']}: multiple different `{var}` values in {entry['file']}",
                             f"{entry['name']}: {entry['file']} に異なる `{var}` の値が複数あります"))
    path.write_text(pat.sub(lambda m: m.group(1) + new_version + m.group(3), text))


def _major_bump(current, target):
    ca, cb = _chunks(current), _chunks(target)
    return bool(ca and cb and ca[0].isdigit() and cb[0].isdigit() and int(cb[0]) > int(ca[0]))


def update_release_json_input(entry, args, target_version=None, from_all=False):
    """Bump a flake-input whose version lives in the input's release.json.

    Upstream tags a release and CI rewrites release.json on that repo's main;
    we only need to refresh flake.lock to pick up the new pointer.
    """
    name = entry["name"]
    if not entry.get("update"):
        hint = f" ({entry['notes']})" if entry.get("notes") else ""
        print(yellow(L(f"→ {name}: auto-update not supported for this entry{hint}",
                       f"→ {name}: この項目は自動更新に対応していません{hint}")))
        return True
    current, err = pinned_version(entry)
    if err:
        print(red(f"✗ {name}: {err}"))
        return False
    latest = target_version
    if latest is None:
        try:
            latest = upstream_latest(entry)
        except Exception as ex:  # noqa: BLE001
            print(red(L(f"✗ {name}: upstream lookup failed: {ex}", f"✗ {name}: 上流のバージョンを調べられませんでした: {ex}")))
            return False
    if latest is None:
        print(red(L(f"✗ {name}: no upstream source configured", f"✗ {name}: 上流の情報元（source）が設定されていません")))
        return False

    c = compare_versions(current, latest)
    if c == 0 and not args.force:
        print(green(L(f"✓ {name}: already at {current}", f"✓ {name}: すでに {current} です")))
        return True
    if c > 0 and not args.force:
        print(cyan(L(f"→ {name}: locked {current} is ahead of upstream tag {latest}; skipping (use --force)",
                     f"→ {name}: 固定中の {current} が上流のタグ {latest} より新しいため飛ばします（進めるには --force）")))
        return True
    major = _major_bump(current, latest)
    if major and from_all and not args.major:
        print(yellow(L(f"→ {name}: major bump {current} → {latest} — skipped under --all "
                     f"(run `update {name}` explicitly or pass --major)",
                       f"→ {name}: メジャー更新 {current} → {latest} は --all では飛ばします（`update {name}` と名前を指定するか、--major を付けてください）")))
        return True
    if args.dry_run:
        tag = yellow(L(" (major bump)", "（メジャー更新）")) if major else ""
        print(L(f"→ {name}: would `nix flake lock --update-input {name}` "
              f"({current} → {bold(latest)}){tag}",
                f"→ {name}: `nix flake lock --update-input {name}` を実行します（{current} → {bold(latest)}）{tag}"))
        return True

    print(L(f"→ {name}: `nix flake lock --update-input {name}` ({current} → {bold(latest)})",
            f"→ {name}: `nix flake lock --update-input {name}`（{current} → {bold(latest)}）"))
    if major:
        print(yellow(L(f"   note: this is a major version bump ({current} → {latest})",
                       f"   注意: メジャーバージョンが変わります（{current} → {latest}）")))
    p = run(["nix", "flake", "lock", "--update-input", name], check=False,
            waiting=("installing", L(f"Updating the {name} input", f"input {name} を更新しています")))
    if p.returncode != 0:
        print(red(L(f"✗ {name}: flake lock update failed:\n{p.stderr.strip()[-800:]}",
                    f"✗ {name}: flake.lock を更新できませんでした:\n{p.stderr.strip()[-800:]}")))
        return False

    # Re-read after lock refresh (the cached store path is the old lock's);
    # upstream CI may lag the tag briefly.
    _flake_input_paths.pop(name, None)
    new_ver, err = pinned_version(entry)
    if err:
        print(red(L(f"✗ {name}: lock updated but could not read release.json: {err}",
                    f"✗ {name}: lock は更新しましたが、release.json を読めません: {err}")))
        return False
    if new_ver != latest and not args.force:
        print(yellow(L(f"⚠ {name}: lock now at release.json={new_ver}, upstream tag={latest} "
                     f"(CI may still be bumping release.json on the fork)",
                       f"⚠ {name}: 更新後の release.json は {new_ver}、上流のタグは {latest} です（フォーク側の CI がまだ release.json を更新中の可能性があります）")))
    systems = entry["systems"]  # resolved by eval.nix (manifest value or platform default)
    if args.no_build:
        print(yellow(L("   build verification skipped (--no-build)", "   ビルドでの検証を省きました（--no-build）")))
    elif current_system() not in systems:
        print(yellow(L(f"   build not verified: {name} targets {', '.join(systems)}, this host is {current_system()}",
                       f"   ビルドでの検証はしていません: {name} の対象は {', '.join(systems)}、このホストは {current_system()} です")))
    else:
        print(L(f"   verifying: nix build .#{name} …", f"   検証中: nix build .#{name} …"))
        p = run(["nix", "build", f".#{name}", "--no-link"], check=False,
                waiting=("compiling", L(f"Building {name}", f"{name} をビルドしています")))
        if p.returncode != 0:
            print(red(L(f"✗ {name}: build failed:\n{p.stderr.strip()[-1500:]}",
                        f"✗ {name}: ビルドに失敗しました:\n{p.stderr.strip()[-1500:]}")))
            return False
        print(green(L(f"✓ {name}: {current} → {new_ver} (build OK)", f"✓ {name}: {current} → {new_ver}（ビルド成功）")))
        return True
    print(green(f"✓ {name}: {current} → {new_ver}"))
    return True


def update_entry(entry, args, target_version=None, from_all=False):
    name = entry["name"]
    path = REPO / entry["file"]

    # Auto Pin(cask)は URL テンプレートを推測せず、live API から再生成する
    if is_auto_entry(entry):
        return readopt_entry(entry, args, target_version, from_all)

    # flake-input + releaseJson: bump by refreshing the lock (CI already moved
    # release.json on the upstream main).
    if entry["kind"] == "flake-input" and entry.get("releaseJson"):
        return update_release_json_input(entry, args, target_version, from_all)

    if not is_pin(entry) or not entry.get("update"):
        hint = f" ({entry['notes']})" if entry.get("notes") else ""
        print(yellow(L(f"→ {name}: auto-update not supported for this entry{hint}",
                       f"→ {name}: この項目は自動更新に対応していません{hint}")))
        return True
    current, err = pinned_version(entry)
    if err:
        print(red(f"✗ {name}: {err}"))
        return False
    latest = target_version
    if latest is None:
        try:
            latest = upstream_latest(entry)
        except Exception as ex:  # noqa: BLE001
            print(red(L(f"✗ {name}: upstream lookup failed: {ex}", f"✗ {name}: 上流のバージョンを調べられませんでした: {ex}")))
            return False
    if latest is None:
        print(red(L(f"✗ {name}: no upstream source configured; pass an explicit {name}=<version>",
                    f"✗ {name}: 上流の情報元（source）が設定されていません。{name}=<バージョン> と直接指定してください")))
        return False

    c = compare_versions(current, latest)
    if c == 0 and not args.force:
        print(green(L(f"✓ {name}: already at {current}", f"✓ {name}: すでに {current} です")))
        return True
    if c > 0 and not args.force:
        print(cyan(L(f"→ {name}: pinned {current} is ahead of upstream {latest}; skipping (use --force)",
                     f"→ {name}: ピン {current} が上流の {latest} より新しいため飛ばします（進めるには --force）")))
        return True
    major = _major_bump(current, latest)
    if major and from_all and not args.major:
        print(yellow(L(f"→ {name}: major bump {current} → {latest} — skipped under --all "
                     f"(run `update {name}` explicitly or pass --major)",
                       f"→ {name}: メジャー更新 {current} → {latest} は --all では飛ばします（`update {name}` と名前を指定するか、--major を付けてください）")))
        return True
    if args.dry_run:
        tag = yellow(L(" (major bump)", "（メジャー更新）")) if major else ""
        print(L(f"→ {name}: would update {current} → {bold(latest)} in {entry['file']}{tag}",
                f"→ {name}: {entry['file']} の {current} を {bold(latest)} に更新します{tag}"))
        return True

    print(L(f"→ {name}: updating {current} → {bold(latest)} in {entry['file']}",
            f"→ {name}: {entry['file']} の {current} を {bold(latest)} に更新しています"))
    if major:
        print(yellow(L(f"   note: this is a major version bump ({current} → {latest})",
                       f"   注意: メジャーバージョンが変わります（{current} → {latest}）")))
    systems = entry["systems"]  # resolved by eval.nix (manifest value or platform default)
    # Whether a `nix build` will re-check the hashes we are about to write.
    will_verify = not args.no_build and current_system() in systems
    original = path.read_text()
    try:
        pre = {}
        for system in systems:
            pre[system] = eval_src(entry, system)
            if not pre[system].get("hash"):
                raise RuntimeError(L(f"could not evaluate current src hash for {system}",
                                     f"{system} の現在の src のハッシュを評価できませんでした"))
        bump_version(path, entry, latest)
        for system in systems:
            post = eval_src(entry, system)
            print(L(f"   [{system}] prefetching {post['urls'][0] if post['urls'] else post.get('rev')}",
                    f"   [{system}] {post['urls'][0] if post['urls'] else post.get('rev')} を取得しています"))
            new_hash = prefetch(entry, post, verified=will_verify)
            old_hash = pre[system]["hash"]
            text = path.read_text()
            if old_hash not in text:
                raise RuntimeError(L(f"old hash {old_hash} not found in {entry['file']}",
                                     f"{entry['file']} に元のハッシュ {old_hash} がありません"))
            path.write_text(text.replace(old_hash, new_hash))
            if old_hash == new_hash:
                print(yellow(L(f"   [{system}] hash unchanged — upstream artifact may be identical",
                               f"   [{system}] ハッシュが変わっていません。上流の配布物が同じ可能性があります")))
            else:
                print(L(f"   [{system}] hash: {old_hash[:24]}… → {new_hash[:24]}…",
                        f"   [{system}] ハッシュ: {old_hash[:24]}… → {new_hash[:24]}…"))

        if args.no_build:
            print(yellow(L("   build verification skipped (--no-build)", "   ビルドでの検証を省きました（--no-build）")))
        elif current_system() not in systems:
            print(yellow(L(f"   build not verified: {name} targets {', '.join(systems)}, this host is {current_system()}",
                           f"   ビルドでの検証はしていません: {name} の対象は {', '.join(systems)}、このホストは {current_system()} です")))
        else:
            print(L(f"   verifying: nix build ({current_system()}) …", f"   検証中: nix build（{current_system()}）…"))
            p = build_entry_drv(entry, current_system())
            if p.returncode != 0:
                log = Path(tempfile.gettempdir()) / f"nix-pins-{name}-build.log"
                log.write_text(p.stderr)
                raise BuildFailure(L(f"build failed — full log: {log}\n", f"ビルドに失敗しました。ログの全文: {log}\n") + p.stderr.strip()[-1500:])
        print(green(L(f"✓ {name}: {current} → {latest} updated{'' if args.no_build else ' (build OK)' if current_system() in systems else ''}",
                      f"✓ {name}: {current} → {latest} に更新しました{'' if args.no_build else '（ビルド成功）' if current_system() in systems else ''}")))
        return True
    except Exception as ex:  # noqa: BLE001
        attempted = path.read_text()
        is_build = isinstance(ex, BuildFailure)
        if is_build:
            print(red(L(f"✗ {name}: version/hash were updated but the build failed — "
                      "the derivation likely needs phase changes (installPhase/sourceRoot/etc.)",
                        f"✗ {name}: バージョンとハッシュは更新しましたが、ビルドに失敗しました。フェーズ（installPhase や sourceRoot など）の変更が必要な見込みです")))
        print(red(f"✗ {name}: {ex}"))
        if args.keep_on_failure:
            print(yellow(L(f"   edits kept in {entry['file']} (--keep-on-failure); revert with: git checkout -- {entry['file']}",
                           f"   {entry['file']} の変更を残しました（--keep-on-failure）。戻すには: git checkout -- {entry['file']}")))
        else:
            path.write_text(original)
            if attempted != original:
                diff = "".join(
                    difflib.unified_diff(
                        original.splitlines(True),
                        attempted.splitlines(True),
                        fromfile=L(f"{entry['file']} (current)", f"{entry['file']}（現在）"),
                        tofile=L(f"{entry['file']} (attempted, reverted)", f"{entry['file']}（試した変更、取り消し済み）"),
                    )
                )
                print(dim(diff.rstrip()))
                hint = (
                    L("reapply the diff above and fix the phases manually", "上の差分を当て直し、フェーズを手で直してください")
                    if is_build
                    else L("file left untouched", "ファイルは変わっていません")
                )
                print(yellow(L(f"   {entry['file']} reverted; {hint}", f"   {entry['file']} を元に戻しました。{hint}")))
        return False


class BuildFailure(RuntimeError):
    pass


def cmd_update(args):
    entries = load_entries()
    by_name = {e["name"]: e for e in entries}
    targets = []  # (entry, explicit-version|None, from_all)
    if args.all:
        targets = [
            (e, None, True)
            for e in entries
            if is_pin(e) and e.get("update") and is_enabled(e)
        ]
    for spec in args.names:
        name, _, ver = spec.partition("=")
        if name not in by_name:
            print(red(L(f"✗ unknown entry: {name} (see `{PROG} list`)", f"✗ 知らない項目です: {name}（一覧は `{PROG} list`）")))
            return EXIT_ERROR
        targets.append((by_name[name], ver or None, False))
    if not targets:
        print(L(f"nothing to update — pass entry names or --all (see `{PROG} list`)",
                f"更新するものがありません。項目名か --all を指定してください（一覧は `{PROG} list`）"))
        return EXIT_OK
    if not args.dry_run and not require_clean_tree(args):
        return EXIT_ERROR
    ok = True
    for entry, ver, from_all in targets:
        ok = update_entry(entry, args, ver, from_all) and ok
    if not args.dry_run:
        print(dim(L("\nreview with `git diff`, then apply via darwin-rebuild/nixos-rebuild switch",
                    "\n`git diff` で確かめてから、darwin-rebuild / nixos-rebuild switch で反映してください")))
    return EXIT_OK if ok else EXIT_ACTION


def cmd_list(_args):
    entries = load_entries()
    for e in entries:
        auto = L("auto", "自動") if (is_pin(e) and e.get("update")) else L("manual", "手動")
        state = L("on ", "有効") if is_enabled(e) else L("off", "無効")
        line = f"{e['name']:<28} {purpose_label(e):<10} {state} {pad(auto, 7)} {e['file']}"
        print(line if is_enabled(e) else dim(line))
        if e.get("notes"):
            print(dim(f"{'':28} {e['notes']}"))
    return EXIT_OK


# ── Auto Pin(cask の個別 version-lag ピン)──────────────────────────────────
# Generated output is *data only*: <autoPins>/<token>.json. The override
# mechanism is written once, by hand, in auto-pins.nix. So changing
# that mechanism never means regenerating every pin, and this script never emits
# Nix syntax — no quoting or `${}` escaping hazards to guard against.
# The JSON file is also the Entry itself: nothing is appended to the manifest.


def write_auto_pin(token, live, *, enabled=True, adopted=None, base_at_adoption=None):
    """(Re)generate <autoPins>/<token>.json from a live cask API response."""
    sha = live.get("sha256")
    if not sha or sha == "no_check":
        raise RuntimeError(
            L("sha256 is no_check — brew does not verify this artifact, so it cannot be pinned",
              "sha256 が no_check です。brew がこの配布物を検証しないため、ピンにできません")
        )
    data = {
        "schema": AUTO_SCHEMA,
        "kind": "brew-cask",
        "token": token,
        "enabled": bool(enabled),
        "version": cask_display_version(live["version"]),
        "url": live["url"],
        "hash": hex_to_sri(sha),
        # Provenance: when we started outrunning brew-api, and from where.
        # Preserved across updates so a pin's age stays visible.
        "adopted": adopted or datetime.date.today().isoformat(),
        "baseAtAdoption": base_at_adoption,
    }
    path = auto_pin_path(token)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n")
    return path


def write_auto_pin_data(path, data):
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False) + "\n")


def stage(path):
    """Track a generated file: a git+file flake cannot see untracked ones."""
    rel = path.relative_to(REPO).as_posix()
    p = run(["git", "add", "--", str(path)], check=False)
    if p.returncode == 0:
        print(dim(L(f"   staged {rel} — a git+file flake only sees tracked files",
                    f"   {rel} をステージしました（git+file の flake は追跡中のファイルしか見ないため）")))
    else:
        print(yellow(L(f"   `git add {rel}` failed; darwin-rebuild will not see this pin",
                       f"   `git add {rel}` に失敗しました。darwin-rebuild はこのピンを読めません")))


def build_cask(token):
    """flake 経由で 1 cask をビルド検証(darwinOverlays 適用後の実物)。"""
    return run(
        ["nix", "build", "--no-link",
         f".#{flake_attr('nix-pins', 'casks', token)}"],
        check=False,
        waiting=("compiling", L(f"Building brewCasks.{token}", f"brewCasks.{token} をビルドしています")),
    )


def adopt_cask(token, live, base, args):
    """Grow an Auto Pin for an OUTDATED cask. One data file, nothing else."""
    rel = auto_pin_path(token).relative_to(REPO).as_posix()
    live_disp = cask_display_version(live["version"])
    base_disp = cask_display_version(base) if base else "?"
    if args.dry_run:
        print(L(f"→ {token}: would adopt {base_disp} → {bold(live_disp)} ({rel})",
                f"→ {token}: {base_disp} → {bold(live_disp)} の Auto Pin を作ります（{rel}）"))
        return True
    if auto_pin_path(token).exists():
        print(red(L(f"✗ {token}: {rel} already exists — use `update {token}` instead",
                    f"✗ {token}: {rel} はすでにあります。`update {token}` を使ってください")))
        return False
    print(L(f"→ {token}: adopting {base_disp} → {bold(live_disp)} ({rel})",
            f"→ {token}: {base_disp} → {bold(live_disp)} の Auto Pin を作っています（{rel}）"))
    path = None
    try:
        path = write_auto_pin(token, live, enabled=True, base_at_adoption=base_disp if base else None)
        stage(path)
        if args.no_build:
            print(yellow(L("   build verification skipped (--no-build)", "   ビルドでの検証を省きました（--no-build）")))
        else:
            print(L(f"   verifying: nix build brewCasks.{token} …", f"   検証中: nix build brewCasks.{token} …"))
            pr = build_cask(token)
            if pr.returncode != 0:
                log = Path(tempfile.gettempdir()) / f"nix-pins-adopt-{token}-build.log"
                log.write_text(pr.stderr)
                raise BuildFailure(L(f"build failed — full log: {log}\n", f"ビルドに失敗しました。ログの全文: {log}\n") + pr.stderr.strip()[-1500:])
        print(green(L(f"✓ {token}: Auto Pin {live_disp} created", f"✓ {token}: Auto Pin {live_disp} を作りました") + ("" if args.no_build else L(" (build OK)",
                                                                                               "（ビルド成功）"))))
        return True
    except Exception as ex:  # noqa: BLE001
        print(red(f"✗ {token}: {ex}"))
        if args.keep_on_failure and path is not None:
            print(yellow(L(f"   kept {rel} (--keep-on-failure)", f"   {rel} を残しました（--keep-on-failure）")))
            return False
        if path is not None and path.exists():
            path.unlink()
            run(["git", "rm", "-q", "--cached", "-f", "--", str(path)], check=False)
            print(yellow(L(f"   rolled back: {rel} deleted and unstaged", f"   元に戻しました: {rel} を削除し、ステージからも外しました")))
        return False


def readopt_entry(entry, args, target_version=None, from_all=False):
    """Updating an Auto Pin = regeneration from the live API (never a URL guess)."""
    name = entry["name"]
    token = auto_cask_token(entry)
    path = REPO / entry["file"]
    if not token:
        print(red(L(f"✗ {name}: Auto Pin without a brew-cask token", f"✗ {name}: Auto Pin に brew-cask の token がありません")))
        return False
    current, err = pinned_version(entry)
    if err:
        print(red(f"✗ {name}: {err}"))
        return False
    try:
        live = live_cask(token)
    except Exception as ex:  # noqa: BLE001
        print(red(L(f"✗ {name}: live API lookup failed: {ex}", f"✗ {name}: 最新の API を調べられませんでした: {ex}")))
        return False
    latest = cask_display_version(live["version"])
    if target_version and target_version != latest:
        print(red(L(f"✗ {name}: an Auto Pin can only be regenerated at the live version "
                  f"({latest}) — to hold a different one, move it to a hand-written "
                  "overlay",
                    f"✗ {name}: Auto Pin は最新のバージョン（{latest}）でしか作り直せません。別のバージョンに固定するには、手書きの overlay に移してください")))
        return False
    c = compare_versions(current, latest)
    if c == 0 and not args.force:
        print(green(L(f"✓ {name}: already at {current}", f"✓ {name}: すでに {current} です")))
        return True
    if c > 0 and not args.force:
        # Not silently "fine": brew is authoritative for casks, so a pin that
        # looks newer means a rollback or an unorderable version scheme.
        print(yellow(L(f"⚠ {name}: pinned {current} does not match live {latest} and looks newer; "
                     "skipping — re-run with --force to take the live version",
                       f"⚠ {name}: ピン {current} が最新の {latest} と一致せず、ピンのほうが新しく見えるため飛ばします。最新に合わせるには --force を付けてください")))
        return True
    major = _major_bump(current, latest)
    if major and from_all and not args.major:
        print(yellow(L(f"→ {name}: major bump {current} → {latest} — skipped under --all "
                     f"(run `update {name}` explicitly or pass --major)",
                       f"→ {name}: メジャー更新 {current} → {latest} は --all では飛ばします（`update {name}` と名前を指定するか、--major を付けてください）")))
        return True
    if args.dry_run:
        tag = yellow(L(" (major bump)", "（メジャー更新）")) if major else ""
        print(L(f"→ {name}: would re-adopt {current} → {bold(latest)} in {entry['file']}{tag}",
                f"→ {name}: {entry['file']} を {current} → {bold(latest)} で作り直します{tag}"))
        return True
    print(L(f"→ {name}: re-adopting {current} → {bold(latest)} in {entry['file']}",
            f"→ {name}: {entry['file']} を {current} → {bold(latest)} で作り直しています"))
    if major:
        print(yellow(L(f"   note: this is a major version bump ({current} → {latest})",
                       f"   注意: メジャーバージョンが変わります（{current} → {latest}）")))
    original = path.read_text()
    try:
        # Provenance from the first adoption is carried over, so the pin's age
        # and the base it originally outran stay readable.
        write_auto_pin(
            token,
            live,
            enabled=auto_enabled(entry),
            adopted=entry["_auto"].get("adopted"),
            base_at_adoption=entry["_auto"].get("baseAtAdoption"),
        )
        stage(path)
        if args.no_build:
            print(yellow(L("   build verification skipped (--no-build)", "   ビルドでの検証を省きました（--no-build）")))
        else:
            print(L(f"   verifying: nix build brewCasks.{token} …", f"   検証中: nix build brewCasks.{token} …"))
            pr = build_cask(token)
            if pr.returncode != 0:
                log = Path(tempfile.gettempdir()) / f"nix-pins-{name}-build.log"
                log.write_text(pr.stderr)
                raise BuildFailure(L(f"build failed — full log: {log}\n", f"ビルドに失敗しました。ログの全文: {log}\n") + pr.stderr.strip()[-1500:])
        print(green(L(f"✓ {name}: {current} → {latest} updated", f"✓ {name}: {current} → {latest} に更新しました") + ("" if args.no_build else L(" (build OK)",
                                                                                                "（ビルド成功）"))))
        return True
    except Exception as ex:  # noqa: BLE001
        print(red(f"✗ {name}: {ex}"))
        if args.keep_on_failure:
            print(yellow(L(f"   edits kept in {entry['file']} (--keep-on-failure)",
                           f"   {entry['file']} の変更を残しました（--keep-on-failure）")))
        else:
            path.write_text(original)
            print(yellow(L(f"   {entry['file']} reverted", f"   {entry['file']} を元に戻しました")))
        return False


# ── disable / enable ─────────────────────────────────────────────────────────


def set_manifest_enable(entry, enable):
    """Flip `enable = true|false;` inside the entry's block in the manifest.

    A single literal-value edit, scoped between this entry's `name = "…";` and
    the next one — never structural surgery, and never a commented-out line in
    flake.nix (flake.nix builds its overlay lists from this field).
    """
    name = entry["name"]
    manifest = layout_path("manifest")
    text = manifest.read_text()
    anchor = re.search(r'name = "' + re.escape(name) + r'";', text)
    if not anchor:
        print(red(L(f"✗ {name}: entry not found in {layout()['manifest']}",
                    f"✗ {name}: {layout()['manifest']} に項目がありません")))
        return False
    nxt = re.compile(r'name = "').search(text, anchor.end())
    end = nxt.start() if nxt else len(text)
    seg = text[anchor.end():end]
    m = re.search(r"(\benable\s*=\s*)(true|false)(\s*;)", seg)
    if not m:
        print(red(L(f"✗ {name}: no `enable` field found in its {layout()['manifest']} block",
                    f"✗ {name}: {layout()['manifest']} の項目に `enable` がありません")))
        return False
    if (m.group(2) == "true") == enable:
        print(cyan(L(f"→ {name}: already {'enabled' if enable else 'disabled'}",
                     f"→ {name}: すでに{'有効' if enable else '無効'}です")))
        return True
    new_seg = seg[: m.start()] + m.group(1) + ("true" if enable else "false") + m.group(3) + seg[m.end():]
    manifest.write_text(text[: anchor.end()] + new_seg + text[end:])
    if entry["kind"] == "overlay":
        mech = L(f"flake.nix now {'applies' if enable else 'stops applying'} the overlay",
                 f"flake.nix は今後この overlay を{'適用します' if enable else '適用しません'}")
    else:
        mech = L("declared intent for the dashboard; the consuming module is untouched",
                 "一覧に示す方針だけが変わり、使う側のモジュールは変わりません")
    print(green(L(f"✓ {name}: {'enabled' if enable else 'disabled'} (`enable` in {layout()['manifest']} — {mech})",
                  f"✓ {name}: {'有効' if enable else '無効'}にしました（{layout()['manifest']} の `enable`。{mech}）")))
    return True


def toggle_entry(entry, enable):
    """Flip an Entry's enable state. Always a data edit: the Auto Pin JSON field,
    or the `enable` field in the manifest — flake.nix is never touched."""
    name = entry["name"]
    if is_auto_entry(entry):
        path = REPO / entry["file"]
        data = dict(entry["_auto"])
        if bool(data["enabled"]) == enable:
            print(cyan(L(f"→ {name}: already {'enabled' if enable else 'disabled'}",
                         f"→ {name}: すでに{'有効' if enable else '無効'}です")))
            return True
        data["enabled"] = enable
        write_auto_pin_data(path, data)
        print(green(L(f"✓ {name}: {'enabled' if enable else 'disabled'} (`enabled` in {entry['file']})",
                      f"✓ {name}: {'有効' if enable else '無効'}にしました（{entry['file']} の `enabled`）")))
        return True
    return set_manifest_enable(entry, enable)


def cmd_toggle(args, enable):
    entries = load_entries()
    by_name = {e["name"]: e for e in entries}
    if args.name not in by_name:
        print(red(L(f"✗ unknown entry: {args.name} (see `{PROG} list`)",
                    f"✗ 知らない項目です: {args.name}（一覧は `{PROG} list`）")))
        return EXIT_ERROR
    if not require_clean_tree(args):
        return EXIT_ERROR
    ok = toggle_entry(by_name[args.name], enable)
    if ok:
        print(dim(L("apply it with darwin-rebuild / nixos-rebuild switch",
                    "反映は darwin-rebuild / nixos-rebuild switch")))
    return EXIT_OK if ok else EXIT_ACTION


# ── sync(警告 → 選択 → 一括実行)────────────────────────────────────────────


def parse_selection(sel, actions, allow_major):
    sel = (sel or "").strip().lower()
    if sel in ("", "none", "n"):
        return []
    if sel in ("all", "a"):
        return [
            i
            for i, a in enumerate(actions)
            if a["kind"] != "input" and (allow_major or not a["major"])
        ]
    idxs = []
    for part in re.split(r"[,\s]+", sel):
        if not part:
            continue
        if not part.isdigit() or not (1 <= int(part) <= len(actions)):
            raise ValueError(L(f"invalid selection: {part}", f"不正な選択: {part}"))
        i = int(part) - 1
        if i not in idxs:
            idxs.append(i)
    return idxs


def cmd_sync(args):
    args.force = False  # update_entry と引数を共有するための既定値
    entries = load_entries()
    by_name = {e["name"]: e for e in entries}
    print(dim(L("looking up upstream and base versions …", "上流と base を照会中…")))
    rows = build_rows(entries)
    cask_rows = build_cask_rows(entries)

    actions = []
    for c in cask_rows:
        if c["status"] in ("OUTDATED", "MISMATCH"):
            base_v = cask_display_version(c["base"])
            live_v = cask_display_version(c["live_version"])
            # A MISMATCH is offered too — brew is authoritative for casks — but
            # it is flagged, and never swept up by "all".
            major = _major_bump(base_v, live_v) or c["status"] == "MISMATCH"
            note = L(" (mismatch: base looks newer)", "（不一致: base のほうが新しく見えます）") if c["status"] == "MISMATCH" else ""
            actions.append(
                {
                    "kind": "adopt",
                    "name": c["token"],
                    "major": major,
                    "cask": c,
                    "label": L(f"[adopt]   brewCasks.{c['token']}: {base_v} → {live_v}, create an Auto Pin",
                               f"[adopt]   brewCasks.{c['token']}: {base_v} → {live_v} の Auto Pin を新規作成")
                    + (L(" (major)", "（メジャー更新）") if _major_bump(base_v, live_v) else "")
                    + note,
                }
            )
        elif c["status"] == "ROLLING":
            print(dim(L(f"· {c['token']}: sha256=no_check — cannot be pinned reproducibly, skipped",
                        f"· {c['token']}: sha256=no_check — 決定論的にピン不可のためスキップ")))
    for r in rows:
        e = r["entry"]
        if r["status"].startswith("OUTDATED") and r["enabled"] and is_pin(e) and e.get("update"):
            major = bool(r["pinned"] and r["latest"] and _major_bump(r["pinned"], r["latest"]))
            actions.append(
                {
                    "kind": "update",
                    "name": r["name"],
                    "major": major,
                    "label": f"[update]  {r['name']}: {r['pinned']} → {r['latest']}"
                    + (L(" (major)", "（メジャー更新）") if major else ""),
                }
            )
    for r in rows:
        e = r["entry"]
        if not r["enabled"]:
            continue
        if r["status"].endswith("+DROP?") and is_auto_entry(e):
            actions.append(
                {
                    "kind": "disable",
                    "name": r["name"],
                    "major": False,
                    "label": L(f"[disable] {r['name']}: base ({r['nixpkgs']}) has caught up, disable the Auto Pin",
                               f"[disable] {r['name']}: base({r['nixpkgs']})が追いついた — Auto Pin を無効化"),
                }
            )
        elif r["status"] == "FIXED-UPSTREAM" and e["kind"] == "overlay" and not is_auto_entry(e):
            actions.append(
                {
                    "kind": "disable",
                    "name": r["name"],
                    "major": False,
                    "label": L(f"[disable] {r['name']}: fixed in nixpkgs, set `enable = false` in the manifest",
                               f"[disable] {r['name']}: nixpkgs 側で解消 — manifest の enable を false に"),
                }
            )
    if any(a["kind"] == "adopt" for a in actions):
        try:
            age = brew_api_age()
        except Exception:  # noqa: BLE001
            age = "?"
        actions.append(
            {
                "kind": "input",
                "name": brew_api_input(),
                "major": False,
                "label": L(f"[input]   update the {brew_api_input()} input ({age}) to the latest snapshot: moves every cask at once, instead of single pins",
                           f"[input]   {brew_api_input()} input({age})を最新スナップショットへ — 全 cask が一斉に動く(個別ピンの代替)"),
            }
        )

    if not actions:
        print(green(L("✓ nothing to adopt, update or disable", "✓ adopt / update / disable の候補なし")))
        return EXIT_OK
    print()
    print(bold(L("Actions (warnings → selection → run):", "実行候補(警告 → 選択 → 実行):")))
    for i, a in enumerate(actions, 1):
        print(f"  {i:>2}. {a['label']}")
    print(dim(L('  select: numbers separated by spaces or commas / "all" (without major bumps and [input]) / "none"',
                '  選択: 番号(スペース/カンマ区切り)/ "all"(major と [input] は除く)/ "none"')))
    if args.dry_run:
        print(dim(L("(--dry-run: nothing selected, nothing run)", "(--dry-run: 選択・実行なし)")))
        return EXIT_ACTION
    sel = args.select
    if sel is None:
        if not sys.stdin.isatty():
            print(red(L("✗ not a terminal: pass --select (for example --select all, or --select '1 3')",
                        "✗ 非対話環境では --select を指定すること(例: --select all / --select '1 3')")))
            return EXIT_ERROR
        try:
            sel = input("> ")
        except EOFError:
            sel = "none"
    try:
        chosen = parse_selection(sel, actions, allow_major=args.major)
    except ValueError as ex:
        print(red(f"✗ {ex}"))
        return EXIT_ERROR
    if not chosen:
        print(L("nothing selected, done", "何も選択されなかった — 終了"))
        return EXIT_OK
    if not require_clean_tree(args):
        return EXIT_ERROR
    ok = True
    for i in chosen:
        a = actions[i]
        if a["kind"] == "adopt":
            c = a["cask"]
            ok = adopt_cask(a["name"], c["live"], c["base"], args) and ok
        elif a["kind"] == "update":
            ok = update_entry(by_name[a["name"]], args) and ok
        elif a["kind"] == "disable":
            ok = toggle_entry(by_name[a["name"]], enable=False) and ok
        elif a["kind"] == "input":
            print(L("→ updating the brew-api input …", "→ brew-api input を更新中…"))
            pr = run(["nix", "flake", "lock", "--update-input", brew_api_input()], check=False,
                     waiting=("installing", L("Updating the brew-api input", "brew-api の input を更新しています")))
            if pr.returncode == 0:
                print(green(L("✓ brew-api input updated ", "✓ brew-api の input を更新しました "))
                      + dim(L("(the base of every cask moved: run check and look for Auto Pins marked DROP?)",
                              "(全 cask の base が動いた — check で Auto Pin の DROP? を確認)")))
            else:
                ok = False
                print(red(L(f"✗ flake lock failed:\n{pr.stderr.strip()[-800:]}",
                            f"✗ flake.lock を更新できませんでした:\n{pr.stderr.strip()[-800:]}")))
    print(dim(L("\nreview with `git diff`, then apply via darwin-rebuild/nixos-rebuild switch",
                "\n`git diff` で確かめてから、darwin-rebuild / nixos-rebuild switch で反映してください")))
    return EXIT_OK if ok else EXIT_ACTION


def main():
    global USE_COLOR, LINE_COLOR, ALLOW_CMD
    argv = sys.argv[1:] or ["check"]
    lang.choose(argv, "NIX_PINS_LANG")
    common = argparse.ArgumentParser(add_help=False)
    lang.add_option(common)
    common.add_argument("--no-color", action="store_true", help=L("disable ANSI colors", "色を付けない"))
    common.add_argument("--allow-cmd-sources", action="store_true",
                        help=L("permit `source = \"cmd:...\"` entries, which run a shell command",
                               "シェルコマンドを実行する `source = \"cmd:...\"` の項目を許可する"))
    dirty = argparse.ArgumentParser(add_help=False)
    dirty.add_argument("--allow-dirty", action="store_true",
                       help=L("write even when the affected files have uncommitted changes",
                              "対象のファイルに未コミットの変更があっても書き込む"))
    parser = lang.Parser(
        prog=PROG,
        description=L("dashboard + updater for the overlays, packages and pins a flake maintains on top of nixpkgs",
                      "flake が nixpkgs に上乗せしている overlay・パッケージ・ピンを一覧し、更新するツール"),
        parents=[common],
        epilog=L("exit codes: 0 = clean, 1 = work to do, 2 = tool/config error",
                 "終了コード: 0 = 問題なし、1 = 作業が必要、2 = ツールか設定のエラー"),
    )
    sub = parser.add_subparsers(dest="cmd")

    p_check = sub.add_parser("check", parents=[common],
                             help=L("show the dashboard and warn on drift (default)", "一覧を表示し、ずれがあれば知らせる（既定）"))
    p_check.add_argument("--json", action="store_true", help=L("machine-readable output", "機械で読める形式で出力する（文面は常に英語）"))
    p_check.add_argument("--strict", action="store_true",
                         help=L("also fail on UNKNOWN/ERROR/REVIEW/FIXED-UPSTREAM",
                                "UNKNOWN / ERROR / REVIEW / FIXED-UPSTREAM も失敗として扱う"))
    p_check.add_argument("--installed", action="store_true",
                         help=L("also evaluate each host's package list and show which hosts"
                              " actually install every entry (slow: full host evals)",
                                "各ホストのパッケージ一覧も評価し、どのホストに実際に入っているかを示す（ホスト全体を評価するので時間がかかります）"))

    p_update = sub.add_parser("update", parents=[common, dirty],
                              help=L("bump version+hash in place, verify build", "バージョンとハッシュをその場で更新し、ビルドして確かめる"))
    p_update.add_argument("names", nargs="*", metavar="NAME[=VERSION]",
                          help=L("entries to update (explicit version optional)", "更新する項目（バージョンの指定は省略できます）"))
    p_update.add_argument("--all", action="store_true", help=L("update all active auto-updatable pins",
                                                               "有効で自動更新できるピンをすべて更新する"))
    p_update.add_argument("--dry-run", action="store_true", help=L("only show what would change", "何が変わるかだけを表示する"))
    p_update.add_argument("--no-build", action="store_true", help=L("skip the nix build verification",
                                                                    "nix build での検証を省く"))
    p_update.add_argument("--keep-on-failure", action="store_true",
                          help=L("keep file edits when the verification build fails", "検証のビルドに失敗しても、ファイルの変更を残す"))
    p_update.add_argument("--force", action="store_true", help=L("re-pin even if already up to date", "すでに最新でも作り直す"))
    p_update.add_argument("--major", action="store_true",
                          help=L("allow major version bumps under --all (explicit names always allow them)",
                                 "--all でもメジャー更新を含める（名前を指定したときは常に含まれます）"))

    sub.add_parser("list", parents=[common], help=L("list entries (manifest + Auto Pins)",
                                                    "項目を一覧する（マニフェストと Auto Pin）"))

    p_sync = sub.add_parser("sync", parents=[common, dirty],
                            help=L("warn, pick by number, run the batch (adopt a cask / update a pin / disable / update the input)",
                                   "警告 → 選択 → 一括実行(cask の adopt / pin の update / disable / input 更新)"))
    p_sync.add_argument("--select", metavar="SEL",
                        help=L('select without a prompt: "all" / "none" / "1 3 4" (default: ask)',
                               '非対話選択: "all" / "none" / "1 3 4"(未指定なら対話プロンプト)'))
    p_sync.add_argument("--dry-run", action="store_true", help=L("only list the actions", "候補一覧のみ表示して終了"))
    p_sync.add_argument("--no-build", action="store_true", help=L("skip the nix build verification",
                                                                  "nix build 検証をスキップ"))
    p_sync.add_argument("--major", action="store_true", help=L('let "all" include major bumps',
                                                               '"all" 選択に major bump を含める'))
    p_sync.add_argument("--keep-on-failure", action="store_true",
                        help=L("keep the generated or edited files when the verification build fails",
                               "検証ビルド失敗時も生成/編集を残す"))

    p_disable = sub.add_parser("disable", parents=[common, dirty],
                               help=L("turn an entry off (`enabled` of an Auto Pin, `enable` in the manifest for the rest)",
                                      "項目を無効にする（Auto Pin は `enabled`、ほかはマニフェストの `enable`）"))
    p_disable.add_argument("name")
    p_enable = sub.add_parser("enable", parents=[common, dirty], help=L("turn it on again", "disable で無効にした項目を有効に戻す"))
    p_enable.add_argument("name")

    nixpkgs_gate.add_parsers(sub, common, dirty)

    args = parser.parse_args(argv)
    if getattr(args, "json", False):
        lang.LANG = "en"  # errors and drift are part of the JSON, which must not vary
    USE_COLOR = sys.stdout.isatty() and not args.no_color and "NO_COLOR" not in os.environ
    LINE_COLOR = not args.no_color
    ALLOW_CMD = args.allow_cmd_sources

    try:
        if args.cmd == "update":
            return cmd_update(args)
        if args.cmd == "list":
            return cmd_list(args)
        if args.cmd == "sync":
            return cmd_sync(args)
        if args.cmd == "disable":
            return cmd_toggle(args, enable=False)
        if args.cmd == "enable":
            return cmd_toggle(args, enable=True)
        if args.cmd == "nixpkgs":
            return nixpkgs_gate.dispatch(gate_ctx(), args, require_clean_tree)
        return cmd_check(args)
    except nixpkgs_gate.GateError as ex:
        print(red(f"✗ nixpkgs Gate: {ex}"), file=sys.stderr)
        return EXIT_ERROR
    except ConfigError as ex:
        # Config is broken, which is not the same as "there is work to do".
        print(red(f"✗ {ex}"), file=sys.stderr)
        return EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())
