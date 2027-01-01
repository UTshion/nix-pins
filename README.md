# nix-pins

A dashboard and updater for the divergences a Nix flake maintains on top of
nixpkgs: overlays, custom packages, pinned flake inputs and
[brew-nix](https://github.com/BatteredBunny/brew-nix) casks. A declarative
manifest says *why* each divergence exists, so the tool can tell you not only
"this pin is outdated" but also "this overlay can be deleted now".

> **日本語の概要**: Nix flake が nixpkgs に上乗せしている overlay・自作パッケージ・
> 固定した flake input・brew-nix の cask を一覧し、更新するためのツールです。
> 各項目が「なぜ必要か」をマニフェストに書いておくことで、「古くなった」だけでなく
> 「この overlay はもう消してよい」まで判定します。
> 画面の文章は、システムの言語に合わせて日本語か英語になります（`--lang ja` / `--lang en` で指定できます）。

## Why this exists

A config that has accumulated ~25 overlays and pins can't be kept current by
eye. nix-pins builds the dashboard by *evaluating the Nix expressions
themselves*: no duplicated URL templates, no string-built Nix, pure evaluation
against the flake's own locked inputs.

## Layout

```
flake.nix         lib.mkNixPins / lib.autoPinOverlays, packages.default (CLI), apps.default
eval.nix          the evaluation half — becomes your flake's `nix-pins` output
auto-pins.nix     Auto Pin loader: <dir>/<token>.json → overlays
nix-pins.py       the CLI — dashboard, update, sync, disable/enable
nixpkgs_gate.py   the nixpkgs Gate (`nix-pins nixpkgs …`)
progress.py       progress bar and spinner for the slow steps
tests/            unit tests for the Gate's decision logic and the progress line
package.nix       the CLI package (stdlib-only Python, wrapped)
example/manifest.nix  documented schema + example entries
```

## How it works

1. **The manifest** lists every hand-written Entry with its source, target
   nixpkgs attribute, systems and — for overlays — an `enable` field that *is*
   the wiring: your flake applies exactly the enabled overlays.
2. **eval.nix** (`lib.mkNixPins`) turns the manifest into flake attributes:
   versions, `stillNeeded` verdicts, each entry's `src`/`drv`, the overlay
   lists, per-host reachability — and the repo layout the CLI should use.
3. **The CLI** does the rest — HTTP lookups for upstream versions, file
   rewriting, the dashboard — reading everything through `.#nix-pins.*`.

### The Purpose taxonomy

Each Entry has a `purpose` that drives deletion decisions:

| Purpose       | Why the Entry exists                     | Deletable when…                          |
| ------------- | ---------------------------------------- | ---------------------------------------- |
| `version-lag` | nixpkgs lags upstream                    | nixpkgs catches up (`…+DROP?` status)    |
| `compat`      | makes the package work at all            | nixpkgs fixes the underlying problem     |
| `packaging`   | we are the packager; no nixpkgs package  | (never, unless the package is abandoned) |

`stillNeeded` predicates are real Nix functions (`pkgs: bool`) that answer
whether a compat overlay is still required — they catch fixes that land
without a version bump.

## Using it from your flake

```nix
{
  inputs = {
    nixpkgs.url = "github:nixos/nixpkgs/nixos-unstable";
    nix-pins = {
      url = "github:UTshion/nix-pins";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs = { self, nixpkgs, nix-pins, ... }:
    let
      nixPins = nix-pins.lib.mkNixPins {
        lib = nixpkgs.lib;
        root = ./.;
        manifest = ./nix-pins/manifest.nix;
        platforms.linux = {
          input = nixpkgs;
          defaultSystem = "x86_64-linux";
        };
        # optional — see the argument list at the top of eval.nix:
        # brewApi, autoPinsDir, caskModule, caskPkgs, hosts, overlaysDir, packagesDir
      };
    in
    {
      # The CLI reads everything through this output.
      nix-pins = nixPins;

      # Same revision as the eval half: run it with `nix run .#nix-pins`.
      packages.x86_64-linux.nix-pins = nix-pins.packages.x86_64-linux.default;

      nixosConfigurations.host = nixpkgs.lib.nixosSystem {
        modules = [
          { nixpkgs.overlays = nixPins.overlays.linux.pre ++ nixPins.overlays.linux.post; }
          # …
        ];
      };
    };
}
```

With brew-nix, apply the lists around its overlay:
`overlays.darwin.pre ++ [ brew-nix.overlays.default ] ++ nixPins.autoPinOverlays ++ overlays.darwin.post`.

Every `overlays/*.nix` and `packages/*/default.nix` needs a manifest entry —
`check` reports drift in both directions.

## CLI

Run it from anywhere inside the flake (or set `NIX_PINS_REPO`):

```bash
nix run .#nix-pins                        # = check: dashboard + warnings
nix run .#nix-pins -- check --installed   # + which hosts actually install each entry (slow)
nix run .#nix-pins -- list                # entries + notes
nix run .#nix-pins -- update <name>       # bump version + hashes in place, verify build
nix run .#nix-pins -- update --all        # every enabled auto-updatable pin (no major bumps)
nix run .#nix-pins -- sync                # warnings → pick by number → run the batch
nix run .#nix-pins -- sync --select all   # the same, non-interactively
nix run .#nix-pins -- disable <name>      # flip `enable` (enable to undo)
```

A two-line wrapper script in your repo keeps this short; set `NIX_PINS_PROG` to
its path so hints print the right command.

Writing subcommands require the files nix-pins owns (manifest, overlays,
packages, Auto Pins, flake.nix/flake.lock) to be committed, so
`git checkout --` always undoes a run (`--allow-dirty` opts out). Nothing is
ever committed for you.

Slow steps (flake evaluation, upstream lookups, downloads, verification builds,
vulnix scans) show a progress line:

```
●···  Checking upstream versions  ███████████████▏··········   58%  7/12  pkg-l
▌  ▐  Building pkg-l  0:42
```

The steps of a `nixpkgs update` stay on the screen with the time each one took:

```
   ✔ eval darwinConfigurations.default.system @ locked  14.2s
   ✔ vulnix: 14297 derivations  9.8s
```

A lookup that waits out a rate limit says so, and the title of the window or tab
shows the current step, to follow a long run from another tab.

All of it goes to stderr, and only to a terminal: pipes, logs and CI get plain
lines. `NO_COLOR` or `--no-color` removes the colours. The look is from
[cli-kit](https://github.com/benjilx/cli-kit) (MIT).

Messages are in Japanese or English (日本語と英語に対応しています):

```bash
nix run .#nix-pins -- check --lang ja     # or en; auto = the language of the system
NIX_PINS_LANG=en nix run .#nix-pins       # the same, for a wrapper script or a shell profile
```

`--lang` comes first, then `NIX_PINS_LANG`, then `LC_ALL` / `LC_MESSAGES` /
`LANG` (`LANGUAGE` takes precedence over them). When none is set, the settings of
macOS or `/etc/locale.conf` decide. Any other language gets English. Statuses
(`OUTDATED`, `DROP?`, …), option names, exit codes, `check --json` and the files
nix-pins writes are the same in both.

```
⚠ ripgrep: ピン 14.1.0 < 上流 14.1.1。実行するコマンド: nix-pins update ripgrep
```

Exit codes: `0` clean, `1` work to do (outdated pin, drift), `2` the manifest or
the tool is broken — so CI can file an issue on `1` and fail on `2`.

## Auto Pins (brew-nix casks)

brew-nix freezes cask versions at the brew-api input's snapshot. `sync` can
outrun it for single casks by writing `<autoPinsDir>/<token>.json` — pure data
(token / version / url / hash / enabled); `auto-pins.nix` is the one place that
turns it into an overlay. The JSON file *is* the Entry: no manifest row.

Trust model: an Auto Pin trusts Homebrew. `url` + `sha256` come from
`formulae.brew.sh`, and `nix build` verifies the artifact against *that* hash,
not against an upstream signature. Casks with `sha256 = no_check` are never
pinned.

## nixpkgs Gate (optional)

`nix-pins nixpkgs update` replaces `nix flake update` for the nixpkgs inputs
listed in a policy file. Each decision is reproducible from data:

- **Cooldown**: candidates are the channel releases newer than the adopted one
  whose publish time (releases.nixos.org) is at or before
  `as-of 00:00 UTC − cooldownDays`. They are tried newest first (at most
  `maxCandidates`, default 5) and the first that passes is adopted. The Gate
  never goes back past the adopted release.
- **Provenance**: a candidate must be on the official channel branch
  (GitHub compare API). GitHub also serves commits of forks under
  `NixOS/nixpkgs/<rev>`, so a revision alone proves nothing.
- **Scan diff**: vulnix runs over the adopted closure and the candidate's
  closure against one pinned NVD snapshot. New (pname, CVE) findings block at
  or above `minCvss`, or at any score when CISA lists the CVE as exploited (KEV,
  part of the NVD feeds). CVSS v4 is used when there is no v3 score. The
  snapshot is cached under `~/.cache/nix-pins/nvd/<id>`, and its per-feed sha256
  is recorded. A lock that was moved outside the Gate is not used as the
  baseline; the Record is.
- **Urgent fixes** (`urgentCooldownDays`, off by default): when a KEV CVE would
  remain, a release past this shorter cooldown that no longer has it is taken,
  if it passes the same checks.
- **Denylist**: an overlay turns a matching attr into an evaluation error, and
  the closure is also checked by name.
- **Holds / Latest Pins**: a single top-level attr can be taken from an exact
  older revision (a Hold, when only leaf packages block; written with
  `--accept-holds` or `autoHold = true`, and dropped by the Gate once it is no
  longer needed) or from the channel head (a Latest Pin, explicit opt-in). Both are stored as pure data
  (`rev` + `narHash`, read with `fetchTree`).
- **Record**: the adopted revision and everything that went into the
  decision. `check` reports a lock that does not match the Record.

Wire it with:

```nix
nixpkgsGate = {
  policy = ./nix-pins/nixpkgs-policy.nix; # { cooldownDays; minCvss; maxCandidates; autoHold; urgentCooldownDays; inputs.<name> = { channel; platform; targets; }; denylist; ignore; }
  pins = ./nix-pins/nixpkgs-pins.json;
  record = ./nix-pins/nixpkgs-record.json;
};
```

Tests: `python3 -m unittest discover -s tests`.

## Developing nix-pins

Point a consuming flake at a local checkout:

```bash
nix flake lock --override-input nix-pins path:/path/to/nix-pins
```

Requirements: `nix` (flakes enabled), `git`, network. `gh` is used for the
GitHub API when available (else `$GITHUB_TOKEN`, else anonymous).

## License

[MIT](LICENSE)
