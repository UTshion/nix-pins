"""nixpkgs Gate — gated, reproducible updates of the flake's nixpkgs inputs.

Why: `nix flake update` adopts whatever the channel head is. flake.lock makes
that choice reproducible, but nothing vets it. The Gate makes the choice itself
a deterministic function of data that is either in the repo or recorded there:

    decision = f(policy, channel history, as-of date, NVD snapshot, pins)

  1. Candidates — the channel releases (releases.nixos.org history) newer than
     the adopted one and published at least `cooldownDays` before the as-of
     date, newest first. The first one that passes is adopted, so one bad
     release costs a few days of freshness, not the whole update. The Gate never
     moves back past the adopted release. `--fast-path REASON` takes the channel
     head instead, and the reason is recorded.
  2. Provenance — a candidate must be an ancestor of (or equal to) the official
     channel branch. GitHub serves commits of any fork under NixOS/nixpkgs/<rev>,
     so the revision alone proves nothing. Checked before anything is evaluated.
  3. Denylist — policy rules (attr + versions). The flake applies them as an
     overlay that turns a match into an evaluation error; the Gate also checks
     the candidate's whole derivation closure by name, which catches copies the
     overlay cannot see (stdenv bootstrap stages).
  4. Vulnerability diff — vulnix over the adopted and the candidate closure
     against the *same* pinned NVD snapshot. New (pname, CVE) findings block at
     or above `minCvss`, and at any score when CISA lists the CVE as exploited
     (KEV; the flag is part of the NVD feeds). The rest is reported.
  5. Holds — if every offender is a leaf (nothing in the closure but environment
     aggregators depends on it), keep just that attr at the current revision and
     re-scan. Applied with `--accept-holds` or `autoHold = true`. Holds the Gate
     wrote are dropped and re-decided on every update, so they cannot go stale.
     If any offender is a library, the candidate is rejected.
  6. Urgent fixes — with `urgentCooldownDays` set: when the outcome of 1-5 still
     contains a KEV CVE and a release past this shorter cooldown no longer does,
     that release is taken, provided it passes 2-5 as well.

Pins (nixpkgs-pins.json) — one top-level attr taken from one exact nixpkgs rev:
  hold    stay on an older revision (written by the Gate or `nixpkgs hold`)
  latest  explicitly opted in to the channel head, skipping cooldown and scan,
          at the user's own judgement (`nixpkgs latest`, bumped by `bump-latest`)

Every adoption writes nixpkgs-record.json: the revision, its publish time, the
as-of date and cooldown, the scanner version, the NVD snapshot id and per-file
sha256, and the findings. `check` compares flake.lock against it, so a lock
moved outside the Gate (`nix flake update`) shows up as work to do.

The pure decision logic (candidate order, finding diff, denylist match, leaf
classification) has no I/O; it and the search over candidates are covered by tests/test_nixpkgs_gate.py.
"""

import concurrent.futures
import datetime
import functools
import gzip
import hashlib
import http.server
import json
import os
import re
import shutil
import subprocess
import threading
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
from pathlib import Path

from lang import L

SCHEMA = 1
S3_BUCKET = "https://nix-releases.s3.amazonaws.com/"
RELEASES = "https://releases.nixos.org/"
CHANNELS = "https://channels.nixos.org/"
NVD_MIRROR = "https://nvd.nist.gov/feeds/json/cve/2.0/"
GITHUB_API = "https://api.github.com/"
NVD_YEARS_BACK = 5  # vulnix reads the current year and the 5 before it
HTTP_TIMEOUT = 60

# Derivations that only bundle others (profiles, system/home generations). A
# vulnerable package whose only dependants in the closure are these is a leaf.
DEFAULT_AGGREGATORS = [
    r"system-path",
    r"home-manager-path",
    r"home-manager-generation",
    r"home-manager-files",
    r"hm-session-vars\.sh",
    r"user-environment",
    r"nixos-system-.*",
    r"darwin-system-.*",
    r"activate.*",
    r"etc",
    r"etc-.*",
    r"profile",
    r".*-env",
    r".*-applications",
    r"applications",
    r"fonts",
    r"X-Restart-Triggers-.*",
    r"unit-.*",
    r"system-units",
    r"user-units",
]


class GateError(RuntimeError):
    """The Gate cannot decide (bad policy, unreachable data, eval failure)."""


class EvalError(GateError):
    """A target does not evaluate at this revision (that release is unusable,
    an older one may still be fine)."""


# ── pure logic ───────────────────────────────────────────────────────────────


def parse_drv_name(name):
    """builtins.parseDrvName: the version starts at the first `-` followed by a
    non-letter. `foo-bar-1.2` → ("foo-bar", "1.2")."""
    m = re.search(r"-(?=[^A-Za-z])", name)
    if not m:
        return name, ""
    return name[: m.start()], name[m.end():]


def store_name(path):
    """/nix/store/<hash>-<name>[.drv] → <name>"""
    base = os.path.basename(path)
    base = base.split("-", 1)[1] if "-" in base else base
    return base[:-4] if base.endswith(".drv") else base


RELEASE_RX = re.compile(r"^(?P<base>nixos|nixpkgs)-(?P<ver>\d+\.\d+)(?:pre(?P<count>\d+))?\.(?P<short>[0-9a-f]{7,40})$")


def series_of(release):
    """nixos-27.05pre1143916.23bf3288d87f → ("nixos", "27.05")."""
    m = RELEASE_RX.match(release)
    if not m:
        raise GateError(L(f"unrecognised channel release name {release!r}", f"チャネルのリリース名として読めません: {release!r}"))
    return m["base"], m["ver"]


def previous_series(ver):
    """27.05 → 26.11, 26.11 → 26.05 (NixOS releases are YY.05 / YY.11)."""
    yy, mm = (int(x) for x in ver.split("."))
    return f"{yy - 1}.11" if mm == 5 else f"{yy:02d}.05"


def cutoff_for(as_of, cooldown_days):
    """Releases published at or before this instant are eligible. `as_of` is a
    date; the cutoff is that date's 00:00 UTC minus the cooldown, so the choice
    does not depend on the time of day the command runs."""
    start = datetime.datetime.combine(as_of, datetime.time(0, 0), tzinfo=datetime.timezone.utc)
    return start - datetime.timedelta(days=cooldown_days)


def choose_candidate(releases, cutoff):
    """Newest release with published ≤ cutoff. `releases`: [{release, published
    (aware datetime), short}]. Ties on the timestamp break on the release name,
    so the result is total."""
    return next(iter(candidates_between(releases, None, cutoff, 1)), None)


def candidates_between(releases, floor, cutoff, limit):
    """Releases with floor < published ≤ cutoff, newest first, at most `limit`.
    Without a floor (nothing adopted yet) only the newest one: anything older
    would be a guess about how far back is still acceptable."""
    pool = [r for r in releases if r["published"] <= cutoff and (floor is None or r["published"] > floor)]
    pool.sort(key=lambda r: (r["published"], r["release"]), reverse=True)
    return pool[: limit if floor is not None else 1]


def finding_keys(scan, scores=None):
    """vulnix JSON → {(pname, cve): {"version", "cvss"}}. A package that appears
    in several derivations keeps the highest score / the last version seen in
    sorted order, so the map is deterministic. `scores` fills in CVEs vulnix has
    no CVSS v3 score for (it does not report v4)."""
    out = {}
    for item in sorted(scan, key=lambda i: (i.get("pname") or "", i.get("version") or "", i.get("derivation") or "")):
        pname = item.get("pname") or parse_drv_name(item.get("name", ""))[0]
        v3 = item.get("cvssv3_basescore") or {}
        for cve in item.get("affected_by") or []:
            prev = out.get((pname, cve))
            score = v3.get(cve)
            if score is None:
                score = (scores or {}).get(cve)
            if prev is None or (score or 0) >= (prev["cvss"] or 0):
                out[(pname, cve)] = {"version": item.get("version"), "cvss": score,
                                     "derivation": item.get("derivation")}
    return out


def ignore_active(rule, as_of):
    until = rule.get("until")
    return until is None or str(until) >= as_of.isoformat()


def is_ignored(pname, cve, ignore, as_of):
    for rule in ignore:
        if rule.get("cve") != cve:
            continue
        if rule.get("pname") not in (None, pname):
            continue
        if ignore_active(rule, as_of):
            return rule
    return None


def diff_findings(old_scan, new_scan, min_cvss, ignore, as_of, advisories=None):
    """Classify the new closure's findings against the old one.

    blocking  new (pname, CVE) with CVSS ≥ min_cvss or known exploited, not ignored
    unscored  new, no CVSS score of any version (reported, never blocking: vulnix matches
              CPEs heuristically and these are mostly noise)
    below     new, scored under the threshold
    ignored   new, matched by an active ignore rule
    carried   present before and after (the update does not make it worse)
    fixed     how many old findings at or above min_cvss are gone
    exploited known-exploited CVEs in the new closure (carried ones too), not
              ignored: what an urgent fix is looked for
    """
    advisories = advisories or {"scores": {}, "kev": set()}
    kev = advisories["kev"]
    old = finding_keys(old_scan, advisories["scores"])
    new = finding_keys(new_scan, advisories["scores"])
    res = {"blocking": [], "unscored": [], "below": [], "ignored": [], "carried": 0}
    res["fixed"] = sum(1 for k, v in old.items() if k not in new and (v["cvss"] or 0) >= min_cvss)
    res["exploited"] = sorted((p, c) for p, c in new if c in kev and not is_ignored(p, c, ignore, as_of))
    for (pname, cve), info in sorted(new.items()):
        if (pname, cve) in old:
            res["carried"] += 1
            continue
        row = {"pname": pname, "version": info["version"], "cve": cve, "cvss": info["cvss"],
               "derivation": info["derivation"]}
        if cve in kev:
            row["exploited"] = True
        rule = is_ignored(pname, cve, ignore, as_of)
        if rule:
            res["ignored"].append(dict(row, reason=rule.get("reason")))
        elif cve in kev:
            res["blocking"].append(row)
        elif info["cvss"] is None:
            res["unscored"].append(row)
        elif info["cvss"] >= min_cvss:
            res["blocking"].append(row)
        else:
            res["below"].append(row)
    return res


def denylist_hits(closure_names, denylist):
    """closure_names: derivation names (`xz-5.6.1`). Matches by pname (rule
    `pname`, defaulting to its `attr`) and version (`*` = any)."""
    hits = []
    for name in sorted(set(closure_names)):
        pname, version = parse_drv_name(name)
        for rule in denylist:
            want = rule.get("pname") or rule["attr"]
            if pname != want:
                continue
            if "*" in rule["versions"] or version in rule["versions"]:
                hits.append({"name": name, "attr": rule["attr"], "reason": rule["reason"]})
    return hits


def is_leaf(drv, referrers, aggregators):
    """A vulnerable derivation is a leaf when nothing in the closure depends on
    it except environment aggregators and its own wrappers (same pname prefix,
    e.g. firefox-unwrapped ← firefox)."""
    pname = parse_drv_name(store_name(drv))[0]
    stem = re.sub(r"-unwrapped$", "", pname)
    rx = re.compile("^(?:" + "|".join(aggregators) + ")$")
    for ref in referrers:
        rname = store_name(ref)
        rpname = parse_drv_name(rname)[0]
        if rx.match(rname) or rx.match(rpname):
            continue
        if rpname == stem or rpname.startswith(stem + "-"):
            continue
        return False
    return True


# ── context / I/O plumbing ───────────────────────────────────────────────────


class Ctx:
    """What the Gate borrows from the nix-pins CLI (repo, output, evaluation)."""

    def __init__(self, repo, prog, run, flake_eval, flake_attr, colors, *, busy, step, log=print):
        self.repo = Path(repo)
        self.prog = prog
        self.run = run
        self.flake_eval = flake_eval
        self.flake_attr = flake_attr
        self.c = colors  # dict: red/green/yellow/cyan/dim/bold → fn
        self.busy = busy  # busy(kind, label, total=None): progress line while something slow runs
        self.step = step  # step(kind, label): the same, and the label stays, with the time it took
        self.log = log
        self._gate = None

    def gate(self):
        if self._gate is None:
            g = self.flake_eval(self.flake_attr("nix-pins", "gate"))
            if g is None:
                raise GateError(L("this flake does not configure the nixpkgs Gate (mkNixPins nixpkgsGate)",
                                  "この flake には nixpkgs Gate の設定がありません（mkNixPins の nixpkgsGate）"))
            self._gate = g
        return self._gate

    def path(self, key):
        return self.repo / self.gate()["layout"][key]


def owned_paths(gate):
    if not gate:
        return []
    lay = gate["layout"]
    return [lay["pins"], lay["record"], "flake.lock"]


def http_get(url, *, data=None):
    req = urllib.request.Request(url, headers={"User-Agent": "nix-pins"})
    last = None
    for attempt in range(3):
        try:
            with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT) as r:
                return r.read(), r.geturl()
        except urllib.error.HTTPError as ex:
            if ex.code not in (429, 500, 502, 503, 504):
                raise GateError(f"GET {url}: HTTP {ex.code}") from ex
            last = ex
        except (urllib.error.URLError, TimeoutError) as ex:
            last = ex
        import time

        time.sleep(2 ** attempt)
    raise GateError(f"GET {url}: {last}")


# ── channel history (releases.nixos.org) ─────────────────────────────────────


def channel_prefix(channel, ver):
    """S3 key prefix of one release series of a channel."""
    if channel == "nixos-unstable":
        return f"nixos/unstable/nixos-{ver}"
    if channel == "nixpkgs-unstable":
        return f"nixpkgs/nixpkgs-{ver}"
    m = re.fullmatch(r"nixos-(\d+\.\d+)", channel)
    if m:
        return f"nixos/{m[1]}/nixos-{ver}"
    raise GateError(L(f"unsupported channel {channel!r} (nixos-unstable, nixpkgs-unstable, nixos-YY.MM)",
                      f"対応していないチャネルです: {channel!r}（使える値: nixos-unstable, nixpkgs-unstable, nixos-YY.MM）"))


def channel_head(channel):
    """Current release of a channel: channels.nixos.org/<c>/git-revision
    redirects into the release directory, whose name is the release."""
    body, final = http_get(f"{CHANNELS}{channel}/git-revision")
    release = final.rstrip("/").split("/")[-2]
    rev = body.decode().strip()
    if not re.fullmatch(r"[0-9a-f]{40}", rev):
        raise GateError(L(f"{channel}: unexpected git-revision {rev!r}", f"{channel}: git-revision が想定外の値です: {rev!r}"))
    series_of(release)
    return release, rev


def list_series(channel, ver):
    """Every release of one series with its publish time: the S3 object that
    carries the release's redirect has the release name as key and its upload
    time as LastModified."""
    prefix = channel_prefix(channel, ver)
    ns = {"s3": "http://s3.amazonaws.com/doc/2006-03-01/"}
    out, marker = [], ""
    while True:
        q = urllib.parse.urlencode({"prefix": prefix, "delimiter": "/", "marker": marker})
        body, _ = http_get(f"{S3_BUCKET}?{q}")
        root = ET.fromstring(body)
        keys = root.findall("s3:Contents", ns)
        for c in keys:
            key = c.findtext("s3:Key", namespaces=ns)
            name = key.rsplit("/", 1)[-1]
            m = RELEASE_RX.match(name)
            if not m:
                continue
            ts = c.findtext("s3:LastModified", namespaces=ns)
            out.append({
                "release": name,
                "key": key,
                "short": m["short"],
                "published": datetime.datetime.fromisoformat(ts.replace("Z", "+00:00")),
            })
        truncated = root.findtext("s3:IsTruncated", namespaces=ns) == "true"
        if not truncated:
            break
        nxt = root.findtext("s3:NextMarker", namespaces=ns)
        if not nxt:
            all_keys = [c.findtext("s3:Key", namespaces=ns) for c in keys]
            all_keys += [p.findtext("s3:Prefix", namespaces=ns) for p in root.findall("s3:CommonPrefixes", ns)]
            nxt = max(k for k in all_keys if k)
        marker = nxt
    return out


def release_rev(rel):
    body, _ = http_get(f"{RELEASES}{rel['key']}/git-revision")
    rev = body.decode().strip()
    if not re.fullmatch(r"[0-9a-f]{40}", rev) or not rev.startswith(rel["short"]):
        raise GateError(L(f"{rel['release']}: git-revision {rev!r} does not match the release name",
                          f"{rel['release']}: git-revision の {rev!r} がリリース名と一致しません"))
    return rev


def verify_provenance(ctx, channel, rev):
    """`rev` must be on the official channel branch. Fails closed: no answer
    from GitHub means no adoption."""
    path = f"repos/NixOS/nixpkgs/compare/{channel}...{rev}?per_page=1"
    if shutil.which("gh"):
        p = ctx.run(["gh", "api", path, "--jq", ".status"], check=False,
                    waiting=("connecting", L(f"Checking that {rev[:12]} is on {channel}",
                                             f"{rev[:12]} が {channel} にあるかを確かめています")))
        if p.returncode != 0:
            raise GateError(L(f"cannot verify that {rev[:12]} is on {channel}: {p.stderr.strip()[-500:]}",
                              f"{rev[:12]} が {channel} にあるかを確かめられません: {p.stderr.strip()[-500:]}"))
        got = p.stdout.strip()
    else:
        body, _ = http_get(GITHUB_API + path)
        got = json.loads(body).get("status")
    if got not in ("behind", "identical"):
        raise GateError(L(f"{rev} is not on the official {channel} branch (compare: {got!r}) — refusing it",
                          f"{rev} は公式の {channel} ブランチにありません（compare: {got!r}）。採用しません"))


def history_since(ctx, channel, since):
    """Releases of the channel reaching back to at least `since`, across the
    series boundary (27.05 → 26.11) when needed."""
    with ctx.busy("searching", L(f"Looking up {channel} releases", f"{channel} のリリースを調べています")):
        return _history_since(channel, since)


def _history_since(channel, since):
    head_release, head_rev = channel_head(channel)
    _, ver = series_of(head_release)
    releases = list_series(channel, ver)
    for _ in range(3):
        if releases and min(r["published"] for r in releases) <= since:
            break
        ver = previous_series(ver)
        releases += list_series(channel, ver)
    return releases, {"release": head_release, "rev": head_rev}


def find_candidate(ctx, channel, as_of, cooldown):
    """(candidate, head, cutoff) for the dashboard: the newest release past the
    cooldown, whether or not it would pass the scan."""
    cutoff = cutoff_for(as_of, cooldown)
    releases, head = history_since(ctx, channel, cutoff)
    cand = choose_candidate(releases, cutoff)
    if cand is None:
        raise GateError(L(f"{channel}: no release published before {cutoff.isoformat()}",
                          f"{channel}: {cutoff.isoformat()} より前に公開されたリリースがありません"))
    return cand, head, cutoff


# ── flake / nix helpers ──────────────────────────────────────────────────────


def locked_input(repo, name):
    lock = json.loads((repo / "flake.lock").read_text())
    nodes = lock["nodes"]
    key = nodes["root"]["inputs"].get(name)
    if not isinstance(key, str):
        raise GateError(L(f"flake.lock: root input {name!r} is missing or follows another input",
                          f"flake.lock: ルートの input {name!r} がないか、別の input に従っています"))
    return nodes[key]["locked"]


def prefetch(ctx, rev):
    p = ctx.run(["nix", "flake", "prefetch", "--json", f"github:NixOS/nixpkgs/{rev}"], check=False,
                waiting=("installing", L(f"Fetching nixpkgs {rev[:12]}", f"nixpkgs {rev[:12]} を取得しています")))
    if p.returncode != 0:
        raise GateError(L(f"nix flake prefetch github:NixOS/nixpkgs/{rev} failed:\n{p.stderr.strip()[-1500:]}",
                          f"nix flake prefetch github:NixOS/nixpkgs/{rev} に失敗しました:\n{p.stderr.strip()[-1500:]}"))
    return json.loads(p.stdout)["hash"]


def target_drv(ctx, target, override=None):
    cmd = ["nix", "eval", "--raw", f".#{target}.drvPath"]
    if override:
        cmd += ["--override-input", override[0], f"github:NixOS/nixpkgs/{override[1]}"]
    p = ctx.run(cmd, check=False, waiting=("reading", L(f"Evaluating {target}", f"{target} を評価しています")))
    if p.returncode != 0:
        raise EvalError(L(f"evaluating {target}{' with ' + override[0] + '@' + override[1][:12] if override else ''} failed:\n",
                          f"{target} を{override[0] + '@' + override[1][:12] + ' で' if override else ''}評価できませんでした:\n")
                        + p.stderr.strip()[-2500:])
    return p.stdout.strip()


def closure(ctx, drvs):
    p = ctx.run(["nix-store", "--query", "--requisites", *drvs],
                waiting=("reading", L("Listing the closure", "クロージャを調べています")))
    return sorted({line for line in p.stdout.split() if line.endswith(".drv")})


def referrers_in(ctx, drv, closure_set):
    p = ctx.run(["nix-store", "--query", "--referrers", drv])
    return sorted(r for r in p.stdout.split() if r in closure_set)


# ── NVD snapshot + vulnix ────────────────────────────────────────────────────


def cache_root():
    base = os.environ.get("XDG_CACHE_HOME") or os.path.expanduser("~/.cache")
    return Path(base) / "nix-pins" / "nvd"


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def nvd_feed_names(as_of):
    return [str(y) for y in range(as_of.year - NVD_YEARS_BACK, as_of.year + 1)] + ["modified"]


def fetch_snapshot(ctx, as_of):
    """Download the NVD 2.0 feeds once into a content-addressed snapshot dir.
    Returns {"id", "files": {feed: sha256}, "dir"}."""
    tmp = cache_root() / f".incoming-{os.getpid()}"
    shutil.rmtree(tmp, ignore_errors=True)
    (tmp / "feeds").mkdir(parents=True)
    files = {}

    def get(name):
        fn = f"nvdcve-2.0-{name}.json.gz"
        body, _ = http_get(NVD_MIRROR + fn)
        (tmp / "feeds" / fn).write_bytes(body)
        line.advance()
        return name, hashlib.sha256(body).hexdigest()

    feeds = nvd_feed_names(as_of)
    ctx.log(ctx.c["dim"](L(f"   fetching NVD feeds ({', '.join(feeds)}) …",
                           f"   NVD のフィードを取得します（{', '.join(feeds)}）…")))
    with ctx.busy("installing", L("Downloading NVD feeds", "NVD のフィードを取得しています"), total=len(feeds)) as line, \
            concurrent.futures.ThreadPoolExecutor(max_workers=4) as pool:
        for name, digest in pool.map(get, feeds):
            files[name] = digest
    digest = hashlib.sha256(json.dumps(files, sort_keys=True).encode()).hexdigest()[:16]
    sid = f"{datetime.datetime.now(datetime.timezone.utc).date().isoformat()}-{digest}"
    dest = cache_root() / sid
    meta = {"id": sid, "files": files, "source": NVD_MIRROR}
    (tmp / "snapshot.json").write_text(json.dumps(meta, indent=2, sort_keys=True) + "\n")
    if dest.exists():
        shutil.rmtree(tmp)
    else:
        tmp.rename(dest)
    return dict(meta, dir=str(dest))


def load_snapshot(sid):
    d = cache_root() / sid
    meta_path = d / "snapshot.json"
    if not meta_path.exists():
        raise GateError(L(f"NVD snapshot {sid} is not in {cache_root()} — it cannot be reproduced here",
                          f"NVD のスナップショット {sid} が {cache_root()} にないため、ここでは再現できません"))
    meta = json.loads(meta_path.read_text())
    for name, want in meta["files"].items():
        got = sha256_file(d / "feeds" / f"nvdcve-2.0-{name}.json.gz")
        if got != want:
            raise GateError(L(f"NVD snapshot {sid}: {name} sha256 {got} ≠ recorded {want}",
                              f"NVD のスナップショット {sid}: {name} の sha256 {got} が記録の {want} と一致しません"))
    return dict(meta, dir=str(d))


def load_advisories(snapshot):
    """What vulnix does not report, from the same snapshot: {"scores": {cve:
    CVSS v4 base score, for CVEs without a v3 one}, "kev": {cve, …}} (KEV = CISA
    Known Exploited Vulnerabilities, `cisaExploitAdd` in the feeds)."""
    scores, kev = {}, set()
    # "modified" sorts after the years, so its newer records win
    for name in sorted(snapshot["files"]):
        with gzip.open(Path(snapshot["dir"]) / "feeds" / f"nvdcve-2.0-{name}.json.gz") as f:
            items = json.load(f)["vulnerabilities"]
        for item in items:
            cve = item["cve"]
            cid, metrics = cve["id"], cve.get("metrics") or {}
            scores.pop(cid, None)
            kev.discard(cid)
            if cve.get("cisaExploitAdd"):
                kev.add(cid)
            if not (metrics.get("cvssMetricV31") or metrics.get("cvssMetricV30")):
                v4 = [m["cvssData"]["baseScore"] for m in metrics.get("cvssMetricV40") or []]
                if v4:
                    scores[cid] = float(max(v4))
    return {"scores": scores, "kev": kev}


class _QuietHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *a):
        pass


class SnapshotMirror:
    """Serve a snapshot's feeds on 127.0.0.1 so vulnix reads exactly them
    (vulnix fetches over HTTP; there is no offline-file mode)."""

    def __init__(self, snapshot):
        self.snapshot = snapshot

    def __enter__(self):
        handler = functools.partial(_QuietHandler, directory=str(Path(self.snapshot["dir"]) / "feeds"))
        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        return f"http://127.0.0.1:{self.httpd.server_address[1]}/"

    def __exit__(self, *exc):
        self.httpd.shutdown()
        self.httpd.server_close()


def vulnix_version(ctx):
    p = ctx.run(["vulnix", "--version"], check=False)
    if p.returncode != 0:
        raise GateError(L("vulnix is not on PATH (the nix-pins package wraps it in)",
                          "vulnix が PATH にありません（nix-pins のパッケージには同梱されています）"))
    return p.stdout.strip()


def vulnix_scan(ctx, snapshot, mirror, roots):
    """vulnix over the derivation closure of `roots` (target .drv paths; vulnix
    walks the requisites itself). Its database lives inside the snapshot dir,
    built only from the snapshot's feeds.

    Not `-f FILE`: for a plain-text list vulnix 1.12 appends the paths after it
    has already populated its store, so they are silently never scanned."""
    env_cmd = ["env", "NO_PROXY=127.0.0.1", "no_proxy=127.0.0.1"]
    p = ctx.run(env_cmd + ["vulnix", "--json", "--requisites", "--mirror", mirror,
                           "--cache-dir", str(Path(snapshot["dir"]) / "vulnix-db"),
                           *roots], check=False)
    if p.returncode not in (0, 1, 2):
        raise GateError(L(f"vulnix failed ({p.returncode}):\n{p.stderr.strip()[-2000:]}",
                          f"vulnix が失敗しました（{p.returncode}）:\n{p.stderr.strip()[-2000:]}"))
    return json.loads(p.stdout or "[]")


# ── data files ───────────────────────────────────────────────────────────────


def read_json(path, empty):
    if not path.exists():
        return empty
    data = json.loads(path.read_text())
    if data.get("schema") != SCHEMA:
        raise GateError(L(f"{path.name}: schema {data.get('schema')!r}, expected {SCHEMA}",
                          f"{path.name}: schema が {data.get('schema')!r} です（必要な値は {SCHEMA}）"))
    return data


def write_json(path, data):
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False, sort_keys=False) + "\n")


def read_pins(ctx):
    return read_json(ctx.path("pins"), {"schema": SCHEMA, "pins": []})


def read_record(ctx):
    return read_json(ctx.path("record"), {"schema": SCHEMA, "inputs": {}})


def sort_pins(pins):
    return sorted(pins, key=lambda p: (p["input"], p["attr"]))


def put_pin(data, pin):
    data["pins"] = sort_pins([p for p in data["pins"]
                              if not (p["input"] == pin["input"] and p["attr"] == pin["attr"])] + [pin])


class Undo:
    """Snapshot files before a multi-file write; restore all on failure."""

    def __init__(self, paths):
        self.saved = {p: (p.read_bytes() if p.exists() else None) for p in paths}

    def restore(self):
        for p, body in self.saved.items():
            if body is None:
                p.unlink(missing_ok=True)
                # it may have been staged so the flake could see it
                subprocess.run(["git", "rm", "--cached", "-q", "--ignore-unmatch", "--", str(p)],
                               cwd=p.parent, capture_output=True)
            else:
                p.write_bytes(body)


def stage(ctx, path):
    ctx.run(["git", "add", "--", str(path)], check=False)


# ── commands ─────────────────────────────────────────────────────────────────


def today_utc():
    return datetime.datetime.now(datetime.timezone.utc).date()


def parse_as_of(s):
    if not s:
        return today_utc()
    try:
        return datetime.date.fromisoformat(s)
    except ValueError as ex:
        raise GateError(L(f"--as-of {s!r}: expected YYYY-MM-DD", f"--as-of {s!r}: YYYY-MM-DD の形で指定してください")) from ex


def iso(dt):
    return None if dt is None else dt.astimezone(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def policy_input(gate, name):
    inputs = gate["policy"].get("inputs") or {}
    if name not in inputs:
        raise GateError(L(f"input {name!r} is not gated (policy.inputs: {', '.join(sorted(inputs)) or 'none'})",
                          f"input {name!r} は Gate の対象ではありません（policy.inputs: {', '.join(sorted(inputs)) or 'なし'}）"))
    inp = inputs[name]
    for field in ("channel", "platform", "targets"):
        if not inp.get(field):
            raise GateError(L(f"policy.inputs.{name}.{field} is required", f"policy.inputs.{name}.{field} は必須です"))
    return inp


def denylist_for(gate, platform):
    out = []
    for rule in gate["policy"].get("denylist") or []:
        for field in ("attr", "versions", "reason"):
            if not rule.get(field):
                raise GateError(L(f"policy.denylist: every rule needs `{field}` ({rule!r})",
                                  f"policy.denylist: どのルールにも `{field}` が必要です（{rule!r}）"))
        if platform in (rule.get("platforms") or [platform]):
            out.append(rule)
    return out


def eval_targets(ctx, inp, override=None):
    drvs = []
    for t in inp["targets"]:
        with ctx.step("reading", L(f"eval {t} @ {override[1][:12] if override else 'locked'}",
                                   f"評価 {t} @ {override[1][:12] if override else 'lock の版'}")):
            drvs.append(target_drv(ctx, t, override))
    return drvs


def short_rows(rows):
    return [f"{r['pname']} {r['version'] or '?'} {r['cve']}" + (f" cvss={r['cvss']}" if r.get("cvss") is not None else "")
            + (" exploited" if r.get("exploited") else "")
            for r in rows]


def scan_closure(ctx, inp, snap, override=None):
    """Evaluate the targets (at the lock, or with `override`) and scan their
    derivation closure → {"scan", "closure"}."""
    drvs = eval_targets(ctx, inp, override)
    cl = closure(ctx, drvs)
    with ctx.step("testing", L(f"vulnix: {len(cl)} derivations", f"vulnix: {len(cl)} 個の derivation")), SnapshotMirror(snap) as mirror:
        scan = vulnix_scan(ctx, snap, mirror, drvs)
    if len(cl) > 1000 and not scan:
        # thousands of derivations and not one CPE match means the scan did not
        # run, not that the closure is clean — never pass that off as "safe"
        raise GateError(L("vulnix reported nothing for a full closure — the scan is not trustworthy",
                          "クロージャ全体に対して vulnix が何も報告しませんでした。この検査結果は信用できません"))
    return {"scan": scan, "closure": cl}


def judge(ctx, gate, inp, base, new):
    """Candidate scan against the baseline scan → (diff, denylist hits)."""
    policy = gate["policy"]
    diff = diff_findings(base["scan"], new["scan"], float(policy.get("minCvss", 7.0)),
                         policy.get("ignore") or [], ctx.as_of, base["advisories"])
    deny = denylist_hits([store_name(d) for d in new["closure"]], denylist_for(gate, inp["platform"]))
    return diff, deny


def offenders(diff, deny, new_cl):
    """drv path → suggested attr, for everything that blocks."""
    out = {}
    for row in diff["blocking"]:
        if row.get("derivation"):
            out[row["derivation"]] = re.sub(r"-unwrapped$", "", row["pname"])
    by_name = {}
    for d in new_cl:
        by_name.setdefault(store_name(d), []).append(d)
    for hit in deny:
        for d in by_name.get(hit["name"], []):
            out[d] = hit["attr"]
    return out


def classify_offenders(ctx, gate, offs, new_cl):
    aggregators = DEFAULT_AGGREGATORS + list(gate["policy"].get("aggregators") or [])
    cl = set(new_cl)
    leaves, libs = {}, {}
    for drv, attr in sorted(offs.items()):
        refs = referrers_in(ctx, drv, cl)
        (leaves if is_leaf(drv, refs, aggregators) else libs)[drv] = attr
    return leaves, libs


def report_diff(ctx, diff, deny):
    c = ctx.c
    for h in deny:
        ctx.log(c["red"](f"   ✗ denylist: {h['name']} — {h['reason']}"))
    for r in diff["blocking"]:
        ctx.log(c["red"](L(f"   ✗ new {r['cve']} (cvss {r['cvss']}{', known exploited' if r.get('exploited') else ''}) in {r['pname']} {r['version']}",
                           f"   ✗ 新しい {r['cve']}（cvss {r['cvss']}{'、悪用を確認済み' if r.get('exploited') else ''}）: {r['pname']} {r['version']}")))
    if diff["ignored"]:
        ctx.log(c["dim"](L(f"   · {len(diff['ignored'])} new finding(s) ignored by policy",
                           f"   · 新しい検出のうち {len(diff['ignored'])} 件は、ポリシーにより無視します")))
    if diff["below"] or diff["unscored"]:
        ctx.log(c["dim"](L(f"   · new below threshold: {len(diff['below'])}, unscored: {len(diff['unscored'])}"
                         " (reported in the record, not blocking)",
                           f"   · しきい値未満の新しい検出: {len(diff['below'])} 件、スコアなし: {len(diff['unscored'])} 件（記録には残しますが、採用は妨げません）")))
    ctx.log(c["dim"](L(f"   · carried over (already in the adopted closure): {diff['carried']};"
                     f" fixed at or above the threshold: {diff['fixed']}",
                       f"   · 引き継ぎ（採用中のクロージャにもあるもの）: {diff['carried']} 件、しきい値以上で直ったもの: {diff['fixed']} 件")))


def adopt(ctx, name, rev, nar_hash):
    p = ctx.run(["nix", "flake", "lock", "--override-input", name, f"github:NixOS/nixpkgs/{rev}"], check=False,
                waiting=("installing", L(f"Locking {name}", f"{name} を lock しています")))
    if p.returncode != 0:
        raise GateError(L(f"nix flake lock --override-input {name} failed:\n{p.stderr.strip()[-1500:]}",
                          f"nix flake lock --override-input {name} に失敗しました:\n{p.stderr.strip()[-1500:]}"))
    got = locked_input(ctx.repo, name)
    if got.get("rev") != rev or got.get("narHash") != nar_hash:
        raise GateError(L(f"flake.lock {name}: locked {got.get('rev')} / {got.get('narHash')},"
                        f" expected {rev} / {nar_hash}",
                          f"flake.lock の {name}: lock されたのは {got.get('rev')} / {got.get('narHash')} で、期待した {rev} / {nar_hash} と違います"))


GATE_HOLD = "gate:"  # reason prefix of Holds the Gate wrote (and may drop again)


def is_gate_hold(pin, name):
    return pin["input"] == name and pin["mode"] == "hold" and str(pin.get("reason", "")).startswith(GATE_HOLD)


def write_pins(ctx, pins):
    """Put `pins` in the working tree, where the flake evaluation reads them. A
    new file has to be staged for that; a tracked one is left alone in the index."""
    path = ctx.path("pins")
    if not pins["pins"] and not path.exists():
        return
    write_json(path, pins)
    if ctx.run(["git", "ls-files", "--error-unmatch", "--", str(path)], check=False).returncode != 0:
        stage(ctx, path)


def try_release(ctx, gate, inp, name, rel, base, auto_hold):
    """Judge one release. Returns {"ok", "why", "shown", "diff", "sizes", "holds",
    "pins"}: `why` goes into the Record, always in English; `shown` is its Japanese.
    leaves the pins file as it found it."""
    c = ctx.c
    rev = rel.get("rev") or release_rev(rel)
    rel["rev"] = rev
    ctx.log(L(f"   try {rel['release']}  published {iso(rel['published']) or '(head)'}",
              f"   試行 {rel['release']}  公開 {iso(rel['published']) or '（head）'}"))
    verify_provenance(ctx, inp["channel"], rev)

    original = read_pins(ctx)
    previous = {p["attr"]: p for p in original["pins"] if is_gate_hold(p, name)}
    pins = {"schema": SCHEMA, "pins": [p for p in original["pins"] if not is_gate_hold(p, name)]}
    undo = Undo([ctx.path("pins")])
    try:
        if previous:
            ctx.log(c["dim"](L(f"   without the Gate's Holds first: {', '.join(sorted(previous))}",
                               f"   まず Gate の Hold なしで試します: {', '.join(sorted(previous))}")))
            write_pins(ctx, pins)
        holds = []
        for attempt in range(2):
            try:
                new = scan_closure(ctx, inp, base["snap"], (name, rev))
            except EvalError as ex:
                ctx.log(c["yellow"](f"   ✗ {ex}"))
                return {"ok": False, "why": "does not evaluate" + (" with the Holds" if holds else ""),
                        "shown": ("Hold を当てると" if holds else "") + "評価できません", "error": not holds}
            diff, deny = judge(ctx, gate, inp, base, new)
            report_diff(ctx, diff, deny)
            offs = offenders(diff, deny, new["closure"])
            if not offs and not diff["blocking"]:
                return {"ok": True, "diff": diff, "holds": holds, "pins": pins,
                        "sizes": (len(base["closure"]), len(new["closure"]))}
            what = ", ".join([h["name"] for h in deny] + [f"{r['pname']} {r['cve']}" for r in diff["blocking"]][:5])
            if attempt:
                ctx.log(c["red"](L("   ✗ still blocked with the Holds applied", "   ✗ Hold を当てても採用できません")))
                return {"ok": False, "why": f"blocked despite Holds: {what}",
                        "shown": f"Hold を当てても採用できません: {what}"}
            leaves, libs = classify_offenders(ctx, gate, offs, new["closure"])
            for drv in libs:
                ctx.log(c["red"](L(f"   ✗ {store_name(drv)} is a library (other packages in the closure depend on it)",
                                   f"   ✗ {store_name(drv)} はライブラリです（クロージャ内のほかのパッケージが依存しています）")))
            if libs or not leaves:
                return {"ok": False, "why": f"blocked: {what}", "shown": f"採用できません: {what}"}
            holds = sorted(set(leaves.values()))
            if not auto_hold:
                ctx.log(c["yellow"](L(f"   ℹ only leaf packages block: proposed Hold: {', '.join(holds)}",
                                      f"   ℹ 妨げているのは末端のパッケージだけです。Hold の案: {', '.join(holds)}")))
                ctx.log(L(f"     accept with: {ctx.prog} nixpkgs update {name} --accept-holds",
                          f"     この案で進めるには: {ctx.prog} nixpkgs update {name} --accept-holds"))
                return {"ok": False, "why": f"Hold proposed ({', '.join(holds)}): {what}",
                        "shown": f"Hold の案あり（{', '.join(holds)}）: {what}"}
            for attr in holds:
                # an attr that was already held keeps its older revision: the
                # adopted one is where it was found vulnerable
                old = previous.get(attr)
                put_pin(pins, old or {
                    "input": name, "attr": attr, "mode": "hold", "rev": base["rev"], "narHash": base["narHash"],
                    "since": ctx.as_of.isoformat(), "reason": f"{GATE_HOLD} blocked in {rel['release']}"})
            write_pins(ctx, pins)
            ctx.log(c["yellow"](L(f"   ℹ only leaf packages block: holding {', '.join(holds)}, re-scanning …",
                                  f"   ℹ 妨げているのは末端のパッケージだけです。{', '.join(holds)} を Hold にして検査し直します …")))
    finally:
        undo.restore()


def search(releases, attempt, skipped):
    """First release (in the given order) that `attempt` accepts → (release,
    verdict) or None. Rejected ones are appended to `skipped`."""
    for rel in releases:
        verdict = attempt(rel)
        if verdict["ok"]:
            return rel, verdict
        skipped.append({"release": rel["release"], "why": verdict["why"],
                        "shown": verdict.get("shown", verdict["why"]), "error": bool(verdict.get("error"))})
    return None


def parse_iso(s):
    return None if s is None else datetime.datetime.fromisoformat(s.replace("Z", "+00:00"))


def adopted_state(locked, prev):
    """What the Gate last vouched for: (rev, narHash, published floor, drifted).

    A lock that moved outside the Gate is not a baseline — whatever came in with
    it would count as "carried" and pass — so the Record is used instead."""
    if not prev:
        return locked["rev"], locked["narHash"], None, False
    # an old Fast path record may lack the publish time; its as-of date bounds it
    floor = parse_iso(prev.get("publishedAt")) or cutoff_for(datetime.date.fromisoformat(prev["asOf"]), 0)
    return prev["rev"], prev["narHash"], floor, prev["rev"] != locked["rev"]


def update_one(ctx, name, args, box):
    """Returns "current" | "adopted" | "restored" | "blocked" (+ writes when not
    dry-run)."""
    c = ctx.c
    gate = ctx.gate()
    policy = gate["policy"]
    inp = policy_input(gate, name)
    cooldown = int(policy.get("cooldownDays", 7))
    urgent_days = policy.get("urgentCooldownDays")
    limit = int(policy.get("maxCandidates", 5))
    auto_hold = bool(args.accept_holds or policy.get("autoHold"))
    locked = locked_input(ctx.repo, name)
    prev = read_record(ctx)["inputs"].get(name)
    base_rev, base_nar, floor, drifted = adopted_state(locked, prev)

    ctx.log(c["bold"](L(f"→ {name} ({inp['channel']}, cooldown {cooldown}d, as-of {ctx.as_of.isoformat()})",
                        f"→ {name}（{inp['channel']}、待機 {cooldown} 日、基準日 {ctx.as_of.isoformat()}）")))
    cutoff = cutoff_for(ctx.as_of, cooldown)
    releases, head = history_since(ctx, inp["channel"], min(floor, cutoff) if floor else cutoff)
    if args.fast_path:
        known = next((r for r in releases if r["release"] == head["release"]), None)
        # The S3 listing can trail channels.nixos.org by a moment; the fast path
        # means "the head", so trust the redirect.
        ordinary = [dict(known or {"release": head["release"], "published": None}, rev=head["rev"])]
        if head["rev"] == base_rev:
            ordinary = []
    else:
        ordinary = candidates_between(releases, floor, cutoff, limit)
        if floor is None and not ordinary:
            raise GateError(L(f"{inp['channel']}: no release published before {cutoff.isoformat()}",
                              f"{inp['channel']}: {cutoff.isoformat()} より前に公開されたリリースがありません"))
    urgent = []
    if urgent_days is not None and not args.fast_path:
        urgent = candidates_between(releases, max(floor, cutoff) if floor else cutoff,
                                    cutoff_for(ctx.as_of, int(urgent_days)), limit)
    ctx.log(L(f"   head      {head['release']}", f"   head    {head['release']}"))
    ctx.log(L(f"   adopted   {prev['release'] if prev else base_rev[:12] + ' (no record yet)'}",
              f"   採用中  {prev['release'] if prev else base_rev[:12] + '（まだ記録なし）'}"))
    ctx.log(L(f"   cutoff    {iso(cutoff)}: {len(ordinary)} newer release(s) past the cooldown",
              f"   締切    {iso(cutoff)}: 待機期間を過ぎた新しいリリースは {len(ordinary)} 件")
            + (L(f", {len(urgent)} more for urgent fixes", f"、緊急の修正用にさらに {len(urgent)} 件") if urgent_days is not None and not args.fast_path else "")
            + (c["yellow"](L(f"  FAST PATH: {args.fast_path}", f"  Fast path（待機なし）: {args.fast_path}")) if args.fast_path else ""))
    if drifted:
        ctx.log(c["yellow"](L(f"   ⚠ the lock ({locked['rev'][:12]}) was moved outside the Gate;"
                            f" comparing against the Record ({base_rev[:12]})",
                              f"   ⚠ lock（{locked['rev'][:12]}）が Gate の外で変更されています。記録（{base_rev[:12]}）と比べます")))

    if not prev and ordinary:
        rel = ordinary[0]
        rel["rev"] = rel.get("rev") or release_rev(rel)
        if rel["rev"] == locked["rev"]:
            verify_provenance(ctx, inp["channel"], rel["rev"])
            entry = record_entry(ctx, inp, rel, locked["narHash"], cooldown, cutoff, args, locked["rev"])
            entry["scan"] = {"skipped": "candidate equals the locked revision (first record)"}
            if args.dry_run:
                ctx.log(c["cyan"](L("   (dry run) would record the locked revision as gate-adopted",
                                    "   （dry run）lock 中のリビジョンを、Gate で採用したものとして記録します")))
            else:
                save_record(ctx, name, entry)
                ctx.log(c["green"](L("   ✓ recorded (lock unchanged)", "   ✓ 記録しました（lock は変わりません）")))
            return "adopted"

    if not ordinary and not urgent:
        if drifted:
            return restore_lock(ctx, name, prev, args)
        ctx.log(c["green"](L("   ✓ nothing newer to consider", "   ✓ 検討する新しいリリースはありません")))
        return "current"

    if box.get("snap") is None:
        box["snap"] = (load_snapshot(args.nvd_snapshot) if args.nvd_snapshot
                       else fetch_snapshot(ctx, ctx.as_of))
        box["scanner"] = vulnix_version(ctx)
        with ctx.busy("reading", L("Reading the advisories", "脆弱性の情報を読んでいます")):
            box["advisories"] = load_advisories(box["snap"])
    snap = box["snap"]
    ctx.log(c["dim"](L("   baseline (adopted revision)", "   比較のもと（採用中のリビジョン）")))
    base = scan_closure(ctx, inp, snap, (name, base_rev) if drifted else None)
    base.update(rev=base_rev, narHash=base_nar, snap=snap, advisories=box["advisories"])

    def attempt(rel):
        return try_release(ctx, gate, inp, name, rel, base, auto_hold)

    skipped, fixes = [], []
    chosen = search(ordinary, attempt, skipped)

    # Known-exploited CVEs left after the ordinary choice: is there a younger
    # release without them?
    standing = chosen[1]["diff"] if chosen else judge(ctx, gate, inp, base, base)[0]
    exploited = set(standing["exploited"])
    if exploited and urgent:
        ctx.log(c["yellow"](L(f"   ⚠ known exploited: {', '.join(f'{p} {v}' for p, v in sorted(exploited))}"
                            f" — looking for a fix past {urgent_days}d",
                              f"   ⚠ 悪用を確認済み: {', '.join(f'{p} {v}' for p, v in sorted(exploited))}。公開から {urgent_days} 日を過ぎたリリースから修正を探します")))

        def attempt_urgent(rel):
            verdict = attempt(rel)
            if verdict["ok"] and not exploited - set(verdict["diff"]["exploited"]):
                return {"ok": False, "why": "does not fix a known-exploited CVE",
                        "shown": "悪用を確認済みの CVE が直っていません"}
            return verdict

        found = search(urgent, attempt_urgent, skipped)
        if found:
            chosen = found
            fixes = [f"{p} {v}" for p, v in sorted(exploited - set(found[1]["diff"]["exploited"]))]
            ctx.log(c["yellow"](L(f"   ℹ urgent fix, cooldown shortened to {urgent_days}d: {', '.join(fixes)}",
                                  f"   ℹ 緊急の修正のため、待機期間を {urgent_days} 日に縮めました: {', '.join(fixes)}")))
        else:
            ctx.log(c["yellow"](L("   ℹ no younger release both fixes it and passes",
                                  "   ℹ これを直していて検査も通る、より新しいリリースはありません")))

    if not chosen:
        rejected = skipped[: len(ordinary)]
        for s in rejected:
            ctx.log(c["red"](f"   ✗ {s['release']}: {L(s['why'], s['shown'])}"))
        if drifted:
            restore_lock(ctx, name, prev, args)
        if not rejected:
            return "restored" if drifted else "current"
        if all(s["error"] for s in rejected):
            raise GateError(L("no candidate evaluates", "評価できる候補がありません"))
        ctx.log(c["red"](L(f"   ✗ {name}: every candidate refused — stay on the adopted revision, wait for a fix,"
                         " or add a policy ignore with a reason",
                           f"   ✗ {name}: どの候補も採用できませんでした。採用中のリビジョンのまま修正を待つか、理由を付けてポリシーの ignore に加えてください")))
        return "blocked"

    rel, verdict = chosen
    rev = rel["rev"]
    diff = verdict["diff"]
    nar_hash = prefetch(ctx, rev)
    used_days = int(urgent_days) if fixes else cooldown
    entry = record_entry(ctx, inp, rel, nar_hash, used_days, cutoff_for(ctx.as_of, used_days), args, base_rev)
    entry["holdsAdded"] = verdict["holds"]
    entry["urgentFixes"] = fixes
    entry["skipped"] = [{"release": s["release"], "why": s["why"]} for s in skipped]
    entry["scan"] = {
        "scanner": box["scanner"],
        "nvdSnapshot": {k: snap[k] for k in ("id", "files", "source")},
        "targets": inp["targets"],
        "minCvss": float(policy.get("minCvss", 7.0)),
        "closureSize": {"locked": verdict["sizes"][0], "candidate": verdict["sizes"][1]},
        "carried": diff["carried"],
        "fixed": diff["fixed"],
        "knownExploited": [f"{p} {v}" for p, v in diff["exploited"]],
        "newBelowThreshold": short_rows(diff["below"]),
        "newUnscored": short_rows(diff["unscored"]),
        "newIgnored": short_rows(diff["ignored"]),
    }
    held = L(f", holding {', '.join(verdict['holds'])}", f"（Hold: {', '.join(verdict['holds'])}）") if verdict["holds"] else ""
    if args.dry_run:
        ctx.log(c["cyan"](L(f"   (dry run) would lock {name} to {rel['release']}{held}",
                            f"   （dry run）{name} を {rel['release']} で lock します{held}")))
        return "adopted"
    undo = Undo([ctx.path("pins"), ctx.path("record"), ctx.repo / "flake.lock"])
    try:
        if verdict["pins"] != read_pins(ctx):
            write_pins(ctx, verdict["pins"])
            stage(ctx, ctx.path("pins"))
        adopt(ctx, name, rev, nar_hash)
        save_record(ctx, name, entry)
    except BaseException:
        undo.restore()
        raise
    ctx.log(c["green"](f"   ✓ {name} → {rel['release']}{held}"))
    return "adopted"


def record_entry(ctx, inp, rel, nar_hash, cooldown, cutoff, args, previous_rev):
    return {
        "channel": inp["channel"],
        "release": rel["release"],
        "rev": rel["rev"],
        "narHash": nar_hash,
        "publishedAt": iso(rel["published"]),
        "asOf": ctx.as_of.isoformat(),
        "cooldownDays": cooldown,
        "cutoff": iso(cutoff),
        "fastPath": args.fast_path or None,
        "previousRev": previous_rev,
        "holdsAdded": [],
    }


def save_record(ctx, name, entry):
    record = read_record(ctx)
    record["inputs"][name] = entry
    write_json(ctx.path("record"), record)
    stage(ctx, ctx.path("record"))


def restore_lock(ctx, name, prev, args):
    """Nothing newer passed and the lock is not what the Gate adopted: put the
    recorded revision back."""
    if args.dry_run:
        ctx.log(ctx.c["cyan"](L(f"   (dry run) would move the lock back to {prev['release']}",
                                f"   （dry run）lock を {prev['release']} に戻します")))
        return "restored"
    undo = Undo([ctx.repo / "flake.lock"])
    try:
        adopt(ctx, name, prev["rev"], prev["narHash"])
    except BaseException:
        undo.restore()
        raise
    ctx.log(ctx.c["green"](L(f"   ✓ lock moved back to the adopted {prev['release']}",
                             f"   ✓ lock を採用中の {prev['release']} に戻しました")))
    return "restored"


RESULT_JA = {"current": "最新", "adopted": "採用", "restored": "lock を復元", "blocked": "採用できず", "error": "エラー"}


def cmd_update(ctx, args):
    gate = ctx.gate()
    names = args.inputs or sorted(gate["policy"].get("inputs") or {})
    box = {}
    results = {}
    for n in names:
        # One input that cannot be decided (e.g. its targets do not evaluate)
        # must not hide the verdict on the others: record it and go on.
        try:
            results[n] = update_one(ctx, n, args, box)
        except GateError as ex:
            ctx.log(ctx.c["red"](L(f"   ✗ {n}: cannot decide — {ex}", f"   ✗ {n}: 判断できません。{ex}")))
            results[n] = "error"
    if box.get("snap"):
        ctx.log(ctx.c["dim"](L(f"NVD snapshot {box['snap']['id']} (reuse: --nvd-snapshot {box['snap']['id']} --as-of {ctx.as_of.isoformat()})",
                               f"NVD のスナップショット {box['snap']['id']}（再利用: --nvd-snapshot {box['snap']['id']} --as-of {ctx.as_of.isoformat()}）")))
    summary = ", ".join(f"{n}: {L(r, RESULT_JA[r])}" for n, r in results.items())
    ctx.log(ctx.c["bold"](L(f"result — {summary}", f"結果: {summary}")))
    if "error" in results.values():
        return 2
    return 1 if "blocked" in results.values() else 0


def verify_input(ctx, name):
    inp = policy_input(ctx.gate(), name)
    eval_targets(ctx, inp)


def set_pin(ctx, args, mode, rev, nar_hash, reason):
    policy_input(ctx.gate(), args.input)
    pins_path = ctx.path("pins")
    undo = Undo([pins_path])
    try:
        pins = read_pins(ctx)
        put_pin(pins, {"input": args.input, "attr": args.attr, "mode": mode, "rev": rev,
                       "narHash": nar_hash, "since": today_utc().isoformat(), "reason": reason})
        write_json(pins_path, pins)
        stage(ctx, pins_path)
        verify_input(ctx, args.input)
    except BaseException:
        undo.restore()
        raise
    ctx.log(ctx.c["green"](f"✓ {args.attr} ({args.input}): {mode} @ {rev[:12]}"))
    return 0


def cmd_hold(ctx, args):
    if args.rev:
        rev, nar = args.rev, prefetch(ctx, args.rev)
    else:
        locked = locked_input(ctx.repo, args.input)
        rev, nar = locked["rev"], locked["narHash"]
    return set_pin(ctx, args, "hold", rev, nar, args.reason)


def cmd_latest(ctx, args):
    inp = policy_input(ctx.gate(), args.input)
    _, rev = channel_head(inp["channel"])
    ctx.log(ctx.c["yellow"](L(f"⚠ {args.attr}: follows the {inp['channel']} head — no cooldown, no scan"
                            " (your call; the reason is recorded)",
                              f"⚠ {args.attr}: {inp['channel']} の head に従います。待機期間も検査もありません（ご自身の判断によるもので、理由を記録します）")))
    return set_pin(ctx, args, "latest", rev, prefetch(ctx, rev), args.reason)


def cmd_bump_latest(ctx, args):
    gate = ctx.gate()
    pins = read_pins(ctx)
    pins_path = ctx.path("pins")
    undo = Undo([pins_path])
    heads, touched = {}, set()
    try:
        for pin in pins["pins"]:
            if pin["mode"] != "latest" or (args.attrs and pin["attr"] not in args.attrs):
                continue
            ch = policy_input(gate, pin["input"])["channel"]
            if ch not in heads:
                _, rev = channel_head(ch)
                heads[ch] = (rev, prefetch(ctx, rev))
            rev, nar = heads[ch]
            if pin["rev"] == rev:
                continue
            ctx.log(f"→ {pin['attr']} ({pin['input']}): {pin['rev'][:12]} → {rev[:12]}")
            pin.update(rev=rev, narHash=nar, since=today_utc().isoformat())
            touched.add(pin["input"])
        if not touched:
            ctx.log(ctx.c["green"](L("✓ every Latest Pin is on its channel head", "✓ Latest Pin はすべてチャネルの head です")))
            return 0
        if args.dry_run:
            undo.restore()
            return 0
        write_json(pins_path, pins)
        stage(ctx, pins_path)
        for name in sorted(touched):
            verify_input(ctx, name)
    except BaseException:
        undo.restore()
        raise
    ctx.log(ctx.c["green"](L("✓ Latest Pins bumped", "✓ Latest Pin を進めました")))
    return 0


def cmd_release(ctx, args):
    pins_path = ctx.path("pins")
    pins = read_pins(ctx)
    keep = [p for p in pins["pins"] if not (p["input"] == args.input and p["attr"] == args.attr)]
    if len(keep) == len(pins["pins"]):
        raise GateError(L(f"no pin for {args.attr} on {args.input}", f"{args.input} に {args.attr} のピンはありません"))
    undo = Undo([pins_path])
    try:
        pins["pins"] = keep
        write_json(pins_path, pins)
        stage(ctx, pins_path)
        verify_input(ctx, args.input)
    except BaseException:
        undo.restore()
        raise
    ctx.log(ctx.c["green"](L(f"✓ {args.attr} ({args.input}) follows the gated input again",
                             f"✓ {args.attr}（{args.input}）は、ふたたび Gate を通した input に従います")))
    return 0


def status(ctx, as_of=None, network=True):
    """Dashboard rows for `check` / `nixpkgs status`. Returns (lines, failing, data)."""
    c = ctx.c
    gate = ctx.gate()
    policy = gate["policy"]
    as_of = as_of or today_utc()
    cooldown = int(policy.get("cooldownDays", 7))
    record = read_record(ctx)
    lines, failing, data = [], False, {"inputs": {}, "pins": gate["pins"]}
    heads = {}
    lines.append(c["bold"](L(f"nixpkgs Gate (cooldown {cooldown}d, minCvss {policy.get('minCvss', 7.0)}, as-of {as_of})",
                             f"nixpkgs Gate（待機 {cooldown} 日、minCvss {policy.get('minCvss', 7.0)}、基準日 {as_of}）")))
    for name in sorted(policy.get("inputs") or {}):
        inp = policy_input(gate, name)
        locked = locked_input(ctx.repo, name)
        rec = record["inputs"].get(name)
        row = {"locked": locked["rev"], "recorded": rec.get("rev") if rec else None}
        age = (as_of - datetime.datetime.fromtimestamp(locked["lastModified"], datetime.timezone.utc).date()).days
        head = L(f"  {name:<16} {locked['rev'][:12]} (commit {age}d old)",
                 f"  {name:<16} {locked['rev'][:12]}（コミットは {age} 日前）")
        if not rec:
            failing = True
            lines.append(head + c["red"](L("  NO RECORD — not adopted through the Gate", "  記録なし（Gate を通して採用していません）"))
                         + f" → {ctx.prog} nixpkgs update {name}")
        elif rec["rev"] != locked["rev"]:
            failing = True
            lines.append(head + c["red"](L(f"  LOCK ≠ RECORD ({rec['rev'][:12]}) — moved outside the Gate (nix flake update?)",
                                           f"  lock と記録（{rec['rev'][:12]}）が不一致。Gate の外で変更されています（nix flake update？）"))
                         + f" → {ctx.prog} nixpkgs update {name}")
        else:
            lines.append(head + c["green"](L(f"  gated: {rec['release']}", f"  Gate 通過: {rec['release']}")) + c["dim"](L(f" (as-of {rec['asOf']}", f"（基準日 {rec['asOf']}")
                         + (L(", fast path: ", "、Fast path: ") + rec["fastPath"] if rec.get("fastPath") else "")
                         + L(")", "）")))
        if network:
            try:
                cand, hd, _ = find_candidate(ctx, inp["channel"], as_of, cooldown)
                heads[name] = hd
                row["candidate"] = cand["release"]
                lines.append(c["dim"](L(f"    candidate past cooldown: {cand['release']} (published {iso(cand['published'])});"
                                      f" head: {hd['release']}",
                                        f"    待機期間を過ぎた候補: {cand['release']}（公開 {iso(cand['published'])}）、head: {hd['release']}")))
                if rec and rec["release"] != cand["release"] and (not rec.get("publishedAt") or iso(cand["published"]) > rec["publishedAt"]):
                    failing = True
                    lines.append(c["yellow"](L(f"    ⚠ newer candidate past cooldown: {cand['release']}",
                                               f"    ⚠ 待機期間を過ぎた新しい候補: {cand['release']}"))
                                 + f" → {ctx.prog} nixpkgs update {name}")
            except GateError as ex:
                lines.append(c["yellow"](L(f"    ⚠ channel history unavailable: {ex}", f"    ⚠ チャネルの履歴を取得できません: {ex}")))
        data["inputs"][name] = row
    for pin in gate["pins"]:
        mark = c["yellow"]("latest") if pin["mode"] == "latest" else c["cyan"]("hold  ")
        line = f"  {mark} {pin['attr']:<20} {pin['input']:<16} {pin['rev'][:12]} " + L(
            f"since {pin.get('since', '?')} — ", f"{pin.get('since', '?')} から: ") + pin.get("reason", "")
        hd = heads.get(pin["input"])
        if pin["mode"] == "latest" and hd and hd["rev"] != pin["rev"]:
            failing = True
            line += c["yellow"](L(f"  (head moved → {ctx.prog} nixpkgs bump-latest {pin['attr']})",
                                  f"  （head が進みました → {ctx.prog} nixpkgs bump-latest {pin['attr']}）"))
        lines.append(line)
    return lines, failing, data


def cmd_status(ctx, args):
    lines, failing, _ = status(ctx, ctx.as_of)
    for line in lines:
        ctx.log(line)
    return 1 if failing else 0


def add_parsers(sub, common, dirty):
    p = sub.add_parser("nixpkgs", parents=[common],
                       help=L("nixpkgs Gate: cooldown + vulnerability-gated input updates, Holds, Latest Pins",
                              "nixpkgs Gate: 待機期間と脆弱性検査を通す input の更新、Hold、Latest Pin"))
    ns = p.add_subparsers(dest="gate_cmd")

    s = ns.add_parser("status", parents=[common], help=L("locked vs recorded vs candidate, and the pins",
                                                         "lock・記録・候補の比較と、ピンの一覧"))
    s.add_argument("--as-of", metavar="DATE")

    u = ns.add_parser("update", parents=[common, dirty],
                      help=L("adopt the newest release past the cooldown that passes the scan",
                             "待機期間を過ぎ、検査を通る最新のリリースを採用する"))
    u.add_argument("inputs", nargs="*", metavar="INPUT", help=L("gated inputs (default: all)",
                                                                "Gate の対象の input（既定: すべて）"))
    u.add_argument("--as-of", metavar="DATE", help=L("decide as of this UTC date (reproduce a past decision)",
                                                     "この UTC の日付を基準に判断する（過去の判断の再現用）"))
    u.add_argument("--fast-path", metavar="REASON",
                   help=L("take the channel head, skipping the cooldown (still scanned; reason recorded)",
                          "待機せずチャネルの head を採用する（検査は行い、理由を記録します）"))
    u.add_argument("--accept-holds", action="store_true",
                   help=L("when only leaf packages block, write the Holds and adopt (policy autoHold = true: always)",
                          "妨げが末端のパッケージだけなら、Hold を書いて採用する（ポリシーの autoHold = true なら常に）"))
    u.add_argument("--nvd-snapshot", metavar="ID", help=L("reuse a cached NVD snapshot instead of fetching",
                                                          "NVD のフィードを取得せず、保存済みのスナップショットを使う"))
    u.add_argument("--dry-run", action="store_true", help=L("decide and scan, write nothing", "判断と検査だけを行い、何も書き込まない"))

    h = ns.add_parser("hold", parents=[common, dirty], help=L("keep one top-level attr at an older revision",
                                                              "最上位の属性を 1 つ、古いリビジョンのままにする"))
    h.add_argument("input")
    h.add_argument("attr")
    h.add_argument("--reason", required=True)
    h.add_argument("--rev", help=L("nixpkgs revision (default: the input's locked revision)",
                                   "nixpkgs のリビジョン（既定: input の lock 中のリビジョン）"))

    lt = ns.add_parser("latest", parents=[common, dirty],
                       help=L("opt one top-level attr in to the channel head (no cooldown, no scan)",
                              "最上位の属性を 1 つ、チャネルの head に従わせる（待機も検査もなし）"))
    lt.add_argument("input")
    lt.add_argument("attr")
    lt.add_argument("--reason", required=True)

    b = ns.add_parser("bump-latest", parents=[common, dirty], help=L("move Latest Pins to the channel head",
                                                                     "Latest Pin をチャネルの head に進める"))
    b.add_argument("attrs", nargs="*")
    b.add_argument("--dry-run", action="store_true")

    r = ns.add_parser("release", parents=[common, dirty], help=L("drop a Hold / Latest Pin",
                                                                 "Hold または Latest Pin を外す"))
    r.add_argument("input")
    r.add_argument("attr")
    return p


WRITES = {"update", "hold", "latest", "bump-latest", "release"}


def dispatch(ctx, args, require_clean):
    cmd = args.gate_cmd or "status"
    ctx.as_of = parse_as_of(getattr(args, "as_of", None))
    if cmd in WRITES and not getattr(args, "dry_run", False) and not require_clean(args):
        return 2
    return {
        "status": cmd_status,
        "update": cmd_update,
        "hold": cmd_hold,
        "latest": cmd_latest,
        "bump-latest": cmd_bump_latest,
        "release": cmd_release,
    }[cmd](ctx, args)
