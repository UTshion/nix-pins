"""nixpkgs Gate — gated, reproducible updates of the flake's nixpkgs inputs.

Why: `nix flake update` adopts whatever the channel head is. flake.lock makes
that choice reproducible, but nothing vets it. The Gate makes the choice itself
a deterministic function of data that is either in the repo or recorded there:

    decision = f(policy, channel history, as-of date, NVD snapshot, pins)

  1. Cooldown — adopt the newest channel release published at least
     `cooldownDays` before the as-of date (releases.nixos.org history; entries
     older than the cutoff never change, so the same as-of date always picks
     the same revision). `--fast-path REASON` takes the channel head instead,
     and the reason is recorded.
  2. Denylist — policy rules (attr + versions). The flake applies them as an
     overlay that turns a match into an evaluation error; the Gate also checks
     the candidate's whole derivation closure by name, which catches copies the
     overlay cannot see (stdenv bootstrap stages).
  3. Vulnerability diff — vulnix over the old and the new closure against the
     *same* pinned NVD snapshot; only findings that are new (by pname + CVE) and
     at or above `minCvss` block. Unscored and below-threshold ones are reported.
  4. When the new revision fails: if every offender is a leaf (nothing in the
     closure but environment aggregators depends on it), a Hold is proposed —
     keep just that attr at the current revision — and `--accept-holds` writes
     it, re-scans, and adopts. If any offender is a library, the update is
     refused for that input as a whole.

Pins (nixpkgs-pins.json) — one top-level attr taken from one exact nixpkgs rev:
  hold    stay on an older revision (written by the Gate or `nixpkgs hold`)
  latest  explicitly opted in to the channel head, skipping cooldown and scan,
          at the user's own judgement (`nixpkgs latest`, bumped by `bump-latest`)

Every adoption writes nixpkgs-record.json: the revision, its publish time, the
as-of date and cooldown, the scanner version, the NVD snapshot id and per-file
sha256, and the findings. `check` compares flake.lock against it, so a lock
moved outside the Gate (`nix flake update`) shows up as work to do.

The pure decision logic (candidate choice, finding diff, denylist match, leaf
classification) has no I/O and is covered by tests/test_nixpkgs_gate.py.
"""

import concurrent.futures
import datetime
import functools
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

SCHEMA = 1
S3_BUCKET = "https://nix-releases.s3.amazonaws.com/"
RELEASES = "https://releases.nixos.org/"
CHANNELS = "https://channels.nixos.org/"
NVD_MIRROR = "https://nvd.nist.gov/feeds/json/cve/2.0/"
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
        raise GateError(f"unrecognised channel release name {release!r}")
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


def choose_candidate(releases, cutoff, fast_path=False):
    """Newest release with published ≤ cutoff (or newest of all on the fast
    path). `releases`: [{release, published (aware datetime), short}].
    Ties on the timestamp break on the release name, so the result is total."""
    pool = releases if fast_path else [r for r in releases if r["published"] <= cutoff]
    if not pool:
        return None
    return max(pool, key=lambda r: (r["published"], r["release"]))


def finding_keys(scan):
    """vulnix JSON → {(pname, cve): {"version", "cvss"}}. A package that appears
    in several derivations keeps the highest score / the last version seen in
    sorted order, so the map is deterministic."""
    out = {}
    for item in sorted(scan, key=lambda i: (i.get("pname") or "", i.get("version") or "", i.get("derivation") or "")):
        pname = item.get("pname") or parse_drv_name(item.get("name", ""))[0]
        scores = item.get("cvssv3_basescore") or {}
        for cve in item.get("affected_by") or []:
            prev = out.get((pname, cve))
            score = scores.get(cve)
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


def diff_findings(old_scan, new_scan, min_cvss, ignore, as_of):
    """Classify the new closure's findings against the old one.

    blocking  new (pname, CVE) with CVSS ≥ min_cvss, not ignored
    unscored  new, no CVSS score (reported, never blocking: vulnix matches
              CPEs heuristically and these are mostly noise)
    below     new, scored under the threshold
    ignored   new, matched by an active ignore rule
    carried   present before and after (the update does not make it worse)
    """
    old = finding_keys(old_scan)
    new = finding_keys(new_scan)
    res = {"blocking": [], "unscored": [], "below": [], "ignored": [], "carried": 0}
    for (pname, cve), info in sorted(new.items()):
        if (pname, cve) in old:
            res["carried"] += 1
            continue
        row = {"pname": pname, "version": info["version"], "cve": cve, "cvss": info["cvss"],
               "derivation": info["derivation"]}
        rule = is_ignored(pname, cve, ignore, as_of)
        if rule:
            res["ignored"].append(dict(row, reason=rule.get("reason")))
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

    def __init__(self, repo, prog, run, flake_eval, flake_attr, colors, *, busy, log=print):
        self.repo = Path(repo)
        self.prog = prog
        self.run = run
        self.flake_eval = flake_eval
        self.flake_attr = flake_attr
        self.c = colors  # dict: red/green/yellow/cyan/dim/bold → fn
        self.busy = busy  # busy(kind, label, total=None): progress line while something slow runs
        self.log = log
        self._gate = None

    def gate(self):
        if self._gate is None:
            g = self.flake_eval(self.flake_attr("nix-pins", "gate"))
            if g is None:
                raise GateError("this flake does not configure the nixpkgs Gate (mkNixPins nixpkgsGate)")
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
    raise GateError(f"unsupported channel {channel!r} (nixos-unstable, nixpkgs-unstable, nixos-YY.MM)")


def channel_head(channel):
    """Current release of a channel: channels.nixos.org/<c>/git-revision
    redirects into the release directory, whose name is the release."""
    body, final = http_get(f"{CHANNELS}{channel}/git-revision")
    release = final.rstrip("/").split("/")[-2]
    rev = body.decode().strip()
    if not re.fullmatch(r"[0-9a-f]{40}", rev):
        raise GateError(f"{channel}: unexpected git-revision {rev!r}")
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
        raise GateError(f"{rel['release']}: git-revision {rev!r} does not match the release name")
    return rev


def find_candidate(ctx, channel, as_of, cooldown, fast_path):
    """(candidate, head_release, cutoff). Lists the head's series, and the one
    before it when the head series has nothing old enough yet."""
    with ctx.busy("searching", f"Looking up {channel} releases"):
        return _find_candidate(channel, as_of, cooldown, fast_path)


def _find_candidate(channel, as_of, cooldown, fast_path):
    head_release, head_rev = channel_head(channel)
    _, ver = series_of(head_release)
    cutoff = cutoff_for(as_of, cooldown)
    releases = list_series(channel, ver)
    cand = choose_candidate(releases, cutoff, fast_path)
    if cand is None:
        cand = choose_candidate(list_series(channel, previous_series(ver)), cutoff, fast_path)
    if cand is None:
        raise GateError(f"{channel}: no release published before {cutoff.isoformat()}")
    if fast_path and cand["release"] != head_release:
        # The S3 listing can trail channels.nixos.org by a moment; the fast path
        # means "the head", so trust the redirect.
        cand = {"release": head_release, "short": head_rev[:12], "key": None, "published": None,
                "rev": head_rev}
    return cand, {"release": head_release, "rev": head_rev}, cutoff


# ── flake / nix helpers ──────────────────────────────────────────────────────


def locked_input(repo, name):
    lock = json.loads((repo / "flake.lock").read_text())
    nodes = lock["nodes"]
    key = nodes["root"]["inputs"].get(name)
    if not isinstance(key, str):
        raise GateError(f"flake.lock: root input {name!r} is missing or follows another input")
    return nodes[key]["locked"]


def prefetch(ctx, rev):
    p = ctx.run(["nix", "flake", "prefetch", "--json", f"github:NixOS/nixpkgs/{rev}"], check=False,
                waiting=("installing", f"Fetching nixpkgs {rev[:12]}"))
    if p.returncode != 0:
        raise GateError(f"nix flake prefetch github:NixOS/nixpkgs/{rev} failed:\n{p.stderr.strip()[-1500:]}")
    return json.loads(p.stdout)["hash"]


def target_drv(ctx, target, override=None):
    cmd = ["nix", "eval", "--raw", f".#{target}.drvPath"]
    if override:
        cmd += ["--override-input", override[0], f"github:NixOS/nixpkgs/{override[1]}"]
    p = ctx.run(cmd, check=False, waiting=("reading", f"Evaluating {target}"))
    if p.returncode != 0:
        raise GateError(f"evaluating {target}{' with ' + override[0] + '@' + override[1][:12] if override else ''} failed:\n"
                        + p.stderr.strip()[-2500:])
    return p.stdout.strip()


def closure(ctx, drvs):
    p = ctx.run(["nix-store", "--query", "--requisites", *drvs],
                waiting=("reading", "Listing the closure"))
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
    ctx.log(ctx.c["dim"](f"   fetching NVD feeds ({', '.join(feeds)}) …"))
    with ctx.busy("installing", "Downloading NVD feeds", total=len(feeds)) as line, \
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
        raise GateError(f"NVD snapshot {sid} is not in {cache_root()} — it cannot be reproduced here")
    meta = json.loads(meta_path.read_text())
    for name, want in meta["files"].items():
        got = sha256_file(d / "feeds" / f"nvdcve-2.0-{name}.json.gz")
        if got != want:
            raise GateError(f"NVD snapshot {sid}: {name} sha256 {got} ≠ recorded {want}")
    return dict(meta, dir=str(d))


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
        raise GateError("vulnix is not on PATH (the nix-pins package wraps it in)")
    return p.stdout.strip()


def vulnix_scan(ctx, snapshot, mirror, roots, which):
    """vulnix over the derivation closure of `roots` (target .drv paths; vulnix
    walks the requisites itself). Its database lives inside the snapshot dir,
    built only from the snapshot's feeds.

    Not `-f FILE`: for a plain-text list vulnix 1.12 appends the paths after it
    has already populated its store, so they are silently never scanned."""
    env_cmd = ["env", "NO_PROXY=127.0.0.1", "no_proxy=127.0.0.1"]
    p = ctx.run(env_cmd + ["vulnix", "--json", "--requisites", "--mirror", mirror,
                           "--cache-dir", str(Path(snapshot["dir"]) / "vulnix-db"),
                           *roots], check=False, waiting=("testing", f"Scanning the {which} closure"))
    if p.returncode not in (0, 1, 2):
        raise GateError(f"vulnix failed ({p.returncode}):\n{p.stderr.strip()[-2000:]}")
    return json.loads(p.stdout or "[]")


# ── data files ───────────────────────────────────────────────────────────────


def read_json(path, empty):
    if not path.exists():
        return empty
    data = json.loads(path.read_text())
    if data.get("schema") != SCHEMA:
        raise GateError(f"{path.name}: schema {data.get('schema')!r}, expected {SCHEMA}")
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
        raise GateError(f"--as-of {s!r}: expected YYYY-MM-DD") from ex


def iso(dt):
    return None if dt is None else dt.astimezone(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def policy_input(gate, name):
    inputs = gate["policy"].get("inputs") or {}
    if name not in inputs:
        raise GateError(f"input {name!r} is not gated (policy.inputs: {', '.join(sorted(inputs)) or 'none'})")
    inp = inputs[name]
    for field in ("channel", "platform", "targets"):
        if not inp.get(field):
            raise GateError(f"policy.inputs.{name}.{field} is required")
    return inp


def denylist_for(gate, platform):
    out = []
    for rule in gate["policy"].get("denylist") or []:
        for field in ("attr", "versions", "reason"):
            if not rule.get(field):
                raise GateError(f"policy.denylist: every rule needs `{field}` ({rule!r})")
        if platform in (rule.get("platforms") or [platform]):
            out.append(rule)
    return out


def eval_targets(ctx, inp, override=None):
    drvs = []
    for t in inp["targets"]:
        ctx.log(ctx.c["dim"](f"   eval {t}" + (f" @ {override[1][:12]}" if override else " @ locked")))
        drvs.append(target_drv(ctx, t, override))
    return drvs


def short_rows(rows):
    return [f"{r['pname']} {r['version'] or '?'} {r['cve']}" + (f" cvss={r['cvss']}" if r.get("cvss") is not None else "")
            for r in rows]


def scan_pair(ctx, gate, inp, name, rev, snapshot):
    """Old (locked) vs new (rev) closures → diff + denylist hits + new closure."""
    old_drvs = eval_targets(ctx, inp)
    new_drvs = eval_targets(ctx, inp, (name, rev))
    old_cl = closure(ctx, old_drvs)
    new_cl = closure(ctx, new_drvs)
    ctx.log(ctx.c["dim"](f"   closure: {len(old_cl)} → {len(new_cl)} derivations"))
    with SnapshotMirror(snapshot) as mirror:
        ctx.log(ctx.c["dim"]("   vulnix: locked closure …"))
        old_scan = vulnix_scan(ctx, snapshot, mirror, old_drvs, "locked")
        ctx.log(ctx.c["dim"]("   vulnix: candidate closure …"))
        new_scan = vulnix_scan(ctx, snapshot, mirror, new_drvs, "candidate")
    ctx.log(ctx.c["dim"](f"   vulnix findings (packages): locked {len(old_scan)}, candidate {len(new_scan)}"))
    if len(old_cl) > 1000 and not old_scan:
        # thousands of derivations and not one CPE match means the scan did not
        # run, not that the closure is clean — never pass that off as "safe"
        raise GateError("vulnix reported nothing for the locked closure — the scan is not trustworthy")
    policy = gate["policy"]
    diff = diff_findings(old_scan, new_scan, float(policy.get("minCvss", 7.0)),
                         policy.get("ignore") or [], ctx.as_of)
    deny = denylist_hits([store_name(d) for d in new_cl], denylist_for(gate, inp["platform"]))
    return diff, deny, new_cl, (len(old_cl), len(new_cl))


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
        ctx.log(c["red"](f"   ✗ new {r['cve']} (cvss {r['cvss']}) in {r['pname']} {r['version']}"))
    if diff["ignored"]:
        ctx.log(c["dim"](f"   · {len(diff['ignored'])} new finding(s) ignored by policy"))
    if diff["below"] or diff["unscored"]:
        ctx.log(c["dim"](f"   · new below threshold: {len(diff['below'])}, unscored: {len(diff['unscored'])}"
                         " (reported in the record, not blocking)"))
    ctx.log(c["dim"](f"   · carried over (already in the locked closure): {diff['carried']}"))


def adopt(ctx, name, rev, nar_hash):
    p = ctx.run(["nix", "flake", "lock", "--override-input", name, f"github:NixOS/nixpkgs/{rev}"], check=False,
                waiting=("installing", f"Locking {name}"))
    if p.returncode != 0:
        raise GateError(f"nix flake lock --override-input {name} failed:\n{p.stderr.strip()[-1500:]}")
    got = locked_input(ctx.repo, name)
    if got.get("rev") != rev or got.get("narHash") != nar_hash:
        raise GateError(f"flake.lock {name}: locked {got.get('rev')} / {got.get('narHash')},"
                        f" expected {rev} / {nar_hash}")


def update_one(ctx, name, args, snapshot_box):
    """Returns "current" | "adopted" | "blocked" (+ writes when not dry-run)."""
    c = ctx.c
    gate = ctx.gate()
    policy = gate["policy"]
    inp = policy_input(gate, name)
    cooldown = int(policy.get("cooldownDays", 7))
    locked = locked_input(ctx.repo, name)
    record = read_record(ctx)
    prev = record["inputs"].get(name)

    ctx.log(c["bold"](f"→ {name} ({inp['channel']}, cooldown {cooldown}d, as-of {ctx.as_of.isoformat()})"))
    cand, head, cutoff = find_candidate(ctx, inp["channel"], ctx.as_of, cooldown, bool(args.fast_path))
    rev = cand.get("rev") or release_rev(cand)
    ctx.log(f"   head      {head['release']}")
    ctx.log(f"   candidate {cand['release']}  published {iso(cand['published']) or '(head)'}"
            f"  cutoff {iso(cutoff)}" + (c["yellow"](f"  FAST PATH: {args.fast_path}") if args.fast_path else ""))
    ctx.log(f"   locked    {locked['rev'][:12]}")

    if rev == locked["rev"] and prev and prev.get("rev") == rev:
        ctx.log(c["green"]("   ✓ already on the candidate"))
        return "current"
    if prev and prev.get("publishedAt") and cand["published"] and iso(cand["published"]) < prev["publishedAt"]:
        ctx.log(c["yellow"]("   ℹ the candidate is older than the recorded revision (rollback)"))

    nar_hash = prefetch(ctx, rev)
    entry = {
        "channel": inp["channel"],
        "release": cand["release"],
        "rev": rev,
        "narHash": nar_hash,
        "publishedAt": iso(cand["published"]),
        "asOf": ctx.as_of.isoformat(),
        "cooldownDays": cooldown,
        "cutoff": iso(cutoff),
        "fastPath": args.fast_path or None,
        "previousRev": locked["rev"],
        "holdsAdded": [],
    }

    if rev == locked["rev"]:
        entry["scan"] = {"skipped": "candidate equals the locked revision (first record)"}
        if args.dry_run:
            ctx.log(c["cyan"]("   (dry run) would record the locked revision as gate-adopted"))
            return "adopted"
        record["inputs"][name] = entry
        write_json(ctx.path("record"), record)
        stage(ctx, ctx.path("record"))
        ctx.log(c["green"]("   ✓ recorded (lock unchanged)"))
        return "adopted"

    if snapshot_box.get("snap") is None:
        snapshot_box["snap"] = (load_snapshot(args.nvd_snapshot) if args.nvd_snapshot
                                else fetch_snapshot(ctx, ctx.as_of))
        snapshot_box["scanner"] = vulnix_version(ctx)
    snap = snapshot_box["snap"]

    diff, deny, new_cl, sizes = scan_pair(ctx, gate, inp, name, rev, snap)
    report_diff(ctx, diff, deny)
    offs = offenders(diff, deny, new_cl)

    undo = Undo([ctx.path("pins"), ctx.path("record"), ctx.repo / "flake.lock"])
    try:
        if offs:
            leaves, libs = classify_offenders(ctx, gate, offs, new_cl)
            for drv, attr in libs.items():
                ctx.log(c["red"](f"   ✗ {store_name(drv)} is a library (other packages in the closure depend on it)"))
            if libs:
                ctx.log(c["red"](f"   ✗ {name}: update refused — a held library would mix revisions in its"
                                 " dependants. Wait for a fix, add a policy ignore with a reason, or"
                                 " use --fast-path once a fixed revision is out"))
                return "blocked"
            holds = sorted(set(leaves.values()))
            ctx.log(c["yellow"](f"   ℹ only leaf packages block: proposed Hold at {locked['rev'][:12]}: {', '.join(holds)}"))
            if not args.accept_holds or args.dry_run:
                ctx.log(f"     accept with: {ctx.prog} nixpkgs update {name} --accept-holds"
                        + (f" --as-of {ctx.as_of.isoformat()}" if args.as_of else ""))
                return "blocked"
            pins = read_pins(ctx)
            for attr in holds:
                put_pin(pins, {"input": name, "attr": attr, "mode": "hold", "rev": locked["rev"],
                               "narHash": locked["narHash"], "since": ctx.as_of.isoformat(),
                               "reason": f"gate: blocked in {cand['release']}"})
            write_json(ctx.path("pins"), pins)
            stage(ctx, ctx.path("pins"))
            ctx.log(c["dim"]("   re-scanning with the Holds applied …"))
            diff2, deny2, new_cl, sizes = scan_pair(ctx, gate, inp, name, rev, snap)
            if offenders(diff2, deny2, new_cl):
                report_diff(ctx, diff2, deny2)
                ctx.log(c["red"]("   ✗ still blocked with the Holds applied — reverting"))
                undo.restore()
                return "blocked"
            diff, deny = diff2, deny2
            entry["holdsAdded"] = holds

        entry["scan"] = {
            "scanner": snapshot_box["scanner"],
            "nvdSnapshot": {k: snap[k] for k in ("id", "files", "source")},
            "targets": inp["targets"],
            "minCvss": float(policy.get("minCvss", 7.0)),
            "closureSize": {"locked": sizes[0], "candidate": sizes[1]},
            "carried": diff["carried"],
            "newBelowThreshold": short_rows(diff["below"]),
            "newUnscored": short_rows(diff["unscored"]),
            "newIgnored": short_rows(diff["ignored"]),
        }
        if args.dry_run:
            ctx.log(c["cyan"](f"   (dry run) would lock {name} to {rev[:12]}"))
            return "adopted"
        adopt(ctx, name, rev, nar_hash)
        record = read_record(ctx)
        record["inputs"][name] = entry
        write_json(ctx.path("record"), record)
        stage(ctx, ctx.path("record"))
        ctx.log(c["green"](f"   ✓ {name} → {cand['release']}"))
        return "adopted"
    except BaseException:
        undo.restore()
        raise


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
            ctx.log(ctx.c["red"](f"   ✗ {n}: cannot decide — {ex}"))
            results[n] = "error"
    if box.get("snap"):
        ctx.log(ctx.c["dim"](f"NVD snapshot {box['snap']['id']} (reuse: --nvd-snapshot {box['snap']['id']} --as-of {ctx.as_of.isoformat()})"))
    summary = ", ".join(f"{n}: {r}" for n, r in results.items())
    ctx.log(ctx.c["bold"](f"result — {summary}"))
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
    ctx.log(ctx.c["yellow"](f"⚠ {args.attr}: follows the {inp['channel']} head — no cooldown, no scan"
                            " (your call; the reason is recorded)"))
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
            ctx.log(ctx.c["green"]("✓ every Latest Pin is on its channel head"))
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
    ctx.log(ctx.c["green"]("✓ Latest Pins bumped"))
    return 0


def cmd_release(ctx, args):
    pins_path = ctx.path("pins")
    pins = read_pins(ctx)
    keep = [p for p in pins["pins"] if not (p["input"] == args.input and p["attr"] == args.attr)]
    if len(keep) == len(pins["pins"]):
        raise GateError(f"no pin for {args.attr} on {args.input}")
    undo = Undo([pins_path])
    try:
        pins["pins"] = keep
        write_json(pins_path, pins)
        stage(ctx, pins_path)
        verify_input(ctx, args.input)
    except BaseException:
        undo.restore()
        raise
    ctx.log(ctx.c["green"](f"✓ {args.attr} ({args.input}) follows the gated input again"))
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
    lines.append(c["bold"](f"nixpkgs Gate (cooldown {cooldown}d, minCvss {policy.get('minCvss', 7.0)}, as-of {as_of})"))
    for name in sorted(policy.get("inputs") or {}):
        inp = policy_input(gate, name)
        locked = locked_input(ctx.repo, name)
        rec = record["inputs"].get(name)
        row = {"locked": locked["rev"], "recorded": rec.get("rev") if rec else None}
        age = (as_of - datetime.datetime.fromtimestamp(locked["lastModified"], datetime.timezone.utc).date()).days
        head = f"  {name:<16} {locked['rev'][:12]} (commit {age}d old)"
        if not rec:
            failing = True
            lines.append(head + c["red"]("  NO RECORD — not adopted through the Gate")
                         + f" → {ctx.prog} nixpkgs update {name}")
        elif rec["rev"] != locked["rev"]:
            failing = True
            lines.append(head + c["red"](f"  LOCK ≠ RECORD ({rec['rev'][:12]}) — moved outside the Gate (nix flake update?)")
                         + f" → {ctx.prog} nixpkgs update {name}")
        else:
            lines.append(head + c["green"](f"  gated: {rec['release']}") + c["dim"](f" (as-of {rec['asOf']}"
                         + (f", fast path: {rec['fastPath']}" if rec.get("fastPath") else "") + ")"))
        if network:
            try:
                cand, hd, _ = find_candidate(ctx, inp["channel"], as_of, cooldown, False)
                heads[name] = hd
                row["candidate"] = cand["release"]
                lines.append(c["dim"](f"    candidate past cooldown: {cand['release']} (published {iso(cand['published'])});"
                                      f" head: {hd['release']}"))
                if rec and rec["release"] != cand["release"] and (not rec.get("publishedAt") or iso(cand["published"]) > rec["publishedAt"]):
                    failing = True
                    lines.append(c["yellow"](f"    ⚠ newer candidate past cooldown: {cand['release']}")
                                 + f" → {ctx.prog} nixpkgs update {name}")
            except GateError as ex:
                lines.append(c["yellow"](f"    ⚠ channel history unavailable: {ex}"))
        data["inputs"][name] = row
    for pin in gate["pins"]:
        mark = c["yellow"]("latest") if pin["mode"] == "latest" else c["cyan"]("hold  ")
        line = f"  {mark} {pin['attr']:<20} {pin['input']:<16} {pin['rev'][:12]} since {pin.get('since', '?')} — {pin.get('reason', '')}"
        hd = heads.get(pin["input"])
        if pin["mode"] == "latest" and hd and hd["rev"] != pin["rev"]:
            failing = True
            line += c["yellow"](f"  (head moved → {ctx.prog} nixpkgs bump-latest {pin['attr']})")
        lines.append(line)
    return lines, failing, data


def cmd_status(ctx, args):
    lines, failing, _ = status(ctx, ctx.as_of)
    for line in lines:
        ctx.log(line)
    return 1 if failing else 0


def add_parsers(sub, common, dirty):
    p = sub.add_parser("nixpkgs", parents=[common],
                       help="nixpkgs Gate: cooldown + vulnerability-gated input updates, Holds, Latest Pins")
    ns = p.add_subparsers(dest="gate_cmd")

    s = ns.add_parser("status", parents=[common], help="locked vs recorded vs candidate, and the pins")
    s.add_argument("--as-of", metavar="DATE")

    u = ns.add_parser("update", parents=[common, dirty],
                      help="adopt the newest release past the cooldown, if the scan allows it")
    u.add_argument("inputs", nargs="*", metavar="INPUT", help="gated inputs (default: all)")
    u.add_argument("--as-of", metavar="DATE", help="decide as of this UTC date (reproduce a past decision)")
    u.add_argument("--fast-path", metavar="REASON",
                   help="take the channel head, skipping the cooldown (still scanned; reason recorded)")
    u.add_argument("--accept-holds", action="store_true",
                   help="when only leaf packages block, write the proposed Holds and adopt")
    u.add_argument("--nvd-snapshot", metavar="ID", help="reuse a cached NVD snapshot instead of fetching")
    u.add_argument("--dry-run", action="store_true", help="decide and scan, write nothing")

    h = ns.add_parser("hold", parents=[common, dirty], help="keep one top-level attr at an older revision")
    h.add_argument("input")
    h.add_argument("attr")
    h.add_argument("--reason", required=True)
    h.add_argument("--rev", help="nixpkgs revision (default: the input's locked revision)")

    lt = ns.add_parser("latest", parents=[common, dirty],
                       help="opt one top-level attr in to the channel head (no cooldown, no scan)")
    lt.add_argument("input")
    lt.add_argument("attr")
    lt.add_argument("--reason", required=True)

    b = ns.add_parser("bump-latest", parents=[common, dirty], help="move Latest Pins to the channel head")
    b.add_argument("attrs", nargs="*")
    b.add_argument("--dry-run", action="store_true")

    r = ns.add_parser("release", parents=[common, dirty], help="drop a Hold / Latest Pin")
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
