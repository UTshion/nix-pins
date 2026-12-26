"""Pure decision logic of the nixpkgs Gate (no network, no nix).

Run: python3 -m unittest discover -s tests
"""

import contextlib
import datetime
import gzip
import json
import os
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import nixpkgs_gate as g  # noqa: E402

UTC = datetime.timezone.utc


def quiet(*_a, **_k):
    """In place of the CLI's progress line."""
    return contextlib.nullcontext()


def rel(name, ts):
    return {"release": name, "short": name.rsplit(".", 1)[-1],
            "published": datetime.datetime.fromisoformat(ts).replace(tzinfo=UTC)}


class ParseDrvName(unittest.TestCase):
    def test_like_nix(self):
        self.assertEqual(g.parse_drv_name("xz-5.6.1"), ("xz", "5.6.1"))
        self.assertEqual(g.parse_drv_name("firefox-unwrapped-133.0"), ("firefox-unwrapped", "133.0"))
        self.assertEqual(g.parse_drv_name("hm-session-vars.sh"), ("hm-session-vars.sh", ""))
        self.assertEqual(g.parse_drv_name("nixos-system-nixos-27.05pre1.abc"), ("nixos-system-nixos", "27.05pre1.abc"))

    def test_store_name(self):
        self.assertEqual(g.store_name("/nix/store/abc123-xz-5.6.1.drv"), "xz-5.6.1")


class Candidate(unittest.TestCase):
    RELEASES = [
        rel("nixos-27.05pre10.aaaaaaaaaaaa", "2026-12-01T10:00:00"),
        rel("nixos-27.05pre20.bbbbbbbbbbbb", "2026-12-14T23:59:59"),
        rel("nixos-27.05pre30.cccccccccccc", "2026-12-15T00:00:01"),
        rel("nixos-27.05pre40.dddddddddddd", "2026-12-20T00:00:00"),
    ]

    def test_cutoff_is_date_based(self):
        self.assertEqual(g.cutoff_for(datetime.date(2026, 12, 22), 7),
                         datetime.datetime(2026, 12, 15, tzinfo=UTC))

    def test_newest_past_cooldown(self):
        cut = g.cutoff_for(datetime.date(2026, 12, 22), 7)
        self.assertEqual(g.choose_candidate(self.RELEASES, cut)["release"], "nixos-27.05pre20.bbbbbbbbbbbb")

    def test_same_as_of_same_answer_regardless_of_newer_releases(self):
        cut = g.cutoff_for(datetime.date(2026, 12, 22), 7)
        more = self.RELEASES + [rel("nixos-27.05pre50.eeeeeeeeeeee", "2026-12-21T00:00:00")]
        self.assertEqual(g.choose_candidate(more, cut), g.choose_candidate(self.RELEASES, cut))

    def test_between_is_newest_first_and_never_goes_back(self):
        cut = datetime.datetime(2026, 12, 15, 12, tzinfo=UTC)
        floor = self.RELEASES[0]["published"]
        self.assertEqual(g.candidates_between(self.RELEASES, floor, cut, 5), [self.RELEASES[2], self.RELEASES[1]])
        self.assertEqual(g.candidates_between(self.RELEASES, floor, cut, 1), [self.RELEASES[2]])
        self.assertEqual(g.candidates_between(self.RELEASES, self.RELEASES[3]["published"], cut, 5), [])
        # nothing adopted yet: only the newest
        self.assertEqual(g.candidates_between(self.RELEASES, None, cut, 5), [self.RELEASES[2]])

    def test_none_when_all_too_young(self):
        cut = g.cutoff_for(datetime.date(2026, 12, 2), 7)
        self.assertIsNone(g.choose_candidate(self.RELEASES, cut))

    def test_series(self):
        self.assertEqual(g.series_of("nixos-27.05pre1143916.23bf3288d87f"), ("nixos", "27.05"))
        self.assertEqual(g.series_of("nixpkgs-27.05pre1.23bf3288d87f"), ("nixpkgs", "27.05"))
        self.assertEqual(g.previous_series("27.05"), "26.11")
        self.assertEqual(g.previous_series("26.11"), "26.05")
        with self.assertRaises(g.GateError):
            g.series_of("nixos-27.05pre1.23bf3288d87f/")


def vx(pname, version, cves, scores=None, drv=None):
    return {"pname": pname, "version": version, "name": f"{pname}-{version}",
            "derivation": drv or f"/nix/store/x-{pname}-{version}.drv",
            "affected_by": cves, "cvssv3_basescore": scores or {}}


class Diff(unittest.TestCase):
    AS_OF = datetime.date(2026, 12, 22)

    def test_only_new_high_blocks(self):
        old = [vx("openssl", "3.0", ["CVE-1"], {"CVE-1": 9.8})]
        new = [
            vx("openssl", "3.1", ["CVE-1", "CVE-2"], {"CVE-1": 9.8, "CVE-2": 7.5}),
            vx("curl", "8", ["CVE-3"], {"CVE-3": 5.0}),
            vx("foo", "1", ["CVE-4"]),
        ]
        d = g.diff_findings(old, new, 7.0, [], self.AS_OF)
        self.assertEqual([(r["pname"], r["cve"]) for r in d["blocking"]], [("openssl", "CVE-2")])
        self.assertEqual(d["carried"], 1)
        self.assertEqual([r["cve"] for r in d["below"]], ["CVE-3"])
        self.assertEqual([r["cve"] for r in d["unscored"]], ["CVE-4"])

    def test_ignore_respects_until_and_pname(self):
        new = [vx("curl", "8", ["CVE-9"], {"CVE-9": 9.0})]
        live = [{"cve": "CVE-9", "pname": "curl", "until": "2026-12-31", "reason": "fp"}]
        expired = [{"cve": "CVE-9", "until": "2026-12-21", "reason": "fp"}]
        other = [{"cve": "CVE-9", "pname": "wget", "reason": "fp"}]
        self.assertEqual(len(g.diff_findings([], new, 7, live, self.AS_OF)["ignored"]), 1)
        self.assertEqual(len(g.diff_findings([], new, 7, expired, self.AS_OF)["blocking"]), 1)
        self.assertEqual(len(g.diff_findings([], new, 7, other, self.AS_OF)["blocking"]), 1)

    def test_order_independent(self):
        new = [vx("a", "1", ["CVE-1"], {"CVE-1": 8}), vx("a", "2", ["CVE-1"], {"CVE-1": 9})]
        self.assertEqual(g.diff_findings([], new, 7, [], self.AS_OF),
                         g.diff_findings([], list(reversed(new)), 7, [], self.AS_OF))


class Advisories(unittest.TestCase):
    AS_OF = datetime.date(2026, 12, 22)

    def test_known_exploited_blocks_at_any_score(self):
        adv = {"scores": {}, "kev": {"CVE-1", "CVE-2", "CVE-3"}}
        old = [vx("a", "1", ["CVE-1"])]
        new = [vx("a", "2", ["CVE-1", "CVE-2"], {"CVE-2": 4.0}), vx("b", "1", ["CVE-3"])]
        ignore = [{"cve": "CVE-3", "reason": "fp"}]
        d = g.diff_findings(old, new, 7.0, ignore, self.AS_OF, adv)
        self.assertEqual([r["cve"] for r in d["blocking"]], ["CVE-2"])
        # carried ones count, ignored ones do not
        self.assertEqual(d["exploited"], [("a", "CVE-1"), ("a", "CVE-2")])

    def test_v4_score_only_fills_gaps(self):
        adv = {"scores": {"CVE-1": 9.3, "CVE-2": 9.9}, "kev": set()}
        d = g.diff_findings([], [vx("a", "1", ["CVE-1", "CVE-2"], {"CVE-2": 5.0})], 7.0, [], self.AS_OF, adv)
        self.assertEqual([r["cve"] for r in d["blocking"]], ["CVE-1"])
        self.assertEqual([r["cve"] for r in d["below"]], ["CVE-2"])

    def test_load_from_feeds_modified_wins(self):
        def cve(cid, kev=False, **metrics):
            c = {"id": cid, "metrics": {k: [{"cvssData": {"baseScore": v}}] for k, v in metrics.items()}}
            return {"cve": dict(c, cisaExploitAdd="2026-01-01") if kev else c}

        feeds = {"2026": [cve("CVE-1", cvssMetricV40=9.3), cve("CVE-2", kev=True, cvssMetricV31=5), cve("CVE-3", cvssMetricV40=8)],
                 "modified": [cve("CVE-3", cvssMetricV40=8, cvssMetricV31=6)]}
        with tempfile.TemporaryDirectory() as d:
            os.mkdir(os.path.join(d, "feeds"))
            for name, items in feeds.items():
                with gzip.open(os.path.join(d, "feeds", f"nvdcve-2.0-{name}.json.gz"), "wt") as f:
                    json.dump({"vulnerabilities": items}, f)
            got = g.load_advisories({"dir": d, "files": dict.fromkeys(feeds)})
        self.assertEqual(got, {"scores": {"CVE-1": 9.3}, "kev": {"CVE-2"}})


class Denylist(unittest.TestCase):
    RULES = [{"attr": "xz", "versions": ["5.6.0", "5.6.1"], "reason": "CVE-2024-3094"},
             {"attr": "evil", "versions": ["*"], "reason": "compromised"}]

    def test_hits(self):
        hits = g.denylist_hits(["xz-5.6.1", "xz-5.4.6", "evil-0.1", "evilness-1"], self.RULES)
        self.assertEqual([h["name"] for h in hits], ["evil-0.1", "xz-5.6.1"])


class Leaf(unittest.TestCase):
    AGG = g.DEFAULT_AGGREGATORS

    def test_app_only_in_profiles_is_leaf(self):
        self.assertTrue(g.is_leaf("/nix/store/a-firefox-unwrapped-133.drv",
                                  ["/nix/store/b-firefox-133.drv", "/nix/store/c-system-path.drv",
                                   "/nix/store/d-home-manager-path.drv"], self.AGG))

    def test_library_is_not_leaf(self):
        self.assertFalse(g.is_leaf("/nix/store/a-openssl-3.1.drv",
                                   ["/nix/store/b-curl-8.drv", "/nix/store/c-system-path.drv"], self.AGG))


class Update(unittest.TestCase):
    """update_one end to end, with only the network, nix and vulnix faked. A
    release is described by the scan its closure gives; Holds take effect by
    dropping the held package from it."""

    AS_OF = datetime.date(2026, 12, 22)
    HIGH = {"CVE-H": 9.0}

    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.repo = Path(tmp.name)
        self.log = []
        self.releases = [rel(f"nixos-27.05pre{n}.{ch * 12}", ts) for n, ch, ts in [
            (10, "a", "2026-12-01T00:00:00"), (20, "b", "2026-12-10T00:00:00"),
            (30, "c", "2026-12-14T00:00:00"), (40, "d", "2026-12-19T00:00:00")]]
        self.scans = {ch * 40: [] for ch in "abcdef"}
        self.libs, self.broken, self.official = set(), set(), True
        self.policy = {"cooldownDays": 7, "minCvss": 7.0, "autoHold": True, "urgentCooldownDays": 2,
                       "denylist": [], "ignore": [],
                       "inputs": {"nixpkgs": {"channel": "nixos-unstable", "platform": "linux", "targets": ["t"]}}}
        self.kev = set()
        self.write("pins.json", {"schema": 1, "pins": []})
        self.write("record.json", {"schema": 1, "inputs": {"nixpkgs": {
            "release": self.releases[0]["release"], "rev": "a" * 40, "narHash": "n-a",
            "publishedAt": "2026-12-01T00:00:00Z", "asOf": "2026-12-08"}}})
        self.lock("a" * 40)
        subprocess.run(["git", "init", "-q"], cwd=self.repo, check=True)
        subprocess.run(["git", "add", "."], cwd=self.repo, check=True)

    def write(self, name, data):
        (self.repo / name).write_text(json.dumps(data))

    def read(self, name):
        return json.loads((self.repo / name).read_text())

    def lock(self, rev):
        self.write("flake.lock", {"nodes": {"root": {"inputs": {"nixpkgs": "n"}},
                                            "n": {"locked": {"rev": rev, "narHash": "n-" + rev[0]}}}})

    def locked(self):
        return self.read("flake.lock")["nodes"]["n"]["locked"]["rev"][0]

    def scan(self, ctx, inp, snap, override=None):
        rev = override[1] if override else g.locked_input(self.repo, "nixpkgs")["rev"]
        if rev in self.broken:
            raise g.EvalError("broken")
        held = {p["attr"] for p in self.read("pins.json")["pins"]}
        scan = [i for i in self.scans[rev] if i["pname"] not in held]
        return {"scan": scan, "closure": [i["derivation"] for i in scan]}

    def provenance(self, ctx, channel, rev):
        if not self.official:
            raise g.GateError("not on the branch")

    def update(self, **kw):
        args = types.SimpleNamespace(**dict({"fast_path": None, "accept_holds": False, "dry_run": False,
                                             "nvd_snapshot": None}, **kw))
        run = lambda cmd, check=True, **_: subprocess.run(cmd, cwd=self.repo, capture_output=True, text=True)  # noqa: E731
        ctx = g.Ctx(self.repo, "nix-pins", run, None, None, dict.fromkeys(
            ("red", "green", "yellow", "cyan", "dim", "bold"), str), busy=quiet, step=quiet, log=self.log.append)
        ctx.as_of = self.AS_OF
        ctx._gate = {"policy": self.policy, "layout": {"pins": "pins.json", "record": "record.json"}}
        box = {"snap": {"id": "s", "files": {}, "source": "x"}, "scanner": "v",
               "advisories": {"scores": {}, "kev": self.kev}}
        with mock.patch.multiple(
                g, scan_closure=self.scan, verify_provenance=self.provenance,
                history_since=lambda ctx, ch, since: (self.releases, {"release": self.releases[-1]["release"], "rev": "d" * 40}),
                release_rev=lambda r: r["short"][0] * 40, prefetch=lambda ctx, rev: "n-" + rev[0],
                adopt=lambda ctx, name, rev, nar: self.lock(rev),
                referrers_in=lambda ctx, drv, cl: ["/nix/store/z-app-1.drv"] if drv in self.libs else []):
            return g.update_one(ctx, "nixpkgs", args, box)

    def bad(self, pname, cve="CVE-H", score=9.0, lib=False):
        item = vx(pname, "2", [cve], {cve: score})
        if lib:
            self.libs.add(item["derivation"])
        return item

    def entry(self):
        return self.read("record.json")["inputs"]["nixpkgs"]

    def test_adopts_newest_past_cooldown(self):
        self.assertEqual(self.update(), "adopted")
        self.assertEqual(self.locked(), "c")
        self.assertEqual(self.entry()["skipped"], [])
        self.assertEqual(self.update(), "current")

    def test_steps_back_when_a_library_blocks_the_newest(self):
        self.scans["c" * 40] = [self.bad("openssl", lib=True)]
        self.assertEqual(self.update(), "adopted")
        self.assertEqual(self.locked(), "b")
        self.assertEqual([s["release"] for s in self.entry()["skipped"]], [self.releases[2]["release"]])

    def test_steps_back_when_the_newest_does_not_evaluate(self):
        self.broken = {"c" * 40}
        self.assertEqual(self.update(), "adopted")
        self.assertEqual(self.locked(), "b")
        self.broken = {"c" * 40, "b" * 40}
        self.lock("a" * 40)
        self.setUp_record("a")
        with self.assertRaises(g.GateError):
            self.update()

    def setUp_record(self, ch):
        r = next(r for r in self.releases if r["short"][0] == ch)
        self.write("record.json", {"schema": 1, "inputs": {"nixpkgs": {
            "release": r["release"], "rev": ch * 40, "narHash": "n-" + ch,
            "publishedAt": g.iso(r["published"]), "asOf": "2026-12-20"}}})

    def test_blocked_when_every_candidate_fails(self):
        for ch in "bc":
            self.scans[ch * 40] = [self.bad("openssl", lib=True)]
        before = self.read("record.json")
        self.assertEqual(self.update(), "blocked")
        self.assertEqual((self.locked(), self.read("record.json")), ("a", before))

    def test_leaf_is_held_and_released_once_fixed(self):
        self.scans["b" * 40] = [self.bad("ffmpeg")]
        self.scans["c" * 40] = [self.bad("ffmpeg")]
        self.assertEqual(self.update(), "adopted")
        self.assertEqual(self.locked(), "c")
        pins = self.read("pins.json")["pins"]
        self.assertEqual([(p["attr"], p["rev"][0]) for p in pins], [("ffmpeg", "a")])
        # still vulnerable in d: the Hold stays on a, not on c
        self.AS_OF = datetime.date(2026, 12, 29)
        self.scans["d" * 40] = [self.bad("ffmpeg")]
        self.assertEqual(self.update(), "adopted")
        self.assertEqual(self.locked(), "d")
        self.assertEqual(self.read("pins.json")["pins"], pins)
        # fixed in e: the Hold goes away; a hand-written one does not
        self.write("pins.json", {"schema": 1, "pins": pins + [dict(pins[0], attr="vlc", reason="mine")]})
        self.releases.append(rel("nixos-27.05pre50." + "e" * 12, "2026-12-21T00:00:00"))
        self.assertEqual(self.update(), "adopted")
        self.assertEqual(self.locked(), "e")
        self.assertEqual([p["attr"] for p in self.read("pins.json")["pins"]], ["vlc"])

    def test_without_auto_hold_it_proposes_and_steps_back(self):
        self.policy["autoHold"] = False
        self.scans["c" * 40] = [self.bad("ffmpeg")]
        self.assertEqual(self.update(), "adopted")
        self.assertEqual(self.locked(), "b")
        self.assertTrue(any("--accept-holds" in line for line in self.log))

    def test_known_exploited_shortens_the_cooldown_only_for_a_fix(self):
        self.kev = {"CVE-K"}
        kev = self.bad("curl", "CVE-K", 5.0, lib=True)
        for ch in "abcd":
            self.scans[ch * 40] = [kev]
        self.assertEqual(self.update(), "adopted")
        self.assertEqual(self.locked(), "c")  # d does not fix it
        self.scans["d" * 40] = []
        self.assertEqual(self.update(), "adopted")
        self.assertEqual(self.locked(), "d")
        self.assertEqual(self.entry()["urgentFixes"], ["curl CVE-K"])
        self.assertEqual(self.entry()["cooldownDays"], 2)
        # the next ordinary run must not go back to an older release
        self.assertEqual(self.update(), "current")
        self.assertEqual(self.locked(), "d")

    def test_urgent_release_still_has_to_pass(self):
        self.kev = {"CVE-K"}
        for ch in "abc":
            self.scans[ch * 40] = [self.bad("curl", "CVE-K", 5.0, lib=True)]
        self.scans["d" * 40] = [self.bad("openssl", lib=True)]
        self.assertEqual(self.update(), "adopted")
        self.assertEqual(self.locked(), "c")

    def test_ungated_lock_is_not_a_baseline(self):
        # f slipped in through `nix flake update` with a hole c has too
        self.lock("f" * 40)
        for ch in "bcf":
            self.scans[ch * 40] = [self.bad("openssl", lib=True)]
        self.assertEqual(self.update(), "blocked")
        self.assertEqual(self.locked(), "a")

    def test_ungated_lock_goes_back_when_nothing_is_newer(self):
        self.lock("f" * 40)
        self.setUp_record("d")
        self.assertEqual(self.update(dry_run=True), "restored")
        self.assertEqual(self.locked(), "f")
        self.assertEqual(self.update(), "restored")
        self.assertEqual(self.locked(), "d")

    def test_unofficial_revision_is_never_adopted(self):
        self.official = False
        with self.assertRaises(g.GateError):
            self.update()
        self.assertEqual(self.locked(), "a")

    def test_dry_run_decides_the_same_and_writes_nothing(self):
        self.scans["c" * 40] = [self.bad("ffmpeg")]
        before = {p.name: p.read_bytes() for p in self.repo.glob("*.*") if p.is_file()}
        self.assertEqual(self.update(dry_run=True), "adopted")
        self.assertEqual({p.name: p.read_bytes() for p in self.repo.glob("*.*") if p.is_file()}, before)
        self.assertIn(f"would lock nixpkgs to {self.releases[2]['release']}, holding ffmpeg", self.log[-1])

    def test_fast_path_takes_the_head_or_nothing(self):
        self.scans["d" * 40] = [self.bad("openssl", lib=True)]
        self.assertEqual(self.update(fast_path="why"), "blocked")
        self.scans["d" * 40] = []
        self.assertEqual(self.update(fast_path="why"), "adopted")
        self.assertEqual((self.locked(), self.entry()["fastPath"]), ("d", "why"))


if __name__ == "__main__":
    unittest.main()
