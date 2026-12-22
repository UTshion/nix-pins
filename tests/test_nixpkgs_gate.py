"""Pure decision logic of the nixpkgs Gate (no network, no nix).

Run: python3 -m unittest discover -s tests
"""

import datetime
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
import nixpkgs_gate as g  # noqa: E402

UTC = datetime.timezone.utc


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

    def test_fast_path_takes_newest(self):
        cut = g.cutoff_for(datetime.date(2026, 12, 22), 7)
        self.assertEqual(g.choose_candidate(self.RELEASES, cut, fast_path=True)["release"],
                         "nixos-27.05pre40.dddddddddddd")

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


if __name__ == "__main__":
    unittest.main()
