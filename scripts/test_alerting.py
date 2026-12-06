import os
import tempfile
import unittest

import alerting as al
from tracker_health import finding_key, pipeline_signature

DAY = 86400
VPN = "VPN port forwarding has no port: peers cannot connect in, so seeding starves"


class ExplainTest(unittest.TestCase):
    def test_known_findings_get_headline_and_fix(self):
        headline, _, fix = al.explain(VPN)
        self.assertEqual(headline, "VPN port forward lost")
        self.assertIn("gluetun", fix)
        self.assertEqual(al.explain("sonarr queue: 'X' stuck 247h")[0], "Sonarr download stuck")
        self.assertEqual(al.explain("radarr unreachable: URLError")[0], "Radarr is down")
        self.assertEqual(al.explain("possible intrusion: plex runs /tmp/x")[0], "Possible intrusion")
        self.assertEqual(al.explain("IPT overall account ratio is below 1.0; per-torrent seed-time "
                                    "completion does not fix the account ratio")[0], "IPTorrents ratio below 1.0")
        self.assertEqual(al.explain("qBittorrent listens on port 1 but the VPN forwards 2: peers cannot "
                                    "connect in, so seeding starves")[0], "VPN port mismatch")
        headline, _, fix = al.explain("VPN server list is 37 days old: the weekly refresh is failing")
        self.assertEqual(headline, "VPN server list is stale")
        self.assertIn("-minratio 0.5", fix)
        self.assertEqual(al.explain("IPTorrents: tracker unavailable: 3 torrent(s) affected")[0],
                         "Tracker problem: IPTorrents (tracker unavailable)")

    def test_detail_keeps_the_specifics(self):
        _, detail, _ = al.explain("overseerr: request #12 (movie, by Ana) approved but not available after 5 days")
        self.assertIn("#12", detail)
        self.assertIn("Ana", detail)

    def test_unknown_finding_falls_back_to_text(self):
        self.assertEqual(al.explain("brand new thing"), ("brand new thing", "", None))


class OpenStateTest(unittest.TestCase):
    def test_age_keeps_key_stable(self):
        self.assertEqual(finding_key("sonarr queue: 'X' stuck 247h"), finding_key("sonarr queue: 'X' stuck 248h"))
        self.assertEqual(pipeline_signature(["a stuck 3h"]), pipeline_signature(["a stuck 4h"]))

    def test_track_open(self):
        t0 = 1_000_000.0
        state, new, cleared = al.track_open({}, [VPN, "sonarr queue: 'X' stuck 247h"], t0)
        self.assertEqual(len(new), 2)
        state, new, cleared = al.track_open(state, ["sonarr queue: 'X' stuck 248h", "brand new"], t0 + 3600)
        self.assertEqual(new, [finding_key("brand new")])
        self.assertEqual(list(cleared), [finding_key(VPN)])
        self.assertEqual(cleared[finding_key(VPN)]["first"], t0)
        stuck = state[finding_key("sonarr queue: 'X' stuck 1h")]
        self.assertEqual((stuck["first"], stuck["text"]), (t0, "sonarr queue: 'X' stuck 248h"))

    def test_missing_open_state(self):
        state, new, cleared = al.track_open(None, [VPN], 5.0)
        self.assertEqual(new, [finding_key(VPN)])
        self.assertEqual(cleared, {})


class MessageTest(unittest.TestCase):
    def test_ages(self):
        t0 = 1_000_000.0
        state, _, _ = al.track_open({}, [VPN], t0)
        old = al.alert_messages(state, [], t0 + 10.2 * DAY)[0]
        self.assertIn("open 10 days", old)
        fresh = al.alert_messages(state, list(state), t0)[0]
        self.assertNotIn("· open", fresh)

    def test_first_line_summary(self):
        state, new, _ = al.track_open({}, [VPN], 0)
        self.assertEqual(al.alert_messages(state, new, 0)[0].split("\n")[0], "🔴 VPN port forward lost")
        state, _, _ = al.track_open({}, ["radarr unreachable: X", "sonarr unreachable: X"], 0)
        state, new, _ = al.track_open(state, ["radarr unreachable: X", "sonarr unreachable: X", VPN], DAY)
        parts = al.alert_messages(state, new, DAY)[0].split("\n\n")
        self.assertEqual(parts[0], "🔴 VPN port forward lost (+2 more)")
        self.assertTrue(parts[1].startswith("**VPN port forward lost**"))  # new findings come first

    def test_long_alert_splits(self):
        findings = ["thing %02d %s" % (i, "x" * 90) for i in range(40)]
        state, new, _ = al.track_open({}, findings, 0)
        messages = al.alert_messages(state, new, 0)
        self.assertGreater(len(messages), 1)
        self.assertTrue(all(len(m) < 1900 for m in messages))
        text = "\n".join(messages)
        for f in findings:
            self.assertEqual(text.count(f), 1)

    def test_one_huge_finding_is_cut_not_dropped(self):
        state, new, _ = al.track_open({}, ["huge " + "y" * 5000], 0)
        messages = al.alert_messages(state, new, 0)
        self.assertEqual(len(messages), 1)
        self.assertLess(len(messages[0]), 1900)

    def test_resolved_message(self):
        state, _, _ = al.track_open({}, [VPN], 0)
        _, _, cleared = al.track_open(state, [], 11.3 * DAY)
        self.assertEqual(al.resolved_message(cleared, 11.3 * DAY), "✅ Resolved: VPN port forward lost (open 11 days)")
        self.assertIsNone(al.resolved_message({}, 0))

    def test_event_messages(self):
        messages = al.event_messages(["IPTorrents: tracker unavailable: 3 torrent(s) affected"])
        self.assertTrue(messages[0].startswith("🔴 Tracker problem: IPTorrents (tracker unavailable)"))
        self.assertEqual(al.event_messages([]), [])

    def test_fyi_messages(self):
        messages = al.fyi_messages(["Plex updated", "8 images waiting"])
        self.assertEqual(messages[0].split("\n")[0], "🔵 Plex updated (+1 more)")
        self.assertEqual(al.fyi_messages([]), [])


class AlertDueTest(unittest.TestCase):
    def test_new_finding_alerts_now(self):
        self.assertTrue(al.alert_due(["k"], {"k": {}}, last_sent=DAY, now=DAY + 60))

    def test_standing_findings_repeat_daily(self):
        self.assertFalse(al.alert_due([], {"k": {}}, last_sent=0, now=DAY - 1))
        self.assertTrue(al.alert_due([], {"k": {}}, last_sent=0, now=DAY))

    def test_one_clearing_does_not_push_the_rest_again(self):
        # Two open, one resolved: the resolution goes to #fyi; #alerts stays quiet.
        self.assertFalse(al.alert_due([], {"k": {}}, last_sent=DAY, now=DAY + 900))

    def test_nothing_open_never_alerts(self):
        self.assertFalse(al.alert_due([], {}, last_sent=0, now=10 * DAY))


class WebhookTest(unittest.TestCase):
    def env(self, text):
        f = tempfile.NamedTemporaryFile("w", suffix=".env", delete=False)
        f.write(text)
        f.close()
        self.addCleanup(os.unlink, f.name)
        return f.name

    def test_reads_both(self):
        path = self.env('X=1\nDISCORD_ALERTS_WEBHOOK=https://discord.com/api/webhooks/1/a\n'
                        'DISCORD_FYI_WEBHOOK="https://discord.com/api/webhooks/2/b"\n')
        self.assertEqual(al.webhooks(path), {"alerts": "https://discord.com/api/webhooks/1/a",
                                             "fyi": "https://discord.com/api/webhooks/2/b"})

    def test_missing_webhook_raises(self):
        with self.assertRaises(ValueError):
            al.webhooks(self.env("DISCORD_ALERTS_WEBHOOK=https://discord.com/api/webhooks/1/a\n"))
        with self.assertRaises(ValueError):
            al.webhooks(self.env("DISCORD_ALERTS_WEBHOOK=http://evil/1\nDISCORD_FYI_WEBHOOK=https://discord.com/api/webhooks/2/b\n"))


if __name__ == "__main__":
    unittest.main()
