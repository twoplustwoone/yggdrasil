import unittest

import port_repair as pr

LOST = "VPN port forwarding has no port: peers cannot connect in, so seeding starves"
H = 3600


def walk(problems, start=0.0, step=900):
    state, actions = None, []
    for i, p in enumerate(problems):
        state, action = pr.decide(state, p, start + i * step)
        actions.append(action)
    return state, actions


class DecideTest(unittest.TestCase):
    def test_healthy_resets(self):
        state, action = pr.decide({"misses": 3, "reconnect_at": 0, "restart_at": 0}, None, 10)
        self.assertEqual((action, state["misses"]), ("ok", 0))

    def test_first_miss_waits(self):
        self.assertEqual(walk([LOST])[1], ["wait"])

    def test_missing_state(self):
        self.assertEqual(pr.decide(None, LOST, 5.0)[1], "wait")

    def test_escalation(self):
        self.assertEqual(walk([LOST] * 4)[1], ["wait", "reconnect", "restart", "alert"])

    def test_no_repair_loop(self):
        state, actions = walk([LOST] * 20)  # five hours of a PIA outage
        self.assertEqual(actions.count("reconnect"), 1)
        self.assertEqual(actions.count("restart"), 1)
        self.assertEqual(actions[-1], "alert")
        reconnect_at = state["reconnect_at"]
        self.assertEqual(pr.decide(state, LOST, reconnect_at + 6 * H - 1)[1], "alert")
        self.assertEqual(pr.decide(state, LOST, reconnect_at + 6 * H + 1)[1], "reconnect")

    def test_recovery_between_outages_still_waits_first(self):
        _, actions = walk([LOST, LOST, None, LOST])
        self.assertEqual(actions, ["wait", "reconnect", "ok", "wait"])


class RepairTest(unittest.TestCase):
    def fakes(self, problems):
        t = [0.0]
        ran, answers = [], list(problems)
        def check():
            return answers.pop(0) if len(answers) > 1 else answers[0]
        def sleep(s):
            t[0] += s
        return ran, ran.append, check, sleep, lambda: t[0]

    def test_repair_runs_in_order_and_verifies(self):
        ran, run, check, sleep, clock = self.fakes([LOST, LOST, None])
        self.assertTrue(pr.repair("restart", run, check, sleep, clock))
        self.assertEqual(ran, [["docker", "restart", "gluetun"], ["docker", "restart", "qbittorrent"]])

    def test_reconnect_stops_then_starts_the_vpn(self):
        ran, run, check, sleep, clock = self.fakes([None])
        self.assertTrue(pr.repair("reconnect", run, check, sleep, clock))
        self.assertIn('{"status":"stopped"}', " ".join(ran[0]))
        self.assertIn('{"status":"running"}', " ".join(ran[1]))
        self.assertEqual(ran[0][:3], ["docker", "exec", "gluetun"])

    def test_repair_gives_up_at_deadline(self):
        ran, run, check, sleep, clock = self.fakes([LOST])
        self.assertFalse(pr.repair("reconnect", run, check, sleep, clock))
        # PIA can take 8+ minutes to accept a connection (2026-10-29, 2026-12-06).
        self.assertGreaterEqual(clock(), 600)
        self.assertLess(clock(), 620)


class RefreshCommandTest(unittest.TestCase):
    def test_refresh_runs_beside_gluetun_not_inside_it(self):
        # Inside gluetun's namespace the kill switch blocks the download while the VPN is down.
        command = pr.refresh_command("qmcgaw/gluetun@sha256:x", "/home/pi/docker-configs/gluetun")
        self.assertEqual(command[:3], ["docker", "run", "--rm"])
        self.assertIn("/home/pi/docker-configs/gluetun:/gluetun", command)
        self.assertNotIn("--network", " ".join(command))
        # PIA shrank from 525 to 378 servers; the default 0.8 ratio refused the real list.
        self.assertEqual(command[command.index("-minratio") + 1], "0.5")
        self.assertEqual(command[-2:], ["-providers", "private internet access"])


if __name__ == "__main__":
    unittest.main()
