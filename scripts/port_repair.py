"""Bring back a lost VPN forwarded port without waking anyone.

When PIA's bindPort call fails, gluetun does not retry; the port stays gone until
the VPN happens to reconnect (11 days in Nov 2026). A reconnect through gluetun's
control API keeps qBittorrent's network namespace, so it is tried first; a
container restart (gluetun, then qBittorrent) is the second tier. Each tier runs
at most once per six hours, so a PIA outage cannot become a restart loop; after
that the canary alerts. Side effects are injected, so the policy is testable.
"""
import time

COOLDOWN = 6 * 3600
DEADLINE = {"reconnect": 600, "restart": 600}  # PIA can take 8+ minutes to connect
POLL = 10

_VPN = "http://127.0.0.1:8000/v1/vpn/status"
def _set_vpn(status):
    return ["docker", "exec", "gluetun", "wget", "-q", "-O", "-", "--method=PUT",
            "--header=Content-Type: application/json", '--body-data={"status":"%s"}' % status, _VPN]

COMMANDS = {
    "reconnect": [_set_vpn("stopped"), _set_vpn("running")],
    # gluetun first: qBittorrent must rejoin gluetun's new network namespace.
    "restart": [["docker", "restart", "gluetun"], ["docker", "restart", "qbittorrent"]],
}


def refresh_command(image, data_dir):
    """Refresh gluetun's PIA server list from a one-off container beside it, not inside
    it: in gluetun's namespace the kill switch blocks the download while the VPN is down.
    -minratio 0.5 because PIA shrank from 525 to 378 servers and 0.8 refused the real list."""
    return ["docker", "run", "--rm", "-v", data_dir + ":/gluetun", image,
            "update", "-enduser", "-minratio", "0.5", "-providers", "private internet access"]


def decide(state, problem, now):
    """(new_state, action); action is ok, wait, reconnect, restart or alert."""
    state = dict(state or {})
    state.setdefault("reconnect_at", None)  # None: never tried
    state.setdefault("restart_at", None)
    if problem is None:
        state["misses"] = 0
        return state, "ok"
    state["misses"] = state.get("misses", 0) + 1
    if state["misses"] == 1:
        return state, "wait"  # gluetun may be mid-reconnect; the next run decides
    for action in ("reconnect", "restart"):
        last = state[action + "_at"]
        if last is None or now - last >= COOLDOWN:
            state[action + "_at"] = now
            return state, action
    return state, "alert"


def repair(action, run, check, sleep=time.sleep, clock=time.time):
    """Run the action's commands, then poll check() (the problem, or None) until it clears or time runs out."""
    for i, command in enumerate(COMMANDS[action]):
        if i:
            sleep(5)
        run(command)
    deadline = clock() + DEADLINE[action]
    while True:
        if check() is None:
            return True
        if clock() >= deadline:
            return False
        sleep(POLL)
