#!/usr/bin/env python3
"""
setup-alerting.py — wire Radarr/Sonarr/Prowlarr to the two Discord channels.

Rationale: these apps compute the right diagnosis (e.g. "All download clients are
unavailable due to failures") but had no notification connection, so a seven-week
outage went unreported. Problems go to #alerts as Heimdall; "health restored" is
news and goes to #fyi as Ratatoskr. Webhooks come from .env
(DISCORD_ALERTS_WEBHOOK, DISCORD_FYI_WEBHOOK). Idempotent; dry run unless --apply.
"""
import json, os, subprocess, sys, urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from alerting import ALERTS, FYI, webhooks

APPLY = "--apply" in sys.argv
ENV_FILE = os.environ.get("CANARY_ENV_FILE", os.path.expanduser("~/yggdrasil/.env"))
HOOKS = webhooks(ENV_FILE)
SERVICES = [("radarr", 7878, "v3"), ("sonarr", 8989, "v3"), ("prowlarr", 9696, "v1")]
EVENTS = ("onGrab", "onDownload", "onUpgrade", "onRename", "onMovieAdded", "onMovieDelete", "onMovieFileDelete",
          "onMovieFileDeleteForUpgrade", "onSeriesAdd", "onSeriesDelete", "onEpisodeFileDelete",
          "onEpisodeFileDeleteForUpgrade", "onHealthIssue", "onHealthRestored", "onApplicationUpdate",
          "onImportComplete", "onImportFailure", "onDownloadFailure", "onManualInteractionRequired")
# name -> (channel, sender, events switched on). Every other event is off.
CONNECTIONS = {
    "Discord - Health Alerts": ("alerts", ALERTS, {"onHealthIssue", "onImportFailure", "onDownloadFailure",
                                                   "onManualInteractionRequired"}),
    "Discord - FYI": ("fyi", FYI, {"onHealthRestored"}),
}


def key(svc):
    return subprocess.check_output(["docker", "exec", svc, "sed", "-n",
        r"s#.*<ApiKey>\(.*\)</ApiKey>.*#\1#p", "/config/config.xml"]).decode().strip()


def desired(tpl, name, channel, sender, events):
    tpl = json.loads(json.dumps(tpl))
    tpl["name"] = name
    for f in tpl.get("fields", []):
        if f["name"] == "webHookUrl": f["value"] = HOOKS[channel]
        if f["name"] == "username": f["value"] = sender
    for ev in EVENTS:
        if ev in tpl:
            tpl[ev] = ev in events and tpl.get("supports" + ev[0].upper() + ev[1:]) is not False
    tpl["includeHealthWarnings"] = False  # errors only, not warnings
    return tpl


def differs(have, want):
    fields = lambda n: {f["name"]: f.get("value") for f in n.get("fields", [])}
    flags = [k for k in want if k.startswith("on") or k == "includeHealthWarnings"]
    return fields(have) != {**fields(have), **fields(want)} or any(have.get(k) != want[k] for k in flags)


for svc, port, ver in SERVICES:
    base, k = "http://127.0.0.1:%d/api/%s" % (port, ver), key(svc)
    def req(path, method="GET", body=None):
        r = urllib.request.Request(base + path, method=method,
            headers={"X-Api-Key": k, "Content-Type": "application/json"},
            data=json.dumps(body).encode() if body is not None else None)
        with urllib.request.urlopen(r, timeout=30) as resp:
            raw = resp.read().decode()
            return resp.status, (json.loads(raw) if raw.strip() else None)

    _, existing = req("/notification")
    _, schema = req("/notification/schema")
    tpl = next(x for x in schema if x.get("implementation") == "Discord")
    for name, (channel, sender, events) in CONNECTIONS.items():
        have = next((n for n in existing if n["name"] == name), None)
        if have:
            want = desired(have, name, channel, sender, events)
            if not differs(have, want):
                print("  %-9s %-24s already configured" % (svc, name)); continue
            verb, path, method = "update", "/notification/%d" % have["id"], "PUT"
        else:
            want = desired(tpl, name, channel, sender, events)
            verb, path, method = "create", "/notification", "POST"
        if APPLY:
            status, _ = req(path, method, want)
            print("  %-9s %-24s %sd (HTTP %s)" % (svc, name, verb, status))
        else:
            on = sorted(e for e in EVENTS if want.get(e))
            print("  %-9s %-24s would %s -> #%s as %s: %s" % (svc, name, verb, channel, sender, ", ".join(on)))

print("\nDRY RUN — re-run with --apply" if not APPLY else "\nAPPLIED")
