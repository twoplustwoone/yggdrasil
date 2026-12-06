"""Discord messages a person can read from a phone lock screen.

Two channels: #alerts (sender Heimdall, push on) for what needs the user, and #fyi
(sender Ratatoskr, muted) for news. The first line of every message is what a
push notification shows, so it names the problem; the body gives the specifics
and, where one is known, the fix. No network at import time.
"""
import json
import re
import urllib.request

from tracker_health import finding_key, sanitize

ALERTS = "Heimdall"
FYI = "Ratatoskr"
LIMIT = 1900          # Discord rejects content over 2000 characters
BLOCK_LIMIT = 600     # one finding's share of a message

_SVC = r"(?P<svc>radarr|sonarr|prowlarr)"
_TRACKER = r"(?P<tracker>.+?): (?P<reason>tracker credential rejection|account/passkey rejection|" \
           r"torrent registration error|tracker unavailable)"
_PORT_FIX = ("The canary's VPN reconnect and container restart both failed. "
             "Run `docker restart gluetun`, then `docker restart qbittorrent`; "
             "if it keeps failing, PIA port forwarding itself may be down.")
_CANARY_FIX = "Read `journalctl -u pipeline-canary` on yggdrasil."

# (pattern matched at the start of the finding, headline, detail, fix). Templates
# take the pattern's named groups plus `Svc` (the service name capitalised) and
# `rest` (whatever follows the match). First match wins; order matters.
RULES = [
    (r"VPN port forwarding has no port", "VPN port forward lost",
     "peers can't connect in, so seeding starves", _PORT_FIX),
    (r"qBittorrent listens on port (?P<listen>\d+) but the VPN forwards (?P<fwd>\d+)", "VPN port mismatch",
     "qBittorrent listens on {listen}, the VPN forwards {fwd}; peers can't connect in", _PORT_FIX),
    (r"VPN server list is (?:(?P<days>\d+) days old|missing)", "VPN server list is stale", "{all}",
     "Refresh it beside gluetun: `docker run --rm -v /home/pi/docker-configs/gluetun:/gluetun <gluetun image> "
     "update -enduser -minratio 0.5 -providers \"private internet access\"`, then restart gluetun, then "
     "qBittorrent."),
    (_SVC + r" unreachable: (?P<err>.*)", "{Svc} is down", "{err}",
     "`docker start {svc}`, then check `docker logs {svc}`."),
    (_SVC + r" health: (?P<msg>.*)", "{Svc} reports a problem", "{msg}", "Open {Svc} → System → Status."),
    (_SVC + r": no successful grab in (?P<days>\d+) days", "{Svc} has stopped grabbing",
     "nothing grabbed in {days} days", "Check Prowlarr's indexers and {Svc} → System → Status."),
    (_SVC + r": no grabs in recent history at all", "{Svc} has stopped grabbing", "no grabs in its history",
     "Check Prowlarr's indexers and {Svc} → System → Status."),
    (_SVC + r" queue: '(?P<title>.*)' stuck (?P<hours>\d+)h", "{Svc} download stuck",
     "'{title}' has sat in the queue {hours}h",
     "Look at it in qBittorrent. If it's dead, remove it in {Svc} → Activity → Queue with blocklist, "
     "so {Svc} searches again."),
    (_SVC + r" queue: (?P<title>.*?) -- (?P<err>.*)", "{Svc} can't import a download", "{title}: {err}",
     "{Svc} → Activity → Queue; it may need a manual import."),
    (_SVC + r" history/queue check failed", "Canary can't read {Svc}", "{rest}", _CANARY_FIX),
    (r"overseerr: request #(?P<id>\d+) \((?P<kind>\w+), by (?P<who>[^)]*)\) approved but not available "
     r"after (?P<days>\d+) days", "Request not delivered",
     "{who}'s {kind} request #{id}, approved {days} days ago",
     "Search for it in Radarr/Sonarr; Seerr → Requests shows what was asked for."),
    (r"overseerr request check failed", "Canary can't read Seerr", "{rest}", _CANARY_FIX),
    (r"library free space low: (?P<gb>\d+) GB", "Library disk almost full", "{gb} GB free on /mnt/library",
     "Delete watched media, or empty qbit_manage's recycle bin."),
    (r"possible intrusion: (?P<what>.*)", "Possible intrusion", "{what}",
     "Stop that container now and investigate; see the Oct 2026 Plex2Shell notes."),
    (r"Plex (?:is pinned|image is (?P<days>\d+) days old)", "Plex has stopped updating", "{all}",
     "Check `docker logs watchtower`; Plex must track :latest, unpinned."),
    (r"(?P<name>\w+) (?:is pinned to an image digest|has not taken a release)", "{name} has stopped updating",
     "{rest}", "Check `docker logs watchtower`; {name} must track :latest, unpinned."),
    (r"nightly config backup (?P<what>.*)", "Nightly backup broken", "backup {what}",
     "`journalctl -u plex-config-backup` on yggdrasil."),
    (r"qBittorrent share-limit action is", "qBittorrent could delete torrents early",
     "cleanup would bypass the recycle bin",
     "qBittorrent → Options → BitTorrent → when ratio is reached: Stop torrent."),
    (r"IPT overall account ratio is below 1\.0", "IPTorrents ratio below 1.0",
     "seed time alone doesn't lift the account ratio", "Keep seeding; only upload raises it."),
    (r"qBittorrent: (?P<n>\d+) torrents queued", "Torrents queued instead of seeding",
     "{n} torrents are queued", "qBittorrent → Options → BitTorrent: check the queueing limits."),
    (r"(?P<n>\d+) private torrents still owe seeding but aren't seeding \(e\.g\. (?P<eg>.*)\)",
     "Private torrents not seeding", "{n} still owe seed time (e.g. {eg})",
     "Resume them in qBittorrent; hit-and-runs are at stake."),
    (r"torrent cleanup stalled: (?P<what>.*)", "Torrent cleanup stalled", "{what}", "Check `docker logs qbit_manage`."),
    (_TRACKER, "Tracker problem: {tracker} ({reason})", "{rest}",
     "Check the tracker's site; qBittorrent retries on its own."),
    (r"(?P<n>\d+) private torrent\(s\) disappeared", "Private torrents vanished", "{rest}",
     "Check qBittorrent and qbit_manage's recycle bin."),
    (r".*\b(?:failed|held|missing/corrupt|differs from validated digest|contains errors|over 90 minutes old|"
     r"no supported successful)\b", "Canary check broken", "{all}", _CANARY_FIX),
]
_RULES = [(re.compile(p), h, d, f) for p, h, d, f in RULES]


def explain(text):
    """(headline, detail, fix) for one finding; unknown text is its own headline."""
    for pattern, headline, detail, fix in _RULES:
        m = pattern.match(text)
        if m:
            values = {k: v or "" for k, v in m.groupdict().items()}
            values["Svc"] = values.get("svc", "").capitalize()
            values["rest"] = text[m.end():].lstrip(" :;-")
            values["all"] = text
            return headline.format(**values), detail.format(**values), fix.format(**values) if fix else None
    return text, "", None


def _age(first, now):
    seconds = now - first
    if seconds >= 86400:
        days = int(seconds // 86400)
        return "open %d day%s" % (days, "" if days == 1 else "s")
    if seconds >= 3600:
        return "open %dh" % int(seconds // 3600)
    return ""


def track_open(previous, findings, now):
    """(open_state, new_keys, cleared). open_state maps finding_key -> {"first", "text"}."""
    previous = previous or {}
    state, new = {}, []
    for text in findings:
        key = finding_key(text)
        if key in state:
            continue
        if key in previous:
            state[key] = {"first": previous[key]["first"], "text": text}
        else:
            state[key] = {"first": now, "text": text}
            new.append(key)
    cleared = {k: v for k, v in previous.items() if k not in state}
    return state, new, cleared


def _block(text, age=""):
    headline, detail, fix = explain(text)
    line = "**%s**" % headline
    if detail:
        line += " — " + detail
    if age:
        line += " · " + age
    if fix:
        line += "\nFix: " + fix
    if len(line) > BLOCK_LIMIT:
        line = line[:BLOCK_LIMIT - 1] + "…"
    return headline, line


def _pack(blocks, icon):
    """Messages under LIMIT; the first line of the first names the first problem."""
    if not blocks:
        return []
    headline = blocks[0][0]
    first = icon + " " + (headline if len(headline) <= 80 else headline[:79] + "…")
    if len(blocks) > 1:
        first += " (+%d more)" % (len(blocks) - 1)
    messages, current = [], first
    for _, body in blocks:
        if len(current) + 2 + len(body) > LIMIT:
            messages.append(current)
            current = icon + " continued"
        current += "\n\n" + body
    messages.append(current)
    return messages


def alert_due(new_keys, open_state, last_sent, now):
    """Push for a new finding at once, repeat standing ones daily, and never re-push because one cleared."""
    return bool(open_state) and (bool(new_keys) or now - (last_sent or 0) >= 86400)


def alert_messages(open_state, new_keys, now):
    """Every open finding, new ones first; older ones carry how long they have been open."""
    order = list(new_keys) + [k for k in open_state if k not in new_keys]
    blocks = [_block(open_state[k]["text"], "" if k in new_keys else _age(open_state[k]["first"], now))
              for k in order]
    return _pack(blocks, "🔴")


def event_messages(bodies):
    return _pack([_block(sanitize(b, 1400)) for b in bodies], "🔴")


def fyi_messages(lines):
    return _pack([(line, line) for line in lines], "🔵")


def resolved_message(cleared, now):
    if not cleared:
        return None
    return "\n".join("✅ Resolved: %s (%s)" % (explain(v["text"])[0], _age(v["first"], now) or "open under 1h")
                     for v in cleared.values())


def webhooks(env_file):
    """{"alerts": url, "fyi": url} from .env; a missing hook is an error, never a skipped post."""
    with open(env_file) as f:
        env = dict(l.strip().split("=", 1) for l in f if "=" in l and not l.lstrip().startswith("#"))
    hooks = {}
    for name, key in (("alerts", "DISCORD_ALERTS_WEBHOOK"), ("fyi", "DISCORD_FYI_WEBHOOK")):
        url = env.get(key, "").strip().strip('"')
        if not url.startswith("https://discord.com/api/webhooks/"):
            raise ValueError(key + " missing or not a Discord webhook")
        hooks[name] = url
    return hooks


def post(url, username, content):
    body = {"content": content, "username": username, "allowed_mentions": {"parse": []}}
    req = urllib.request.Request(url, data=json.dumps(body).encode(),
                                 headers={"Content-Type": "application/json", "User-Agent": "pipeline-canary"})
    with urllib.request.urlopen(req, timeout=20) as r:
        return r.status
