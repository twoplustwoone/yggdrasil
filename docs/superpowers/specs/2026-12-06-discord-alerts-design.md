# Discord alerts: two channels, readable on a phone, VPN port self-repair

Approved in conversation 2026-12-06.

## Why

Every alert source posts to one Discord channel in a different shape. On a phone
nothing says whether a message needs action or is just news, and the specifics are
buried: Watchtower lists all 24 containers ("Fresh" plus image digests) to say Plex
updated; the canary reposts the same standing findings daily under a generic
"Plex / tracker monitoring" heading with no fix. Meanwhile the one recurring real
problem, a lost VPN forwarded port, sat for 11 days (Nov 12-23) because the canary
can only nag and gluetun never retries a failed PIA bind.

## Goals

- Push notifications only for things that need the user: a separate **#alerts**
  channel (push on, sender **Heimdall**) and **#fyi** (the old #general, muted,
  sender **Ratatoskr**).
- Every alert readable from the lock screen: first line says what is wrong; the
  body says what it means and the fix.
- Standing problems say how long they have been open; resolutions are reported
  (to #fyi).
- The canary repairs a lost forwarded port itself and alerts only if that fails.

Non-goals: changing what the canary detects; Discord bots or slash commands; making
Kuma's or the arr apps' own message bodies prettier (they are already event-shaped).

Anti-goals: an alert path that can fail silently; a repair loop that restarts the
VPN over and over.

## Routing

| Source | #alerts (Heimdall) | #fyi (Ratatoskr) |
|---|---|---|
| Canary findings, tracker incidents, monitor errors | yes | |
| Canary: resolved findings, tracker recoveries, torrent retirements, weekly check-in, successful port repair | | yes |
| Uptime Kuma (all 15 monitors, down and up) | yes | |
| Radarr/Sonarr/Prowlarr health issue, import/download failure, manual interaction | yes | |
| Radarr/Sonarr/Prowlarr health restored | | yes |
| Watchtower | | yes |

Webhooks live in `.env` as `DISCORD_ALERTS_WEBHOOK` and `DISCORD_FYI_WEBHOOK`. The
canary stops reading the webhook out of Kuma's database.

## Message shape (canary)

```
🔴 VPN port forward lost (+1 more)
**VPN port forward lost** — peers can't connect in, so seeding starves
Fix: reconnect and restart already failed. `docker restart gluetun`, then `docker restart qbittorrent`
**sonarr queue stuck** — 'Rings.of.Power.S03' stuck 247h · open 10 days
Fix: check the download in qBittorrent; remove it from Sonarr's queue to search again
```

A rule table maps each finding's text to a short headline and a fix; an unknown
finding falls back to its raw text, so nothing is lost. New findings post
immediately; open ones repeat at most daily (unchanged dedupe), each marked with its
age. Cleared findings post `✅ Resolved: <headline> (open N days)` to #fyi.

## VPN port auto-repair

Approach chosen: gluetun's control API (`PUT /v1/vpn/status`, reached with
`docker exec gluetun wget`) reconnects the VPN inside the same container, so
qBittorrent keeps its network namespace. That is what fixed Nov 23 by accident. A
container restart (gluetun, then qBittorrent) is the second tier. Considered and
rejected: restarting containers first (needless download interruption); publishing
the control port to the host (an unauthenticated API on a new socket).

Per canary run, with the problem confirmed after the existing 60-second recheck:

1. first run with the problem: wait (gluetun may be mid-reconnect); no message;
2. second consecutive run: reconnect the VPN, wait up to 3 minutes for a port and a
   matching qBittorrent listen port (set by the existing `gluetun-qbt-port.sh` hook);
3. still broken next run: restart gluetun, then qBittorrent, and verify the same way;
4. still broken: alert in #alerts with the manual fix.

At most one reconnect and one restart per 6 hours, so a PIA outage cannot cause a
restart loop. A successful repair posts to #fyi. A repair that throws is a monitor
error (alerts and fails the heartbeat). Report mode (`--report`) never repairs.

## Watchtower

`WATCHTOWER_NOTIFICATIONS_HOSTNAME=yggdrasil`, a template that lists only updated
and failed containers plus a count of images waiting for a manual update, sender
name Ratatoskr, no line splitting into separate embeds.

## Left to the builder

Exact rule wording, the Watchtower template syntax for the pinned fork, and the
Kuma/arr updates (Kuma: rewrite notification 1's URL and display name; arr: update
the existing connection, add a #fyi one for health-restored).
