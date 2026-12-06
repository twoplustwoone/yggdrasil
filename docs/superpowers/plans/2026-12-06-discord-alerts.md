# Discord alerts Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Split Discord messages into #alerts (Heimdall) and #fyi (Ratatoskr), make every canary alert readable from a phone lock screen, and have the canary repair a lost VPN forwarded port itself.

**Architecture:** Two new pure modules beside the canary: `alerting.py` (rule table, message rendering, open-finding ages, posting) and `port_repair.py` (repair state machine with injected side effects). `pipeline-canary.py` keeps detection and calls them. Kuma, the arr apps and Watchtower are re-pointed by configuration only.

**Tech Stack:** Python 3 stdlib + unittest (as the existing `scripts/test_*.py`), Docker Compose, Uptime Kuma 1.x SQLite, arr v3/v1 APIs, Watchtower (nickfedor fork) shoutrrr Discord.

**Spec:** `docs/superpowers/specs/2026-12-06-discord-alerts-design.md`

## Global Constraints

- Sender names: `Heimdall` for #alerts, `Ratatoskr` for #fyi.
- Webhooks only from `.env`: `DISCORD_ALERTS_WEBHOOK`, `DISCORD_FYI_WEBHOOK`. Never print them.
- Repair limits: at most one VPN reconnect and one container restart per 6 hours; verify for up to 3 minutes (reconnect) / 5 minutes (restart).
- `--report` never posts and never repairs.
- Discord content limit 2000 chars; keep each message under 1900.
- The service runs home-folder copies: deploying means `install -m 644` each changed script to `~/`.

## Review Focus

- A finding text no rule matches → posted verbatim as its own headline, never dropped. (Task 1 test `test_unknown_finding_falls_back_to_text`.)
- Many findings at once → split across messages under 1900 chars, every finding present. (Task 1 `test_long_alert_splits`.)
- State written by the old canary (no `pipeline_open`, no `port_repair` key) → treated as empty, no crash, no flood of "resolved". (Task 1 `test_missing_open_state`, Task 2 `test_missing_state`.)
- Port lost while PIA itself is down → one reconnect, one restart, then alerts, never a restart every run. (Task 2 `test_no_repair_loop`.)
- Missing alerts webhook in `.env` → the run fails its heartbeat (Kuma alarms) rather than silently not posting. (Task 1 `test_missing_webhook_raises`.)

---

### Task 1: `alerting.py` — rules, ages, rendering, posting

**Files:**
- Create: `scripts/alerting.py`, `scripts/test_alerting.py`
- Modify: `scripts/tracker_health.py` (`pipeline_signature` uses the new `finding_key`)

**Interfaces:**
- Produces:
  - `finding_key(text: str) -> str` — `sanitize` + age normalisation (the regex now inside `pipeline_signature`); `pipeline_signature` calls it.
  - `explain(text: str) -> tuple[str, str, str | None]` — `(headline, detail, fix)`.
  - `track_open(previous: dict | None, findings: list[str], now: float) -> tuple[dict, list[str], dict]` — returns `(open_state, new_keys, cleared)`; `open_state = {key: {"first": ts, "text": latest}}`; `cleared = {key: {"first", "text"}}`.
  - `alert_messages(open_state: dict, new_keys: list[str], now: float) -> list[str]`
  - `resolved_message(cleared: dict, now: float) -> str | None`
  - `webhooks(env_file: str) -> dict` with keys `"alerts"`, `"fyi"`; raises `ValueError` if either is missing or not `https://discord.com/api/webhooks/`.
  - `post(url: str, username: str, content: str) -> int` with `allowed_mentions: {"parse": []}`.
  - `ALERTS = "Heimdall"`, `FYI = "Ratatoskr"`.

- [ ] **Step 1: Write failing tests** in `scripts/test_alerting.py`:
  - `test_known_findings_get_headline_and_fix`: `explain("VPN port forwarding has no port: ...")[0] == "VPN port forward lost"` and fix mentions `gluetun`; `explain("sonarr queue: 'X' stuck 247h")[0] == "Sonarr download stuck"`; `explain("radarr unreachable: URLError")[0] == "Radarr is down"`; `explain("possible intrusion: plex runs /tmp/x")[0] == "Possible intrusion"`.
  - `test_unknown_finding_falls_back_to_text`: `explain("brand new thing")[0] == "brand new thing"` and fix is `None`.
  - `test_ages`: first seen at t0, rendered at t0+10.2 days → contains `open 10 days`; seen at t0 and now t0 → no age text.
  - `test_track_open`: second call with one finding gone → it is in `cleared`; with a new one → its key in `new_keys`; the age text change `stuck 247h`→`stuck 248h` keeps the same key and the original `first`.
  - `test_missing_open_state`: `track_open(None, [...], now)` → all findings new, `cleared == {}`.
  - `test_first_line_summary`: one finding → first line `🔴 <headline>`; three → `🔴 <first new headline> (+2 more)`; new findings listed before old ones.
  - `test_long_alert_splits`: 40 findings of 100 chars → every message `len < 1900`, every headline appears once across messages.
  - `test_resolved_message`: `✅ Resolved: VPN port forward lost (open 11 days)`; empty `cleared` → `None`.
  - `test_missing_webhook_raises`: temp `.env` without `DISCORD_FYI_WEBHOOK` → `ValueError`.

- [ ] **Step 2: Run** `cd scripts && python3 -m unittest test_alerting -v` → FAIL (no module).

- [ ] **Step 3: Implement `scripts/alerting.py`.** Rules are an ordered list of `(regex, headline, fix)`; `detail` is the finding text after the rule's matched prefix (or the whole text). Cover every finding the canary emits today: arr health / unreachable / no grab / queue error / queue stuck, overseerr stuck request / check failed, library free space, possible intrusion, Plex/Jellyfin update stopped or pinned, backup failed/stuck, qBittorrent share-limit action, VPN port (no port and mismatch), IPT ratio, torrents queued, private torrents owe seeding, cleanup stalled, `... check failed`/`retirement held` monitor errors (headline "Canary check broken", fix "read `journalctl -u pipeline-canary`"). Body per finding: `**headline** — detail · open N days` then `Fix: …` when known. Age shown only when ≥ 1 day (`open N days`) or ≥ 1 hour (`open N h`).

- [ ] **Step 4: Run** the new tests and the existing suite: `cd scripts && python3 -m unittest -v` → all PASS.

- [ ] **Step 5: Commit** `feat(canary): phone-readable alert messages with fixes and ages`.

### Task 2: `port_repair.py` — self-repair state machine

**Files:**
- Create: `scripts/port_repair.py`, `scripts/test_port_repair.py`

**Interfaces:**
- Produces:
  - `decide(state: dict | None, problem: str | None, now: float) -> tuple[dict, str]` — action is one of `"ok"`, `"wait"`, `"reconnect"`, `"restart"`, `"alert"`; state `{"misses": int, "reconnect_at": float, "restart_at": float}`.
  - `repair(action: str, run: Callable[[list[str]], str], check: Callable[[], str | None], sleep=time.sleep, clock=time.time) -> bool` — performs the action, then polls `check()` (returns the problem or `None`) every 10 s until it is `None` or the deadline (180 s reconnect, 300 s restart) passes.
  - `RECONNECT_CMDS`: `docker exec gluetun wget -q -O - --method=PUT --header=Content-Type:application/json --body-data={"status":"stopped"} http://127.0.0.1:8000/v1/vpn/status`, then the same with `running`. `RESTART_CMDS`: `docker restart gluetun`, then `docker restart qbittorrent` (gluetun first, per CLAUDE.md).

- [ ] **Step 1: Write failing tests:**
  - `test_healthy_resets`: problem `None` → `"ok"`, misses 0.
  - `test_first_miss_waits`: first problem → `"wait"`.
  - `test_escalation`: misses 1 → `"reconnect"`, next → `"restart"`, next → `"alert"`.
  - `test_no_repair_loop`: after reconnect and restart within 6 h, every later miss → `"alert"`; at +6 h 1 s a reconnect is allowed again.
  - `test_missing_state`: `decide(None, problem, now)` → `"wait"`.
  - `test_repair_runs_in_order_and_verifies`: fake `run` records commands; `check` returns the problem twice then `None` → returns `True`; restart order is gluetun then qbittorrent.
  - `test_repair_gives_up_at_deadline`: `check` never clears, fake clock → returns `False` after 180 s for reconnect.

- [ ] **Step 2: Run** `python3 -m unittest test_port_repair -v` → FAIL.
- [ ] **Step 3: Implement** with injected `run`/`check`/`sleep`/`clock` so tests do no I/O.
- [ ] **Step 4: Run** full suite → PASS.
- [ ] **Step 5: Commit** `feat(canary): reconnect the VPN when its forwarded port is lost`.

### Task 3: Wire the canary

**Files:**
- Modify: `scripts/pipeline-canary.py` (port check ~L285-297; `discord`, `maybe_weekly_summary`, delivery block ~L480-571)

**Interfaces:**
- Consumes: everything Task 1 and 2 produce; `monitor_state["pipeline_open"]`, `monitor_state["port_repair"]`.

- [ ] **Step 1:** Port check: after the 60 s recheck, `decide(...)`. `"wait"`/`"reconnect"`/`"restart"` → the finding is withheld from alerts; for `reconnect`/`restart` (not in report mode) call `repair`; success queues an #fyi event `🔧 VPN port forward was lost; <reconnected the VPN | restarted gluetun and qBittorrent> and it is back`. `"alert"` → append the finding (its rule's fix says repair already failed). An exception in repair → `monitor_errors`.
- [ ] **Step 2:** Replace `discord()` with `alerting.post` via `webhooks(ENV_FILE)`. Pipeline findings → `track_open`; send `alert_messages` when a key is new or the daily repeat is due (keep `pipeline_signature`/`pipeline_sent` dedupe); `resolved_message` → #fyi. Tracker events: `recovery:` and `retirement:` → #fyi, others → #alerts, each formatted `🔴 <headline>` / `🔵 FYI · …`. Weekly check-in → #fyi. Delivery failure anywhere still marks the run undelivered (heartbeat down).
- [ ] **Step 3:** Verify on the host without posting: copy the changed scripts to a temp dir and run `python3 pipeline-canary.py --report` from it with `CANARY_TRACKER_STATE` pointing at a copy of the live state → exits 0, prints findings, posts nothing, repairs nothing.
- [ ] **Step 4: Commit** `feat(canary): route alerts to #alerts and news to #fyi`.

### Task 4: Re-point Kuma, the arr apps and Watchtower

**Files:**
- Modify: `scripts/setup-alerting.py` (idempotent upsert of two connections), `docker-compose.yml` (watchtower env), host `.env`.

- [ ] **Step 1:** `.env`: add `DISCORD_FYI_WEBHOOK` = Kuma notification 1's current URL (the old #general); append `username=Ratatoskr&splitlines=no` to `WATCHTOWER_NOTIFICATION_URL` if it lacks them. Back up `.env` to `.local/` first.
- [ ] **Step 2:** Kuma notification 1: `discordWebhookUrl` = alerts URL, `discordUsername` = `Heimdall` (node + sqlite inside `uptime-kuma`, as the canary already does read-only).
- [ ] **Step 3:** `setup-alerting.py`: read both webhooks from `.env`; upsert `Discord - Health Alerts` (alerts URL, `Heimdall`, `onHealthRestored: False`, rest unchanged) and `Discord - FYI` (fyi URL, `Ratatoskr`, only `onHealthRestored: True`). Dry run, then `--apply`; rerun shows "already configured".
- [ ] **Step 4:** Watchtower compose env: `WATCHTOWER_NOTIFICATIONS_HOSTNAME=yggdrasil`, `WATCHTOWER_NOTIFICATION_SKIP_TITLE=true`, `WATCHTOWER_NOTIFICATION_TEMPLATE` listing `🔵 FYI · <name> updated` per updated container, `⚠️ <name> update failed: <error>` per failed one, and `<n> image(s) waiting for a manual update` for stale. `docker compose up -d watchtower`; check the startup log for template errors.
- [ ] **Step 5: Commit** `feat(alerts): send Kuma and arr alerts to #alerts, Watchtower to #fyi`.

### Task 5: Deploy, prove, document

- [ ] **Step 1:** `git push`, `git pull` on the host, `install -m 644` `alerting.py port_repair.py tracker_health.py pipeline-canary.py setup-alerting.py` to `~/`.
- [ ] **Step 2:** Send one test message per channel (Heimdall and Ratatoskr) using `alerting.post`, saying it is a test.
- [ ] **Step 3:** Run `systemctl start pipeline-canary.service`; journal shows a clean run and `heartbeat sent`.
- [ ] **Step 4:** Docs: CLAUDE.md Monitoring section (two channels, webhooks in `.env`, port self-repair and its limits); incident entry in `.local/pi-issue-history.md` (Nov 12-23 port outage, Dec 1 blip, the change).
- [ ] **Step 5: Commit and push** `docs(agents): two alert channels and VPN port self-repair`.
