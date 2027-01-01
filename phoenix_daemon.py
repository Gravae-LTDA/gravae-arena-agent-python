#!/usr/bin/env python3
"""
Phoenix Daemon v1.15.0
Self-healing module for Gravae Arena Agent

Features:
- Service Guardian: Monitors and restarts failed services
- Connectivity Sentinel: Tracks internet connectivity with escalating recovery
- DHCP Fallback (nmcli + dhcpcd): After 2h offline on a static IP, switch to DHCP
  to recover from network reconfigurations; auto-revert if it doesn't help.
- Safe Reboot: After 4h offline, reboot up to 3x/day with boot-loop protection
- Alert Queue: Stores alerts offline, syncs when back online
- Persistent Logging: Structured logs with rotation

SAFETY GUARDS:
- DHCP fallback: max 1 attempt per 24h (persisted across reboots), kill-switch
  honored at /etc/gravae/no_network_change, auto-revert on failure.
- Reboot escalation: only after 4h offline, max 3/day, uptime > 5min.
- Network config edits (nmcli/dhcpcd) backup the previous state before touching it.
"""

import os
import re
import sys
import glob
import json
import time
import uuid
import re
import socket
import sqlite3
import subprocess
import threading
import signal
from datetime import datetime, timedelta
from pathlib import Path
import logging
from logging.handlers import RotatingFileHandler

# === Configuration ===
VERSION = "1.21.0"
LOG_DIR = Path("/var/log/gravae")
LOG_FILE = LOG_DIR / "phoenix.log"
ALERT_DB = LOG_DIR / "alerts.db"
NETWORK_BACKUP_DIR = LOG_DIR / "network_backup"
CONFIG_PATH = Path("/etc/gravae/device.json")
DHCPCD_CONF = Path("/etc/dhcpcd.conf")

# Timing configuration (in seconds)
CHECK_INTERVAL = 120  # Check every 2 minutes
CONNECTIVITY_CHECK_INTERVAL = 60  # Check connectivity every minute
SERVICE_RESTART_MAX_ATTEMPTS = 3
SERVICE_RESTART_COOLDOWN = 300  # 5 minutes between restart attempts
SERVICE_RESTART_RESET_WINDOW = 3600  # sem tentativa há 1h → contador volta a zero


def decay_restart_attempts(attempts, last_attempt, now):
    """Zera o contador de tentativas quando a última foi há mais de RESET_WINDOW.

    Antes o contador só zerava quando o serviço caía e voltava (transição da porta).
    Um restart por frozen-stream é rápido e a porta 8080 nunca chega a cair, então
    depois de 3 congelamentos (mesmo com horas entre eles) o phoenix ficava para
    sempre em "exceeded max restart attempts" e parava de agir até o próximo boot
    (AAB Rasp 3, 05/11/2026: congelou 04:38 e a Pi travou 05:01 sem restart)."""
    if attempts and now - last_attempt > SERVICE_RESTART_RESET_WINDOW:
        return 0, last_attempt
    return attempts, last_attempt

# Escalation thresholds (in minutes)
ESCALATION_RESTART_CLOUDFLARED = 30  # Restart cloudflared service
ESCALATION_RESTART_NETWORKING = 60   # Restart networking services (no config changes)
ESCALATION_DHCP_FALLBACK = 120       # Try DHCP fallback after 2 hours offline
ESCALATION_REBOOT = 240              # Reboot system after 4 hours without internet
MAX_REBOOTS_PER_DAY = 3              # Maximum reboots in a 24-hour window
MIN_UPTIME_BEFORE_REBOOT = 300       # 5 minutes: don't reboot if system just booted (prevents boot loops)
REBOOT_STATE_FILE = LOG_DIR / "reboot_state.json"
NETWORK_BACKUP_FILE = Path("/etc/gravae/network-backup.json")
NETWORK_CHANGE_KILLSWITCH = Path("/etc/gravae/no_network_change")
DHCP_FALLBACK_STATE_FILE = LOG_DIR / "dhcp_fallback_state.json"
DHCP_FALLBACK_COOLDOWN_HOURS = 24  # Anti boot-loop: at most 1 dhcp fallback per 24h
DHCPCD_BACKUP = Path("/etc/dhcpcd.conf.gravae-backup")

# Shinobi directories (try both common locations)
SHINOBI_DIRS = [Path("/home/Shinobi"), Path("/opt/shinobi")]

# PM2: Shinobi's canonical PM2 lives as root under a single PM2_HOME.
# Running pm2 without a fixed PM2_HOME, or as the arena user (`sudo -u <user> pm2`),
# spawns a SECOND PM2 God daemon under a different home (e.g. /home/<user>/.pm2).
# Those stray daemons are the root cause of Bug6 (multiple pm2 daemons): they hold
# orphan camera/cron processes and break resurrection on reboot. Always pin root + this home.
PM2_HOME = "/root/.pm2"

def _pm2_env():
    """Environment for every pm2 subprocess call: pin root's canonical PM2_HOME."""
    return {**os.environ, "PM2_HOME": PM2_HOME, "HOME": "/root"}

# Connectivity check targets
# Só IP literal, nunca hostname: nome dual-stack resolve por IPv6 e esconde a
# perda de rota IPv4 -- que é o que de fato derruba tunel, pitunnel e cameras.
PING_TARGETS = ["8.8.8.8", "1.1.1.1", "208.67.222.222"]
TCP4_TARGETS = [("1.1.1.1", 443), ("8.8.8.8", 53), ("208.67.222.222", 443)]

# Services to monitor
SERVICES = {
    "gravae-agent": {"critical": True, "port": 8888},
    "cloudflared": {"critical": True, "port": None},
    "gravae-buttons": {"critical": True, "port": None, "alert_only": True},  # Alert but don't auto-restart
    "shinobi": {"critical": True, "port": 8080, "pm2": True, "pm2_names": ["camera", "cron"]},  # Shinobi via pm2
    "mariadb": {"critical": True, "port": 3306},  # MariaDB database server
}

# Conexão DIRECT (instalação pelo OPS sem PiTunnel/Cloudflare): o canal da Pi
# é a VPN WireGuard (wg-quick@wg0), não existe cloudflared. Vigiar cloudflared
# aqui geraria "Service cloudflared is down" eterno, restart de serviço que não
# existe e setup "incompleto" (watchdog desligado).
WG_UNIT = "wg-quick@wg0"
WG_CONF = Path("/etc/wireguard/wg0.conf")


def is_direct_connection():
    """device.json marca connectionMode=DIRECT; sem a marca, wg0 sem cloudflared instalado."""
    try:
        if json.loads(Path("/etc/gravae/device.json").read_text()).get("connectionMode") == "DIRECT":
            return True
    except Exception:
        pass
    try:
        if not WG_CONF.exists():
            return False
        units = subprocess.run(["systemctl", "list-unit-files", "cloudflared.service"],
                               capture_output=True, text=True, timeout=10).stdout
        return "cloudflared.service" not in units
    except Exception:
        return False


DIRECT_CONNECTION = is_direct_connection()
if DIRECT_CONNECTION:
    SERVICES.pop("cloudflared", None)
    SERVICES[WG_UNIT] = {"critical": True, "port": None}


def has_alarm_input():
    """Arena de alarm input: o aperto chega pela câmera (FTP), não existe gravae-buttons.
    Vigiá-lo gerava "Service gravae-buttons found down on startup" crítico a cada
    partida do phoenix (FitSoccer, 30/10/2026). A marca vem do device.json."""
    try:
        return json.loads(Path("/etc/gravae/device.json").read_text()).get("hasAlarmInput") is True
    except Exception:
        return False


if has_alarm_input():
    SERVICES.pop("gravae-buttons", None)

# Webhook configuration
WEBHOOK_SECRET = "b36d1655-99ea-45b1-a627-984eb7e376a9"
WEBHOOK_URLS = {
    "gravae": "https://api.gravae.io/webhooks/phoenix/incidents",
    "replayme": "https://api.replayme.io/webhooks/phoenix/incidents",
}
WEBHOOK_SEND_INTERVAL = 300  # Send pending alerts every 5 minutes
WEBHOOK_MAX_RETRIES = 3
WEBHOOK_TIMEOUT = 10

# Resource thresholds
TEMP_WARNING = 70  # Celsius
TEMP_CRITICAL = 80
DISK_WARNING = 85  # Percent
DISK_CRITICAL = 95
MEMORY_WARNING = 85
MEMORY_CRITICAL = 95
VOLTAGE_LOW = 4.63  # Volts - RPi hardware undervoltage threshold (firmware-defined)

# Internet: o que importa pra nós é o UPLOAD (live + clipes sobem da Pi).
# Mali (10/10/2026): o teste era só de download e nem rodava no Debian 13
# (speedtest-cli ausente, pip bloqueado pela PEP 668) → nunca alertava.
DOWNLOAD_SLOW_MBPS = 30.0
DOWNLOAD_VERY_SLOW_MBPS = 10.0
UPLOAD_SLOW_MBPS = 10.0
UPLOAD_VERY_SLOW_MBPS = 5.0
SPEED_TEST_FILE = "/tmp/gravae_speed_test.json"
CF_SPEED_DOWN_URL = "https://speed.cloudflare.com/__down?bytes=25000000"
CF_SPEED_UP_URL = "https://speed.cloudflare.com/__up"
CF_SPEED_UP_BYTES = 10_000_000

# === Logging Setup ===
def setup_logging():
    LOG_DIR.mkdir(parents=True, exist_ok=True)

    logger = logging.getLogger("phoenix")
    logger.setLevel(logging.DEBUG)

    # File handler with rotation (10MB, keep 7 files)
    file_handler = RotatingFileHandler(
        LOG_FILE, maxBytes=10*1024*1024, backupCount=7
    )
    file_handler.setLevel(logging.DEBUG)

    # Console handler
    console_handler = logging.StreamHandler()
    console_handler.setLevel(logging.INFO)

    # JSON formatter for file
    class JsonFormatter(logging.Formatter):
        def format(self, record):
            log_obj = {
                "timestamp": datetime.now().isoformat(),
                "level": record.levelname,
                "module": record.name,
                "message": record.getMessage(),
            }
            if hasattr(record, "extra"):
                log_obj.update(record.extra)
            return json.dumps(log_obj)

    file_handler.setFormatter(JsonFormatter())
    console_handler.setFormatter(logging.Formatter(
        "[%(asctime)s] %(levelname)s: %(message)s", "%H:%M:%S"
    ))

    logger.addHandler(file_handler)
    logger.addHandler(console_handler)

    return logger

log = setup_logging()

# === Alert Database ===
class AlertQueue:
    def __init__(self, db_path=ALERT_DB):
        self.db_path = db_path
        self._init_db()

    def _init_db(self):
        conn = sqlite3.connect(self.db_path)
        conn.execute('''
            CREATE TABLE IF NOT EXISTS alerts (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                type TEXT NOT NULL,
                severity TEXT NOT NULL,
                message TEXT NOT NULL,
                details TEXT,
                synced INTEGER DEFAULT 0,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
        ''')
        conn.commit()
        conn.close()

    def add(self, alert_type, severity, message, details=None):
        conn = sqlite3.connect(self.db_path)
        conn.execute(
            "INSERT INTO alerts (timestamp, type, severity, message, details) VALUES (?, ?, ?, ?, ?)",
            (datetime.now().isoformat(), alert_type, severity, message, json.dumps(details) if details else None)
        )
        conn.commit()
        conn.close()
        log.info(f"Alert queued: [{severity}] {alert_type} - {message}")

    def get_pending(self, limit=100):
        conn = sqlite3.connect(self.db_path)
        cursor = conn.execute(
            "SELECT id, timestamp, type, severity, message, details FROM alerts WHERE synced = 0 ORDER BY id LIMIT ?",
            (limit,)
        )
        alerts = []
        for row in cursor:
            alerts.append({
                "id": row[0],
                "timestamp": row[1],
                "type": row[2],
                "severity": row[3],
                "message": row[4],
                "details": json.loads(row[5]) if row[5] else None
            })
        conn.close()
        return alerts

    def mark_synced(self, alert_ids):
        if not alert_ids:
            return
        conn = sqlite3.connect(self.db_path)
        placeholders = ",".join("?" * len(alert_ids))
        conn.execute(f"UPDATE alerts SET synced = 1 WHERE id IN ({placeholders})", alert_ids)
        conn.commit()
        conn.close()

    def cleanup_old(self, days=30):
        conn = sqlite3.connect(self.db_path)
        cutoff = (datetime.now() - timedelta(days=days)).isoformat()
        conn.execute("DELETE FROM alerts WHERE synced = 1 AND timestamp < ?", (cutoff,))
        conn.commit()
        conn.close()

alerts = AlertQueue()

# === Offline Event Tracker ===
# Persists (start_at, end_at, cause) transitions so OPS can show
# "historico de offline" on the ticket Device tab. Causes:
#   - power:   Pi was off. Detected when Phoenix starts up and finds an
#              open event still in the DB → we only get here if the process
#              died without a clean shutdown, which for a Pi basically means
#              power loss. Also classifies events that span a boot.
#   - network: Pi stayed up but lost connectivity (ping/http to external
#              targets failed). Detected via ConnectivitySentinel transitions.
#   - unknown: fallback when we can't classify.
class OfflineEventTracker:
    def __init__(self, db_path=ALERT_DB):
        self.db_path = db_path
        self._init_db()
        self._close_dangling_as_power()

    def _init_db(self):
        conn = sqlite3.connect(self.db_path)
        conn.execute('''
            CREATE TABLE IF NOT EXISTS offline_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                start_at TEXT NOT NULL,
                end_at TEXT,
                cause TEXT NOT NULL DEFAULT 'unknown',
                evidence TEXT,
                created_at TEXT DEFAULT CURRENT_TIMESTAMP
            )
        ''')
        conn.commit()
        conn.close()

    def _close_dangling_as_power(self):
        # Phoenix just booted. Any offline_event with end_at=NULL was
        # left open by the previous process → Pi rebooted → assume power.
        try:
            conn = sqlite3.connect(self.db_path)
            cur = conn.execute(
                "SELECT id, start_at FROM offline_events WHERE end_at IS NULL"
            )
            rows = cur.fetchall()
            if rows:
                now_iso = datetime.now().isoformat()
                evidence = f"phoenix restart detected at {now_iso}; end inferred"
                conn.execute(
                    "UPDATE offline_events SET end_at = ?, cause = 'power', "
                    "evidence = COALESCE(evidence || ' | ', '') || ? "
                    "WHERE end_at IS NULL",
                    (now_iso, evidence),
                )
                conn.commit()
                for row_id, start_at in rows:
                    log.info(f"[offline-tracker] closed dangling event id={row_id} "
                             f"start={start_at} as cause=power")
            conn.close()
        except Exception as e:
            log.debug(f"[offline-tracker] _close_dangling_as_power error: {e}")

    def mark_offline(self, evidence=""):
        # Idempotent: only inserts if there isn't an already-open event.
        try:
            conn = sqlite3.connect(self.db_path)
            cur = conn.execute(
                "SELECT id FROM offline_events WHERE end_at IS NULL LIMIT 1"
            )
            if cur.fetchone() is None:
                conn.execute(
                    "INSERT INTO offline_events (start_at, cause, evidence) "
                    "VALUES (?, 'network', ?)",
                    (datetime.now().isoformat(), evidence or "connectivity probe failed"),
                )
                conn.commit()
                log.info("[offline-tracker] offline event opened (cause=network)")
            conn.close()
        except Exception as e:
            log.debug(f"[offline-tracker] mark_offline error: {e}")

    def mark_online(self):
        try:
            conn = sqlite3.connect(self.db_path)
            conn.execute(
                "UPDATE offline_events SET end_at = ? WHERE end_at IS NULL",
                (datetime.now().isoformat(),),
            )
            conn.commit()
            conn.close()
            log.info("[offline-tracker] offline event closed (connectivity restored)")
        except Exception as e:
            log.debug(f"[offline-tracker] mark_online error: {e}")

    def list_events(self, days=10):
        days = max(1, min(30, int(days)))
        try:
            conn = sqlite3.connect(self.db_path)
            cutoff = (datetime.now() - timedelta(days=days)).isoformat()
            cursor = conn.execute(
                "SELECT start_at, end_at, cause, evidence FROM offline_events "
                "WHERE start_at >= ? ORDER BY id DESC",
                (cutoff,),
            )
            events = []
            for start_at, end_at, cause, evidence in cursor:
                duration = None
                if end_at:
                    try:
                        duration = (datetime.fromisoformat(end_at)
                                    - datetime.fromisoformat(start_at)).total_seconds()
                    except Exception:
                        duration = None
                events.append({
                    "startAt": start_at,
                    "endAt": end_at,
                    "durationSeconds": duration,
                    "cause": cause or "unknown",
                    "evidence": evidence,
                })
            conn.close()
            return events
        except Exception as e:
            log.debug(f"[offline-tracker] list_events error: {e}")
            return []

    def cleanup_old(self, days=60):
        try:
            conn = sqlite3.connect(self.db_path)
            cutoff = (datetime.now() - timedelta(days=days)).isoformat()
            conn.execute(
                "DELETE FROM offline_events WHERE end_at IS NOT NULL AND end_at < ?",
                (cutoff,),
            )
            conn.commit()
            conn.close()
        except Exception as e:
            log.debug(f"[offline-tracker] cleanup_old error: {e}")

offline_tracker = OfflineEventTracker()

# === Service Guardian ===
class ServiceGuardian:
    def __init__(self):
        self.restart_attempts = {}  # service -> (count, last_attempt)
        self.service_status = {}
        self._http_fail_count = {}  # service -> consecutive HTTP-health failures (TCP up, HTTP hung)

    def check_service_systemd(self, service_name):
        try:
            result = subprocess.run(
                ["systemctl", "is-active", service_name],
                capture_output=True, text=True, timeout=10
            )
            return result.stdout.strip() == "active"
        except:
            return False

    def check_port(self, port):
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5)
            result = sock.connect_ex(("localhost", port))
            sock.close()
            return result == 0
        except:
            return False

    def _shinobi_db_base(self):
        """mysql base cmd for the ccio DB, or None. Reuses conf.json db creds."""
        for p in ("/home/Shinobi/conf.json", "/opt/shinobi/conf.json"):
            try:
                with open(p) as f:
                    db = json.load(f).get("db", {})
                if db:
                    return ["mysql", "-N", "-B",
                            "-u", db.get("user", "majesticflame"),
                            f"-p{db.get('password', '')}",
                            "-h", db.get("host", "127.0.0.1"),
                            db.get("database", "ccio")]
            except Exception:
                pass
        return None

    def _shinobi_ffmpeg_binary(self):
        """The ffmpeg Shinobi actually runs.

        conf.json `ffmpegDir` may point to a bundled static build (e.g. 4.2.1 on a
        Debian 12/13 host whose system ffmpeg is 5.x/7.x). Reading /usr/bin/ffmpeg
        there picks the wrong timeout flag and every monitor goes to Died.
        Mirrors gravae_agent._get_shinobi_ffmpeg_binary."""
        for p in ("/home/Shinobi/conf.json", "/opt/shinobi/conf.json"):
            try:
                with open(p) as f:
                    d = (json.load(f).get("ffmpegDir") or "").strip()
            except Exception:
                continue
            if d:
                cand = os.path.join(d, "ffmpeg") if os.path.isdir(d) else d
                if os.path.isfile(cand) and os.access(cand, os.X_OK):
                    return cand
            break
        return "ffmpeg"

    def _ffmpeg_major(self):
        """Major version of Shinobi's ffmpeg, or None when it can't be read."""
        try:
            out = subprocess.run([self._shinobi_ffmpeg_binary(), "-version"],
                                 capture_output=True, text=True, timeout=8).stdout
            m = re.search(r"ffmpeg version n?(\d+)\.", out)
            return int(m.group(1)) if m else None
        except Exception:
            return None

    def ensure_rtsp_timeout(self):
        """Add an RTSP read timeout to monitors that lack one.

        ffmpeg 7 removed `-stimeout`; without a timeout, when the RTSP stream
        stalls ffmpeg FREEZES on the last frame and never reconnects, so every
        recording is the same frozen clip. `-timeout` (ffmpeg>=5) / `-stimeout`
        (ffmpeg 4) makes it detect the stall and reconnect. Idempotent: also
        covers newly-created monitors, so provisioning gaps self-heal."""
        base = self._shinobi_db_base()
        if not base:
            return 0
        major = self._ffmpeg_major()
        if major is None:
            # Guessing is worse than doing nothing: the wrong flag kills every
            # monitor (Died) on the next restart.
            log.warning("[rtsp-timeout] ffmpeg version unreadable; skipping")
            return 0
        flag = "-timeout" if major >= 5 else "-stimeout"
        val = flag + " 10000000"
        try:
            rows = subprocess.run(
                base + ["-e", "SELECT mid, COALESCE(JSON_UNQUOTE(JSON_EXTRACT(details,'$.cust_input')),'') FROM Monitors WHERE mode='start';"],
                capture_output=True, text=True, timeout=12).stdout
            # rstrip só da quebra de linha: .strip() comia o TAB final da última
            # linha quando o cust_input estava vazio (o caso que mais precisa) e
            # o monitor era pulado por len(parts) < 2.
        except Exception:
            return 0
        changed = 0
        for line in rows.rstrip("\n").splitlines():
            parts = line.split("\t")
            if len(parts) < 2:
                continue
            mid, cust = parts[0], parts[1]
            if "-timeout" in cust or "-stimeout" in cust or "'" in mid:
                continue
            new = (cust + " " + val).strip()
            try:
                subprocess.run(
                    base + ["-e", "UPDATE Monitors SET details=JSON_SET(details,'$.cust_input',%r) WHERE mid=%r;" % (new, mid)],
                    capture_output=True, text=True, timeout=12)
                changed += 1
            except Exception:
                pass
        if changed:
            log.warning("[rtsp-timeout] added '%s' to %d monitor(s) missing it; restarting camera" % (val, changed))
            try:
                self.restart_pm2_process("shinobi")
            except Exception:
                pass
        return changed

    def check_frozen_streams(self):
        """Restart camera when ALL HLS streams are frozen while Shinobi is up.

        Safety net for the ffmpeg RTSP-freeze: if the s.m3u8 files stop updating,
        the streams (and every recording) are frozen. Requires the FRESHEST
        stream to also be stale, so a single offline camera never triggers it."""
        try:
            if not self.check_port(8080):
                return  # Shinobi itself down → handled by the service check
            m3u8s = list(Path("/dev/shm/streams").glob("*/*/s.m3u8"))
            if not m3u8s:
                return
            now = time.time()
            freshest = min(now - p.stat().st_mtime for p in m3u8s)
            if freshest > 240:
                log.warning("[frozen-stream] all %d HLS streams stale (freshest %ds) — restarting camera"
                            % (len(m3u8s), int(freshest)))
                self.restart_pm2_process("shinobi")
        except Exception as e:
            log.debug("check_frozen_streams error: %s" % e)

    def check_shinobi(self):
        # Shinobi runs via pm2, check port 8080
        return self.check_port(8080)

    def _http_health(self, port, timeout=8):
        """Return True if an HTTP GET to localhost:port returns an HTTP status line
        within `timeout`. Distinguishes a healthy web server (responds) from a
        'zombie' where the TCP listener still accepts connections but the HTTP
        handler is hung — e.g. Shinobi's knex/DB pool exhausted: button presses
        hit a dead 8080 and nothing records, yet check_port() (a bare TCP connect)
        succeeds because the socket is accepted. Any HTTP response (even 3xx/4xx)
        means the handler is alive; only a full hang (timeout) counts as unhealthy.
        Fail-closed on errors is fine here: callers require 2 consecutive failures
        before acting, so a transient blip never triggers a restart."""
        try:
            with socket.create_connection(("localhost", port), timeout=timeout) as s:
                s.settimeout(timeout)
                s.sendall(b"GET / HTTP/1.0\r\nHost: localhost\r\n\r\n")
                data = s.recv(64)
                return data.startswith(b"HTTP/")
        except Exception:
            return False

    def _get_arena_user(self):
        """Detect the arena user (gravae or replayme) from device config or home dirs."""
        try:
            if CONFIG_PATH.exists():
                config = json.loads(CONFIG_PATH.read_text())
                return config.get("arenaUser", "gravae")
        except:
            pass
        if Path("/home/replayme").exists():
            return "replayme"
        return "gravae"

    def _run_pm2_jlist(self):
        """Run `pm2 jlist` as root under the canonical PM2_HOME.

        Never falls back to `sudo -u <arena_user> pm2`: that spawns a second PM2
        God daemon under /home/<user>/.pm2 just to list — the root cause of Bug6
        (multiple pm2 daemons). Stray daemons are cleaned by _cleanup_duplicate_pm2_daemons()."""
        try:
            result = subprocess.run(
                ["pm2", "jlist"],
                capture_output=True, text=True, timeout=10,
                env=_pm2_env()
            )
            if result.returncode == 0 and result.stdout.strip():
                procs = json.loads(result.stdout)
                if procs:
                    return procs
        except Exception:
            pass
        return []

    def check_pm2_process(self, service_name):
        """Check if PM2 processes for a service are running.
        Uses pm2_names from SERVICES config to find the correct process names.
        Checks both root and arena user PM2 instances."""
        try:
            processes = self._run_pm2_jlist()
            if not processes:
                return False
            pm2_names = SERVICES.get(service_name, {}).get("pm2_names", [service_name])
            for target_name in pm2_names:
                found = False
                for proc in processes:
                    if proc.get("name", "").lower() == target_name.lower():
                        if proc.get("pm2_env", {}).get("status") == "online":
                            found = True
                            break
                if not found:
                    return False
            return True
        except:
            pass
        return False

    def check_legacy_button_process(self):
        """Check if legacy botao.py is running (for older arenas)"""
        try:
            result = subprocess.run(
                ["pgrep", "-f", "botao.py"],
                capture_output=True, text=True, timeout=5
            )
            return result.returncode == 0 and result.stdout.strip() != ""
        except:
            return False

    def _find_shinobi_dir(self):
        """Find the Shinobi installation directory"""
        for d in SHINOBI_DIRS:
            if d.exists() and (d / "camera.js").exists():
                return d
        return None

    def _get_pm2_processes(self):
        """Get list of PM2 processes from the canonical root PM2_HOME."""
        return self._run_pm2_jlist()

    def _cleanup_duplicate_pm2_daemons(self):
        """Keep ONLY the canonical PM2 God daemon and kill every other one.

        Fixes Bug6 at the source. Duplicates come in two flavours, both handled here:
          - cross-home: spawned under /home/<user>/.pm2 by an old `sudo -u <user> pm2`
          - same-home orphan: a stale daemon left in /root/.pm2 after a socket reset
        The canonical daemon is the PID recorded in <PM2_HOME>/pm2.pid (the one PM2 is
        actually talking to). Everything else is stray and gets SIGKILLed."""
        canonical_pid = None
        try:
            with open(os.path.join(PM2_HOME, "pm2.pid")) as fh:
                canonical_pid = int(fh.read().strip())
        except Exception:
            canonical_pid = None
        try:
            result = subprocess.run(
                ["ps", "-eo", "pid,args"],
                capture_output=True, text=True, timeout=10
            )
        except Exception as e:
            log.debug(f"[pm2-dedup] ps failed: {e}")
            return
        daemons = []  # list of (pid, home)
        for line in result.stdout.splitlines():
            if "God Daemon" not in line or "PM2" not in line:
                continue
            try:
                pid = int(line.split(None, 1)[0])
            except Exception:
                continue
            home = None
            if line.rstrip().endswith(")") and "(" in line:
                home = line[line.rfind("(") + 1:line.rfind(")")].strip()
            daemons.append((pid, home))
        if len(daemons) <= 1:
            return
        # Decide the single daemon to KEEP.
        keep = None
        if canonical_pid and any(pid == canonical_pid for pid, _ in daemons):
            keep = canonical_pid
        else:
            root_ones = [pid for pid, home in daemons if home == PM2_HOME]
            keep = root_ones[0] if root_ones else daemons[0][0]
        killed = 0
        for pid, home in daemons:
            if pid == keep:
                continue
            try:
                os.kill(pid, signal.SIGKILL)
                killed += 1
                log.warning(f"[pm2-dedup] killed stray PM2 daemon pid={pid} home={home} (kept pid={keep})")
            except Exception as e:
                log.error(f"[pm2-dedup] failed to kill stray daemon pid={pid}: {e}")
        if killed:
            alerts.add(
                "pm2_duplicate_cleaned",
                "warning",
                f"Removed {killed} stray PM2 daemon(s), kept canonical pid={keep}",
                {"killed": killed}
            )

    def _free_port(self, port):
        """Kill whatever process is currently listening on the given TCP port.

        Used to clear an EADDRINUSE condition before a pm2 restart: when an
        orphaned/old listener still holds the port, the freshly-restarted process
        (e.g. camera.js on 8080) cannot bind and its web server stays dead while
        the process still looks 'online' to pm2 — the zombie-8080 trap that makes
        button presses hit a dead 8080 and never record.

        Only ever called after a normal restart already ran AND check_port() still
        failed, i.e. the service is genuinely down — so killing the holder is safe.
        Targets only the socket LISTENING on `port` (parsed from `ss -ltnp`); never
        a broad pkill. Fail-safe: any error (incl. `ss` missing) returns [] and the
        caller falls back to the pre-existing behaviour. Returns pids killed."""
        def _listener_pids():
            pids = set()
            try:
                out = subprocess.run(
                    ["ss", "-ltnp"], capture_output=True, text=True, timeout=10
                ).stdout
                for line in out.splitlines():
                    cols = line.split()
                    # local address is the 4th column on listening lines: e.g. *:8080
                    if len(cols) >= 4 and cols[3].endswith(f":{port}"):
                        pids.update(re.findall(r"pid=(\d+)", line))
            except Exception as e:
                log.error(f"_free_port({port}) ss error: {e}")
            return pids

        killed = []
        for pid in _listener_pids():
            try:
                subprocess.run(["kill", "-TERM", pid], capture_output=True, timeout=5)
                killed.append(pid)
            except Exception:
                pass
        if killed:
            time.sleep(2)
            # SIGKILL any survivor still holding the port
            for pid in _listener_pids():
                try:
                    subprocess.run(["kill", "-9", pid], capture_output=True, timeout=5)
                except Exception:
                    pass
        return killed

    def restart_pm2_process(self, service_name):
        """Restart PM2 processes for a service, with fallback to re-register if PM2 list is empty.
        Uses cooldown and max attempts like restart_service()."""
        now = time.time()
        attempts, last_attempt = self.restart_attempts.get(service_name, (0, 0))
        attempts, last_attempt = decay_restart_attempts(attempts, last_attempt, now)

        # Check cooldown
        if now - last_attempt < SERVICE_RESTART_COOLDOWN:
            log.debug(f"PM2 service {service_name} in cooldown, skipping restart")
            return False

        # Check max attempts
        if attempts >= SERVICE_RESTART_MAX_ATTEMPTS:
            log.warning(f"PM2 service {service_name} exceeded max restart attempts ({attempts})")
            alerts.add(
                "service_restart_failed",
                "critical",
                f"PM2 service {service_name} failed after {attempts} restart attempts",
                {"service": service_name, "attempts": attempts}
            )
            return False

        pm2_names = SERVICES.get(service_name, {}).get("pm2_names", [service_name])

        # Repair/prevent Bug6 before doing anything: remove any PM2 God daemon that
        # is NOT the canonical /root/.pm2 one, so we always act on a single daemon.
        self._cleanup_duplicate_pm2_daemons()

        processes = self._get_pm2_processes()
        registered_names = {p.get("name", "").lower() for p in processes}

        # Check if any of the expected PM2 processes are registered
        any_registered = any(n.lower() in registered_names for n in pm2_names)

        if any_registered:
            # Processes exist in PM2 — just restart them (always root + canonical PM2_HOME)
            log.info(f"Restarting PM2 processes for {service_name}: {pm2_names} (attempt {attempts + 1})")
            for pm2_name in pm2_names:
                try:
                    result = subprocess.run(
                        ["pm2", "restart", pm2_name],
                        capture_output=True, text=True, timeout=30,
                        env=_pm2_env()
                    )
                    if result.returncode != 0:
                        log.error(f"pm2 restart {pm2_name} failed: {result.stderr.strip()}")
                except Exception as e:
                    log.error(f"Error running pm2 restart {pm2_name}: {e}")
        else:
            # PM2 process list is empty or processes not registered — re-register from scratch.
            # Always register as root under the canonical PM2_HOME (never `sudo -u <user>`,
            # which would spawn a second God daemon under that user's home = Bug6).
            shinobi_dir = self._find_shinobi_dir()
            if not shinobi_dir:
                log.error(f"Cannot find Shinobi directory to re-register PM2 processes")
                self.restart_attempts[service_name] = (attempts + 1, now)
                return False

            log.warning(f"PM2 processes for {service_name} not registered, re-registering as root (attempt {attempts + 1})")

            for pm2_name in pm2_names:
                script = shinobi_dir / f"{pm2_name}.js"
                if not script.exists():
                    log.error(f"PM2 script not found: {script}")
                    continue
                try:
                    # CRITICAL: cwd must be shinobi_dir so PM2 saves pm_cwd=/home/Shinobi.
                    # Shinobi resolves s.location.languages from process.cwd(), so a wrong
                    # cwd (e.g. /opt/gravae-agent) makes camera.js crash loop trying to read
                    # /opt/gravae-agent/languages/en_CA.json.
                    result = subprocess.run(
                        ["pm2", "start", str(script), "--name", pm2_name],
                        capture_output=True, text=True, timeout=30,
                        cwd=str(shinobi_dir), env=_pm2_env()
                    )
                    if result.returncode != 0:
                        log.error(f"pm2 start {script} failed: {result.stderr.strip()}")
                    else:
                        log.info(f"PM2 process {pm2_name} registered from {script}")
                except Exception as e:
                    log.error(f"Error running pm2 start for {pm2_name}: {e}")

            # Save PM2 process list so it persists across reboots
            try:
                subprocess.run(["pm2", "save"], capture_output=True, timeout=10,
                               cwd=str(shinobi_dir), env=_pm2_env())
                log.info("PM2 process list saved")
            except Exception:
                log.warning("Failed to save PM2 process list")

        self.restart_attempts[service_name] = (attempts + 1, now)

        # Wait and verify
        time.sleep(5)
        port = SERVICES.get(service_name, {}).get("port")

        # EADDRINUSE guard: if this service exposes a port and that port is STILL
        # dead after a normal pm2 restart, an old/orphan listener is very likely
        # still holding it (camera.js zombie-8080). A plain `pm2 restart` cannot
        # recover from that — the new process fails to bind. Free the port (kill
        # the stuck listener) and restart once more. Reached only for port-based
        # pm2 services that stayed down, so killing the holder is safe.
        if port and not self.check_port(port):
            freed = self._free_port(port)
            if freed:
                log.warning(
                    f"PM2 service {service_name}: port {port} still down after restart "
                    f"(EADDRINUSE) — killed listener(s) {freed}, restarting"
                )
                for pm2_name in pm2_names:
                    try:
                        subprocess.run(
                            ["pm2", "restart", pm2_name],
                            capture_output=True, timeout=30, env=_pm2_env()
                        )
                    except Exception as e:
                        log.error(f"Error re-running pm2 restart {pm2_name}: {e}")
                time.sleep(5)

        if port and self.check_port(port):
            log.info(f"PM2 service {service_name} recovered successfully")
            alerts.add(
                "service_restarted",
                "info",
                f"PM2 service {service_name} was restarted",
                {"service": service_name, "attempt": attempts + 1}
            )
            return True
        elif self.check_pm2_process(service_name):
            log.info(f"PM2 service {service_name} processes online (port not yet ready)")
            return True
        else:
            log.error(f"PM2 service {service_name} failed to recover after attempt {attempts + 1}")
            return False

    def restart_service(self, service_name):
        now = time.time()
        attempts, last_attempt = self.restart_attempts.get(service_name, (0, 0))
        attempts, last_attempt = decay_restart_attempts(attempts, last_attempt, now)

        # Check cooldown
        if now - last_attempt < SERVICE_RESTART_COOLDOWN:
            log.debug(f"Service {service_name} in cooldown, skipping restart")
            return False

        # Check max attempts
        if attempts >= SERVICE_RESTART_MAX_ATTEMPTS:
            log.warning(f"Service {service_name} exceeded max restart attempts")
            alerts.add(
                "service_restart_failed",
                "critical",
                f"Service {service_name} failed after {attempts} restart attempts",
                {"service": service_name, "attempts": attempts}
            )
            return False

        log.info(f"Restarting service: {service_name} (attempt {attempts + 1})")

        try:
            subprocess.run(
                ["systemctl", "restart", service_name],
                capture_output=True, timeout=30
            )
            self.restart_attempts[service_name] = (attempts + 1, now)

            # Wait and verify
            time.sleep(5)
            if self.check_service_systemd(service_name):
                log.info(f"Service {service_name} restarted successfully")
                alerts.add(
                    "service_restarted",
                    "info",
                    f"Service {service_name} was restarted",
                    {"service": service_name, "attempt": attempts + 1}
                )
                return True
            else:
                log.error(f"Service {service_name} failed to restart")
                return False
        except Exception as e:
            log.error(f"Error restarting {service_name}: {e}")
            return False

    def check_all_services(self):
        status_changed = False

        for service_name, config in SERVICES.items():
            is_running = self.check_service_systemd(service_name)

            # Also check port if specified
            if config.get("port") and is_running:
                is_running = self.check_port(config["port"])

            prev_status = self.service_status.get(service_name)
            self.service_status[service_name] = is_running

            if prev_status is not None and prev_status != is_running:
                status_changed = True
                if is_running:
                    log.info(f"Service {service_name} is now running")
                    alerts.add("service_recovered", "info", f"Service {service_name} recovered")
                    # Reset restart attempts on recovery
                    self.restart_attempts[service_name] = (0, 0)
                else:
                    log.warning(f"Service {service_name} is down")
                    alerts.add("service_down", "warning", f"Service {service_name} is down")

            # Try to restart if not running
            if not is_running and config.get("critical", False):
                self.restart_service(service_name)

        return self.service_status

    def check_all_services_v2(self):
        """Enhanced service check with pm2 and alert-only support"""
        status_changed = False

        for service_name, config in SERVICES.items():
            is_running = False

            # Check based on service type
            if config.get("pm2"):
                # PM2 service (like Shinobi): the PORT is authoritative. A pm2
                # process that shows "online" but whose port is dead (EADDRINUSE /
                # crashed HTTP listener) is the recurring Shinobi "zombie" — the
                # web server on 8080 is gone even though camera.js is still up.
                # The old code fell back to check_pm2_process when the port was
                # down, which reported the zombie as "running" and BLOCKED the
                # auto-restart (restart_pm2_process was never called). Trust the
                # port: if it's down, restart. Only use the process check when the
                # service has no port to probe. restart_pm2_process already handles
                # zombie (restart), missing process (re-register) and Bug6
                # (duplicate PM2 daemons), so this alone closes the loop.
                port = config.get("port")
                if port:
                    is_running = self.check_port(port)
                    # Zombie-web guard (complements the EADDRINUSE case above): the
                    # TCP port can be up while the HTTP handler is hung (Shinobi
                    # knex/DB pool exhausted). check_port() can't tell these apart.
                    # If TCP is up but HTTP stays unresponsive for 2 CONSECUTIVE
                    # checks, treat the service as down so it gets restarted.
                    # Requiring two cycles (not one) avoids restarting a healthy
                    # Shinobi that is merely busy for a single check — a false
                    # restart mid-game is worse than the rare zombie.
                    if is_running:
                        if self._http_health(port):
                            self._http_fail_count[service_name] = 0
                        else:
                            n = self._http_fail_count.get(service_name, 0) + 1
                            self._http_fail_count[service_name] = n
                            if n >= 2:
                                log.warning(
                                    f"{service_name}: port {port} accepts TCP but HTTP "
                                    f"unresponsive x{n} — treating as down (hung-web zombie)"
                                )
                                is_running = False
                else:
                    is_running = self.check_pm2_process(service_name)
            elif service_name == "gravae-buttons":
                # Button service - check both possible systemd names, then legacy botao.py
                is_running = self.check_service_systemd(service_name)
                if not is_running:
                    is_running = self.check_service_systemd("gravae-button-daemon")
                if not is_running:
                    # Check for legacy botao.py process (older arenas)
                    is_running = self.check_legacy_button_process()
            elif config.get("port"):
                # Service with port check
                is_running = self.check_service_systemd(service_name) and self.check_port(config["port"])
            else:
                # Regular systemd service
                is_running = self.check_service_systemd(service_name)

            prev_status = self.service_status.get(service_name)
            self.service_status[service_name] = is_running

            # Check for status changes
            if prev_status is None and not is_running:
                # First check after startup — service already down
                severity = "critical" if config.get("critical") else "warning"
                log.warning(f"Service {service_name} found down on startup")
                alerts.add("service_down", severity, f"Service {service_name} found down on startup")
                status_changed = True
            elif prev_status is not None and prev_status != is_running:
                status_changed = True
                if is_running:
                    log.info(f"Service {service_name} is now running")
                    alerts.add("service_recovered", "info", f"Service {service_name} recovered")
                    self.restart_attempts[service_name] = (0, 0)
                else:
                    severity = "critical" if config.get("critical") else "warning"
                    log.warning(f"Service {service_name} is down")
                    alerts.add("service_down", severity, f"Service {service_name} is down")

            # Try to restart if not running and not alert-only
            if not is_running and config.get("critical") and not config.get("alert_only"):
                if config.get("pm2"):
                    self.restart_pm2_process(service_name)
                else:
                    self.restart_service(service_name)

        return self.service_status

# === Shinobi Monitor Watcher ===
class ShinobiMonitorWatcher:
    def __init__(self):
        self.monitor_status = {}  # mid -> status
        self.shinobi_config = None
        self._load_shinobi_config()

    def _load_shinobi_config(self):
        """Load Shinobi credentials from device config or conf.json"""
        try:
            # Try to get from device config
            if CONFIG_PATH.exists():
                config = json.loads(CONFIG_PATH.read_text())
                self.shinobi_config = {
                    "groupKey": config.get("shinobiGroupKey"),
                    "apiKey": config.get("shinobiApiKey"),
                }

            # If not in device config, try to read from Shinobi database
            if not self.shinobi_config or not self.shinobi_config.get("apiKey"):
                self._load_from_shinobi_db()

        except Exception as e:
            log.debug(f"Failed to load Shinobi config: {e}")

    def _load_from_shinobi_db(self):
        """Load Shinobi credentials from database"""
        try:
            # Read conf.json to get database credentials
            conf_paths = ["/home/Shinobi/conf.json", "/opt/shinobi/conf.json"]
            db_config = None

            for path in conf_paths:
                if os.path.exists(path):
                    with open(path, "r") as f:
                        conf = json.load(f)
                        db_config = conf.get("db", {})
                        break

            if not db_config:
                return

            # Get first user's group key and API key
            sql = "SELECT ke, code FROM API LIMIT 1;"
            result = subprocess.run([
                "mysql", "-N", "-B",
                "-u", db_config.get("user", "majesticflame"),
                f"-p{db_config.get('password', '')}",
                "-h", db_config.get("host", "localhost"),
                db_config.get("database", "ccio"),
                "-e", sql
            ], capture_output=True, text=True, timeout=10)

            if result.returncode == 0 and result.stdout.strip():
                parts = result.stdout.strip().split("\\t")
                if len(parts) >= 2:
                    self.shinobi_config = {
                        "groupKey": parts[0],
                        "apiKey": parts[1],
                    }

        except Exception as e:
            log.debug(f"Failed to load Shinobi config from DB: {e}")

    def get_monitors_status(self):
        """Get status of all Shinobi monitors"""
        if not self.shinobi_config or not self.shinobi_config.get("apiKey"):
            return None

        try:
            import urllib.request

            group_key = self.shinobi_config["groupKey"]
            api_key = self.shinobi_config["apiKey"]

            url = f"http://localhost:8080/{api_key}/monitor/{group_key}"
            req = urllib.request.Request(url)
            response = urllib.request.urlopen(req, timeout=10)
            monitors = json.loads(response.read().decode())

            return monitors

        except Exception as e:
            log.debug(f"Failed to get monitors status: {e}")
            return None

    def check_monitors(self):
        """Check monitors and alert on status changes"""
        monitors = self.get_monitors_status()
        if not monitors:
            return

        for monitor in monitors:
            mid = monitor.get("mid", "")
            name = monitor.get("name", mid)
            mode = monitor.get("mode", "")
            status = monitor.get("status", "")

            # Possible modes: stop, start, record
            # Possible status: watching, died, connecting, etc.

            prev_status = self.monitor_status.get(mid, {})
            prev_mode = prev_status.get("mode")
            prev_status_val = prev_status.get("status")

            # Store current status
            self.monitor_status[mid] = {"mode": mode, "status": status, "name": name}

            # Check for problematic status changes
            if prev_status_val and prev_status_val != status:
                # Alert if changed to died or connecting
                if status in ["died", "connecting", "No Signal"]:
                    log.warning(f"Monitor '{name}' status changed: {prev_status_val} -> {status}")
                    alerts.add(
                        "monitor_status_change",
                        "warning" if status == "connecting" else "critical",
                        f"Monitor '{name}' status: {status}",
                        {
                            "monitor_id": mid,
                            "monitor_name": name,
                            "previous_status": prev_status_val,
                            "current_status": status,
                            "mode": mode
                        }
                    )
                # Alert if recovered
                elif prev_status_val in ["died", "connecting", "No Signal"] and status == "watching":
                    log.info(f"Monitor '{name}' recovered: {prev_status_val} -> {status}")
                    alerts.add(
                        "monitor_recovered",
                        "info",
                        f"Monitor '{name}' recovered and is now watching",
                        {
                            "monitor_id": mid,
                            "monitor_name": name,
                            "previous_status": prev_status_val,
                            "current_status": status
                        }
                    )

# === Shinobi Crash-Loop Detector ===
# Detects the "silent event-recording death" bug in Shinobi CE where
# libs/events/utils.js (~line 645) writes 'q' to a closed ffmpeg stdin after
# the event-based recording timeout fires. The write emits EPIPE asynchronously,
# bypasses the try/catch, and is swallowed by Shinobi's global uncaughtException
# handler — leaving `activeMonitor.eventBasedRecording[fileTime]` in a corrupted
# state. Subsequent motion triggers register events but never spawn a new ffmpeg,
# so no videos are saved until camera.js is restarted.
class ShinobiCrashLoopDetector:
    LOG_PATH = Path("/root/.pm2/logs/camera-error.log")
    STATE_FILE = LOG_DIR / "shinobi_epipe.state"
    RESTART_COOLDOWN = 15 * 60  # 15 min between auto-restarts
    MAX_CHUNK_BYTES = 2 * 1024 * 1024  # cap read to 2MB per check

    def __init__(self, service_guardian):
        self.guardian = service_guardian
        self.last_restart = 0
        # On first run (no persisted offset), skip the existing log backlog —
        # we only want to react to NEW crashes, not re-trigger on historical
        # EPIPE entries from before the detector was deployed.
        persisted = self._load_offset()
        if persisted is None:
            try:
                self.last_offset = self.LOG_PATH.stat().st_size if self.LOG_PATH.exists() else 0
                self._save_offset(self.last_offset)
                log.info(f"[shinobi-epipe] first run, seeking to end of log (offset={self.last_offset})")
            except Exception:
                self.last_offset = 0
        else:
            self.last_offset = persisted

    def _load_offset(self):
        try:
            if self.STATE_FILE.exists():
                return int(self.STATE_FILE.read_text().strip())
        except Exception:
            pass
        return None

    def _save_offset(self, offset):
        try:
            self.STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
            self.STATE_FILE.write_text(str(offset))
        except Exception as e:
            log.debug(f"[shinobi-epipe] failed to persist offset: {e}")

    def check(self):
        if not self.LOG_PATH.exists():
            return False
        try:
            size = self.LOG_PATH.stat().st_size
            # Handle log rotation / truncation
            if size < self.last_offset:
                self.last_offset = 0
            if size == self.last_offset:
                return False

            read_from = self.last_offset
            # Cap the chunk we read so a huge backlog doesn't OOM Phoenix
            if size - read_from > self.MAX_CHUNK_BYTES:
                read_from = size - self.MAX_CHUNK_BYTES

            with open(self.LOG_PATH, "rb") as f:
                f.seek(read_from)
                chunk = f.read(size - read_from).decode("utf-8", errors="replace")
            self.last_offset = size
            self._save_offset(self.last_offset)

            # Fingerprint: all three markers must appear in the new window.
            # Keeps false-positives at zero — generic EPIPE in other code paths
            # won't trigger a restart.
            if ("Uncaught Exception" in chunk
                    and "EPIPE" in chunk
                    and "events/utils.js" in chunk):
                now = time.time()
                if now - self.last_restart < self.RESTART_COOLDOWN:
                    log.warning("[shinobi-epipe] detected again within cooldown; skipping restart")
                    return False
                log.warning("[shinobi-epipe] Shinobi event-recording crash detected — restarting camera.js")
                alerts.add(
                    "shinobi_epipe_recovery",
                    "warning",
                    "Shinobi event-recording crash detected (EPIPE em events/utils.js) — camera.js reiniciado automaticamente",
                    {"log_path": str(self.LOG_PATH)}
                )
                ok = self.guardian.restart_pm2_process("shinobi")
                if ok:
                    self.last_restart = now
                    log.info("[shinobi-epipe] camera.js restart completed")
                else:
                    log.error("[shinobi-epipe] camera.js restart failed")
                return bool(ok)
        except Exception as e:
            log.debug(f"[shinobi-epipe] check error: {e}")
        return False

# === Empty-Cut Watchdog ===
class EmptyCutWatchdog:
    """Reinicia o monitor que esta gerando corte de 0 byte.

    Arena Pio X, 07/11/2026: das 19h19 as 9h as quadras 4-6 (Uniview OEM)
    geraram TODO corte com 0 byte. O HLS seguia vivo, o monitor em Watching,
    o aperto virava Event e o Shinobi respondia "Trigger Successful", entao
    nenhum outro check enxergou. Nem o restart do camera.js resolveu; voltou
    quando a conexao RTSP das tres caiu e reconectou. O que cura e' reiniciar
    o monitor (stop -> start), e nenhum outro caminho pega esse estado.

    So' olha arquivos que nasceram depois que o watcher subiu (sem backlog) e
    que ja' tiveram tempo de terminar (SETTLE_SECONDS). Reinicia so' aquele
    monitor, nunca o processo inteiro. Cooldown por monitor e teto diario
    impedem loop; se o corte seguinte ao restart ainda sair vazio, sobe um
    alerta critico em vez de insistir.
    """

    SETTLE_SECONDS = 180          # corte de ate' ~2 min ja' terminou
    LOOKBACK_SECONDS = 3600       # nao varre arquivo velho
    RESTART_COOLDOWN = 600        # por monitor
    MAX_RESTARTS_PER_DAY = 6      # por monitor
    VIDEOS_DIRS = [Path("/home/Shinobi/videos"), Path("/opt/shinobi/videos")]

    def __init__(self):
        self.started_at = time.time()
        self.seen = set()          # arquivos vazios ja' tratados
        self.restarts = {}         # mid -> [timestamps]
        self.pending_verify = {}   # mid -> ts do restart (aguardando 1o corte)

    def _config(self):
        try:
            cfg = json.loads(CONFIG_PATH.read_text())
            return cfg.get("shinobiApiKey"), cfg.get("shinobiGroupKey")
        except Exception:
            return None, None

    def _videos_dir(self, group_key):
        for d in self.VIDEOS_DIRS:
            p = d / group_key
            if p.is_dir():
                return p
        return None

    def _scan(self, group_key, now):
        """-> {mid: [(mtime, size, path)]} dos cortes prontos e recentes."""
        base = self._videos_dir(group_key)
        out = {}
        if not base:
            return out
        floor = max(self.started_at, now - self.LOOKBACK_SECONDS)
        for f in base.glob("*/*.mp4"):
            try:
                st = f.stat()
            except OSError:
                continue
            if st.st_mtime < floor or now - st.st_mtime < self.SETTLE_SECONDS:
                continue
            out.setdefault(f.parent.name, []).append((st.st_mtime, st.st_size, str(f)))
        for v in out.values():
            v.sort()
        return out

    def _shinobi(self, api_key, group_key, mid, step):
        import urllib.request
        from urllib.parse import quote
        url = "http://127.0.0.1:8080/%s/monitor/%s/%s%s" % (
            quote(api_key, safe=''), group_key, mid, ("/" + step) if step else "")
        req = urllib.request.Request(url, headers={"User-Agent": "gravae-phoenix"})
        with urllib.request.urlopen(req, timeout=15) as r:
            return json.loads(r.read(262144))

    def _restart_monitor(self, api_key, group_key, mid):
        try:
            cur = self._shinobi(api_key, group_key, mid, None)
            mon = cur[0] if isinstance(cur, list) and cur else cur
            mode = (mon or {}).get("mode")
            if mode not in ("start", "record"):
                log.info("[empty-cut] %s em mode=%s; nao reinicio" % (mid, mode))
                return False
            self._shinobi(api_key, group_key, mid, "stop")
            time.sleep(2)
            res = self._shinobi(api_key, group_key, mid, mode)
            return isinstance(res, dict) and res.get("ok") is True
        except Exception as e:
            # Sem URL no log: a api key vai nela.
            log.warning("[empty-cut] restart de %s falhou: %s" % (mid, type(e).__name__))
            return False

    def check(self):
        api_key, group_key = self._config()
        if not api_key or not group_key or not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", group_key):
            return 0
        now = time.time()
        acted = 0
        for mid, cuts in self._scan(group_key, now).items():
            if not re.fullmatch(r"[A-Za-z0-9_-]{1,128}", mid):
                continue
            # Verificacao pos-restart: o 1o corte depois do restart decide.
            t_restart = self.pending_verify.get(mid)
            if t_restart:
                after = [c for c in cuts if c[0] > t_restart + 5]
                if after:
                    first = after[0]
                    del self.pending_verify[mid]
                    if first[1] > 0:
                        log.info("[empty-cut] %s voltou a gravar apos restart" % mid)
                        alerts.add("empty_cut_recovered", "info",
                                   f"Monitor {mid} voltou a gerar video apos restart automatico",
                                   {"monitor_id": mid, "file": first[2], "size": first[1]})
                    else:
                        self.seen.add(first[2])
                        log.error("[empty-cut] %s segue gerando corte vazio mesmo apos restart" % mid)
                        alerts.add("empty_cut_persistent", "critical",
                                   f"Monitor {mid} segue gerando video de 0 byte mesmo apos restart — checar camera/rede",
                                   {"monitor_id": mid, "file": first[2]})
            empties = [c for c in cuts if c[1] == 0 and c[2] not in self.seen]
            if not empties:
                continue
            for c in empties:
                self.seen.add(c[2])
            hist = [t for t in self.restarts.get(mid, []) if now - t < 86400]
            self.restarts[mid] = hist
            if hist and now - hist[-1] < self.RESTART_COOLDOWN:
                continue
            if len(hist) >= self.MAX_RESTARTS_PER_DAY:
                log.warning("[empty-cut] %s atingiu %d restarts/dia; so' alerto" % (mid, len(hist)))
                alerts.add("empty_cut_persistent", "critical",
                           f"Monitor {mid} gerando video de 0 byte; limite diario de restart atingido",
                           {"monitor_id": mid, "empty_files": [c[2] for c in empties][-5:]})
                continue
            log.warning("[empty-cut] %s gerou %d corte(s) de 0 byte (%s) — reiniciando o monitor"
                        % (mid, len(empties), os.path.basename(empties[-1][2])))
            ok = self._restart_monitor(api_key, group_key, mid)
            hist.append(now)
            if ok:
                self.pending_verify[mid] = now
                acted += 1
            alerts.add("empty_cut_recovery", "warning",
                       f"Monitor {mid} gerou video de 0 byte — monitor reiniciado automaticamente"
                       + ("" if ok else " (restart FALHOU)"),
                       {"monitor_id": mid, "empty_files": [c[2] for c in empties][-5:], "restart_ok": ok})
        # nao deixa o set crescer pra sempre
        if len(self.seen) > 5000:
            self.seen = set(list(self.seen)[-1000:])
        return acted

# === Button Health ===
class ButtonHealthWatcher:
    """Botao com defeito eletrico, que nenhum outro check enxerga.

    phantom: o mesmo botao dispara em 18+ horas diferentes dentro de 24 h. E' curto
      intermitente, nao jogo: a Arena Premium gerou ~110 videos por dia, de madrugada
      inclusive, por 14+ dias sem alerta (#5339, 01/01/2027). Contar apertos nao
      serve: arena cheia passa de 200 por dia num botao so', em poucas horas. Em 250
      botoes reais (14 dias) o maior normal foi 16 horas; o Premium, todas.
    held: o botao era usado e o pino esta' fechado (LOW) ha' 24 h sem nenhum aperto:
      a quadra nao grava (ArenaColiseum quadra 2, desde 29/12/2026).

    Pino LOW sozinho NAO e' defeito: ha' botao com a fiacao invertida, que fica LOW
    em repouso e funciona (Beach Sand Club, Copacabana). Quem registra aperto com o
    pino ja' LOW e' marcado como invertido e sai da regra `held`.
    """

    STATE_FILE = LOG_DIR / "button_health.state"
    STATUS_FILE = LOG_DIR / "button_health.json"  # lido pelo agent -> /phoenix/status
    PHANTOM_HOURS = 18        # horas distintas com aperto em 24 h
    PHANTOM_CLEAR_HOURS = 14  # so' encerra abaixo disto (nao fica abrindo e fechando)
    HELD_SECONDS = 24 * 3600
    INVERTED_PRESSES = 3      # apertos com o pino ja' LOW = fiacao invertida
    LOW_MARGIN = 60           # LOW ha' mais que isto antes do aperto (descarta o proprio aperto)
    REALERT_SECONDS = 24 * 3600
    JOURNAL_SECONDS = 120     # o daemon repete o aviso de LOW a cada ~20 s
    MAX_GAP = 1800            # sem checagem por mais que isto: LOW recomeca a contar
    FMT = "%Y-%m-%d %H:%M:%S"

    _PRESS_RE = re.compile(r"^(\d{4}-\d\d-\d\d \d\d:\d\d:\d\d)\s+-\s+(?:GPIO\s*(\d+)\s+-\s+)?(.+?)\s*$")
    _LOW_RE = re.compile(r"\[ALERT\]\s+(?:\d{4}-\d\d-\d\d \d\d:\d\d:\d\d\s+)?(.+?)\s+\(GPIO\s*(\d+)\)\s+stuck LOW")

    # ---------- fontes ----------
    def _read_presses(self):
        """[(datetime, gpio ou None, rotulo)] do fim do log do button-daemon em uso."""
        logs = []
        for p in glob.glob("/home/*/Documents/*/logs/button_presses_details.txt"):
            try:
                logs.append((os.path.getmtime(p), p))
            except OSError:
                continue
        if not logs:
            return []
        try:
            with open(max(logs)[1], "rb") as f:
                f.seek(0, os.SEEK_END)
                f.seek(max(0, f.tell() - 256 * 1024))
                chunk = f.read().decode("utf-8", errors="replace")
        except OSError as e:
            log.debug(f"[button-health] erro lendo log de apertos: {e}")
            return []
        out = []
        for line in chunk.splitlines():
            m = self._PRESS_RE.match(line.replace("\x00", "").strip())
            if not m:
                continue
            try:
                out.append((datetime.strptime(m.group(1), self.FMT), m.group(2), m.group(3)))
            except ValueError:
                continue
        return sorted(out, key=lambda x: x[0])

    def _low_now(self):
        """{rotulo: gpio} dos pinos LOW agora, ou None se nao deu para ler."""
        try:
            r = subprocess.run(
                ["journalctl", "-u", "gravae-buttons", "--since", f"-{self.JOURNAL_SECONDS}s",
                 "-o", "cat", "--no-pager"],
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=20)
        except Exception as e:
            log.debug(f"[button-health] journal: {e}")
            return None
        if r.returncode != 0:
            return None
        return {m.group(1): m.group(2)
                for m in self._LOW_RE.finditer(r.stdout.decode("utf-8", errors="replace"))}

    # ---------- estado ----------
    def _load(self):
        try:
            st = json.loads(self.STATE_FILE.read_text())
            return st if isinstance(st, dict) else {}
        except Exception:
            return {}

    def _write(self, path, obj):
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            tmp = path.with_name(path.name + ".tmp")
            tmp.write_text(json.dumps(obj))
            os.replace(tmp, path)
        except Exception as e:
            log.debug(f"[button-health] falha ao gravar {path}: {e}")

    # ---------- regras ----------
    def check(self, now=None):
        now = now or datetime.now()
        agora = now.strftime(self.FMT)
        presses = [p for p in self._read_presses() if p[0] <= now + timedelta(seconds=120)]
        low = self._low_now()
        st = self._load()
        botoes = st.get("buttons") or {}
        ultima = self._parse(st.get("checkedAt"))
        # Pi desligada, Phoenix parado ou relogio que voltou: nao da' para dizer
        # que o pino ficou LOW no intervalo.
        if ultima and not 0 <= (now - ultima).total_seconds() <= self.MAX_GAP:
            for b in botoes.values():
                b.pop("lowSince", None)

        por_botao = {}
        for ts, gpio, label in presses:
            rec = por_botao.setdefault(label, {"gpio": None, "ts": []})
            rec["gpio"] = gpio or rec["gpio"]
            rec["ts"].append(ts)

        # Botao de duas cameras: o aviso de LOW traz so' o primeiro rotulo e o log de
        # apertos traz todos juntos. O GPIO diz que e' o mesmo botao.
        por_gpio = {r["gpio"]: lbl for lbl, r in por_botao.items() if r["gpio"]}
        if low:
            low = {(lbl if lbl in por_botao else por_gpio.get(g, lbl)): g for lbl, g in low.items()}

        phantom, held = [], []
        for label in set(por_botao) | set(botoes) | set(low or {}):
            b = botoes.setdefault(label, {})
            rec = por_botao.get(label) or {"gpio": None, "ts": []}
            b["gpio"] = rec["gpio"] or (low or {}).get(label) or b.get("gpio")
            self._track_low(b, rec["ts"], low, label, now, ultima)

            dia = [t for t in rec["ts"] if t > now - timedelta(hours=24)]
            # a janela pega um pedaco da hora de ontem e outro da de hoje: no maximo 24
            horas = min(24, len({(t.date(), t.hour) for t in dia}))
            limite = self.PHANTOM_CLEAR_HOURS if b.get("phantomSince") else self.PHANTOM_HOURS
            if horas >= limite:
                b.setdefault("phantomSince", agora)
                phantom.append({"button": label, "gpio": b["gpio"], "since": b["phantomSince"],
                                "presses24h": len(dia), "hours24h": horas})
            else:
                b.pop("phantomSince", None)
                b.pop("phantomAlert", None)

            desde = self._parse(b.get("lowSince"))
            ultimo = rec["ts"][-1] if rec["ts"] else None
            if desde and ultimo:  # entrada que nunca teve aperto nao tem botao ligado
                parado = (now - max(desde, ultimo)).total_seconds()
                if parado >= self.HELD_SECONDS and b.get("pressesWhileLow", 0) < self.INVERTED_PRESSES:
                    held.append({"button": label, "gpio": b["gpio"], "since": b["lowSince"],
                                 "lastPress": ultimo.strftime(self.FMT)})
                    continue
            b.pop("heldAlert", None)

        for p in phantom:
            self._alert(botoes[p["button"]], "phantomAlert", now, "phantom_button",
                        f"Botao {p['button']} (GPIO{p['gpio']}) disparando sozinho: "
                        f"{p['presses24h']} apertos em {p['hours24h']} horas diferentes nas ultimas 24 h", p)
        for h in held:
            self._alert(botoes[h["button"]], "heldAlert", now, "button_held",
                        f"Botao {h['button']} (GPIO{h['gpio']}) preso em contato fechado, "
                        f"sem aperto desde {h['lastPress']}", h)

        # botao que sumiu do log e nao esta' LOW nao precisa de estado
        botoes = {k: v for k, v in botoes.items() if k in por_botao or v.get("lowSince")}
        self._write(self.STATE_FILE, {"checkedAt": agora, "buttons": botoes})
        self._write(self.STATUS_FILE, {
            "checkedAt": now.astimezone().isoformat(), "phantom": phantom, "held": held})
        return bool(phantom or held)

    def _track_low(self, b, apertos, low, label, now, ultima):
        """Mantem lowSince e conta os apertos dados com o pino ja' LOW."""
        if low is None:
            return
        desde = self._parse(b.get("lowSince"))
        if desde and ultima:
            b["pressesWhileLow"] = b.get("pressesWhileLow", 0) + sum(
                1 for t in apertos
                if ultima < t <= now and (t - desde).total_seconds() >= self.LOW_MARGIN)
        if label in low:
            b.setdefault("lowSince", now.strftime(self.FMT))
            b.pop("highSince", None)
            return
        b.pop("lowSince", None)
        # So' um dia inteiro em HIGH apaga a marca de invertido: logo apos um
        # reinicio o daemon leva ~20 s para avisar o LOW e pareceria consertado.
        alto = self._parse(b.setdefault("highSince", now.strftime(self.FMT)))
        if alto and (now - alto).total_seconds() >= self.HELD_SECONDS:
            b.pop("pressesWhileLow", None)

    def _alert(self, b, chave, now, tipo, msg, detalhes):
        anterior = self._parse(b.get(chave))
        if anterior and 0 <= (now - anterior).total_seconds() < self.REALERT_SECONDS:
            return
        b[chave] = now.strftime(self.FMT)
        log.warning(f"[button-health] {msg}")
        alerts.add(tipo, "warning", msg, detalhes)

    def _parse(self, s):
        try:
            return datetime.strptime(s, self.FMT) if s else None
        except (TypeError, ValueError):
            return None


# === Press-to-Video Auditor ===
class PressToVideoAuditor:
    """Audita se todo aperto de botao virou evento no Shinobi (e portanto clipe).

    Existe porque essa falha e' INVISIVEL por todos os outros caminhos: a rota
    `/motion` do Shinobi responde `Trigger Successful` SEM esperar o
    `triggerEvent()`, entao o button-daemon recebe 200 mesmo quando o evento e'
    descartado depois — por filtro com `halt`, por excecao engolida no async, ou
    por `activeMonitors` incompleto. Monitor segue em *Watching*, servico verde,
    zero erro em log, e a arena passa dias sem gerar video.

    Compara duas fontes independentes:
      - apertos: `button_presses_details.txt` do button-daemon (uma linha por aperto)
      - eventos: tabela `Events` do MariaDB do Shinobi

    Desconta o lockout: o Shinobi arma um `motion_lock` de 15 s por monitor a cada
    trigger e descarta em silencio o que cair dentro dele. Aperto nessa janela NAO
    e' falha — e' dedup esperado.
    """

    STATE_FILE = LOG_DIR / "press_audit.state"
    STATUS_FILE = LOG_DIR / "press_audit.json"   # lido pelo agent -> /phoenix/status
    HISTORY_FILE = LOG_DIR / "press_audit_history.json"  # resultados da janela (status acumulado)
    VIDEO_BEFORE = 180         # video comeca ate' N s ANTES do aperto (seconds_before do corte)
    VIDEO_AFTER = 15           # ... ou ate' N s depois (fila/latencia do trigger)
    VIDEOS_DIRS = (Path("/home/Shinobi/videos"), Path("/opt/shinobi/videos"))
    SETTLE_SECONDS = 90        # so' audita aperto com tempo de virar evento
    MATCH_TOLERANCE = 3        # casamento aperto <-> evento, em segundos
    LOCK_WINDOW = 15           # motion_lock do Shinobi (libs/monitor/utils.js)
    STATUS_TTL = 6 * 3600      # janela que o status cobre, p/ o OPS saber a validade

    def __init__(self):
        # Na primeira execucao (sem estado persistido) NAO auditamos o passado:
        # a janela de 6 h ressuscitaria perdas ja' resolvidas e alertaria sobre
        # incidente antigo. Mesmo cuidado do ShinobiCrashLoopDetector, que na
        # primeira rodada pula o backlog do log. Daqui pra frente, so' o que
        # acontecer com o watcher no ar.
        self.last_ts = self._load_state()
        if self.last_ts is None:
            self.last_ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            self._save_state(self.last_ts)
            log.info(f"[press-audit] primeira execucao, auditando a partir de {self.last_ts}")

    # ---------- estado ----------
    def _load_state(self):
        try:
            if self.STATE_FILE.exists():
                return self.STATE_FILE.read_text().strip() or None
        except Exception:
            pass
        return None

    def _save_state(self, ts_str):
        try:
            self.STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
            self.STATE_FILE.write_text(ts_str)
        except Exception as e:
            log.debug(f"[press-audit] falha ao persistir estado: {e}")

    # ---------- fontes ----------
    def _press_log(self):
        for p in glob.glob("/home/*/Documents/*/logs/button_presses_details.txt"):
            return Path(p)
        return None

    def _label_to_mids(self):
        """Mapa 'rotulo do botao' -> LISTA de mids, lido do BTN_TRIGGERS.

        Um GPIO pode disparar mais de um monitor (quadra com duas cameras, como
        na Inspire CT). Nesse caso o aperto so' esta' ok se TODOS os monitores
        registrarem evento — se um falhar e o outro nao, e' perda.
        """
        mapping = {}
        for p in glob.glob("/home/*/Documents/*/button-daemon.py"):
            try:
                txt = Path(p).read_text(errors="replace")
            except Exception:
                continue
            # ('http://.../motion/<ke>/<mid>?...', 'Quadra 1'),
            for mid, label in re.findall(
                r"/motion/[^/]+/([a-zA-Z0-9_]+)\?[^']*',\s*'([^']+)'", txt
            ):
                alvos = mapping.setdefault(label, [])
                if mid not in alvos:
                    alvos.append(mid)
            break
        return mapping

    def _recent_presses(self, since):
        """[(datetime, label)] do log do daemon, a partir de `since`."""
        path = self._press_log()
        if not path or not path.exists():
            return []
        out = []
        try:
            # o arquivo e' pequeno (uma linha por aperto); le o final e filtra
            with open(path, "rb") as f:
                try:
                    f.seek(max(0, path.stat().st_size - 256 * 1024))
                except Exception:
                    pass
                chunk = f.read().decode("utf-8", errors="replace")
            for line in chunk.splitlines():
                m = re.match(
                    r"^(\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2})\s+-\s+(?:GPIO\d+\s+-\s+)?(.+?)\s*$",
                    line.strip(),
                )
                if not m:
                    continue
                try:
                    ts = datetime.strptime(m.group(1), "%Y-%m-%d %H:%M:%S")
                except ValueError:
                    continue
                if ts >= since:
                    out.append((ts, m.group(2).strip()))
        except Exception as e:
            log.debug(f"[press-audit] erro lendo log de apertos: {e}")
        return sorted(out)

    def _mysql(self, sql):
        """stdout da query no banco do Shinobi, ou None sem acesso."""
        db = {}
        for path in ("/home/Shinobi/conf.json", "/opt/shinobi/conf.json"):
            try:
                if os.path.exists(path):
                    db = json.loads(Path(path).read_text()).get("db", {}) or {}
                    break
            except Exception:
                pass
        if not db:
            return None
        # Senha pelo ambiente: com senha vazia (padrao Shinobi) o `-p` sozinho
        # faz o mysql pedir senha no stdin e a query depende de quem e' o stdin.
        env = dict(os.environ, MYSQL_PWD=str(db.get("password") or ""))
        try:
            r = subprocess.run(
                ["mysql", "-N", "-B",
                 "-u", db.get("user", "majesticflame"),
                 "-h", db.get("host", "localhost"),
                 db.get("database", "ccio"), "-e", sql],
                capture_output=True, text=True, timeout=15,
                stdin=subprocess.DEVNULL, env=env,
            )
            if r.returncode != 0:
                log.debug(f"[press-audit] mysql rc={r.returncode}: {r.stderr.strip()[:120]}")
                return None
        except Exception as e:
            log.debug(f"[press-audit] mysql erro: {e}")
            return None
        return r.stdout

    def _events_since(self, since):
        """{mid: [datetime, ...]} da tabela Events do Shinobi."""
        stdout = self._mysql(
            "SELECT mid, DATE_FORMAT(time, '%Y-%m-%d %H:%i:%s') FROM Events "
            f"WHERE time >= '{since.strftime('%Y-%m-%d %H:%M:%S')}';"
        )
        if stdout is None:
            return None
        out = {}
        for line in stdout.splitlines():
            parts = line.split("\t")
            if len(parts) < 2:
                continue
            try:
                out.setdefault(parts[0], []).append(
                    datetime.strptime(parts[1], "%Y-%m-%d %H:%M:%S")
                )
            except ValueError:
                continue
        for v in out.values():
            v.sort()
        return out

    @staticmethod
    def _parse_video_time(t):
        """'2026-11-08T23:35:25.000Z' (UTC) ou '2026-11-08 20:35:25' (local) -> datetime local naive."""
        t = (t or "").strip()
        if not t:
            return None
        try:
            if "T" in t:
                dt = datetime.fromisoformat(t.replace("Z", "+00:00"))
                if dt.tzinfo is not None:
                    dt = dt.astimezone().replace(tzinfo=None)
                return dt.replace(microsecond=0)
            return datetime.strptime(t[:19], "%Y-%m-%d %H:%M:%S")
        except ValueError:
            return None

    def _videos_since(self, since):
        """{mid: [inicio do video, ...]} de TODA evidencia de corte com conteudo.

        Existe porque Events sozinho da' falso positivo em massa: ha' instalacao
        do Shinobi que nao grava a tabela Events (Sunset MT, Queiroz BT: zero
        linhas) e gera e sobe video normalmente. Fontes, todas so' com size > 0
        (corte de 0 byte NAO e' video — ver EmptyCutWatchdog):
          - Videos (ainda nao puxado pela fila)
          - Logs 'Video Deleted' (a fila puxou, subiu e apagou)
          - mp4 na pasta do monitor (nome = inicio, hora local)
        """
        out = {}
        desde = since - timedelta(seconds=self.VIDEO_BEFORE)
        d0 = desde.strftime("%Y-%m-%d %H:%M:%S")

        def add(mid, dt):
            if mid and dt:
                out.setdefault(mid, []).append(dt)

        stdout = self._mysql(
            "SELECT mid, DATE_FORMAT(time, '%Y-%m-%d %H:%i:%s') FROM Videos "
            f"WHERE time >= '{d0}' AND size > 0;"
        ) or ""
        for line in stdout.splitlines():
            parts = line.split("\t")
            if len(parts) >= 2:
                add(parts[0], self._parse_video_time(parts[1]))

        stdout = self._mysql(
            "SELECT info FROM Logs WHERE info LIKE '%Video Deleted%' "
            f"AND time >= '{since.strftime('%Y-%m-%d %H:%M:%S')}';"
        ) or ""
        for line in stdout.splitlines():
            try:
                v = (json.loads(line).get("msg") or {}).get("video") or {}
            except (ValueError, AttributeError):
                continue
            try:
                if int(v.get("size") or 0) <= 0:
                    continue
            except (TypeError, ValueError):
                continue
            add(v.get("mid"), self._parse_video_time(v.get("time")))

        for base in self.VIDEOS_DIRS:
            for f in base.glob("*/*/*.mp4"):
                m = re.match(r"(\d{4}-\d\d-\d\d)T(\d\d)-(\d\d)-(\d\d)", f.name)
                if not m:
                    continue
                try:
                    if f.stat().st_size <= 0:
                        continue
                    dt = datetime.strptime("%s %s:%s:%s" % m.groups(), "%Y-%m-%d %H:%M:%S")
                except (OSError, ValueError):
                    continue
                if dt >= desde:
                    add(f.parent.name, dt)
        for v in out.values():
            v.sort()
        return out

    def _load_history(self):
        try:
            return json.loads(self.HISTORY_FILE.read_text())
        except Exception:
            return []

    def _save_history(self, hist):
        try:
            self.HISTORY_FILE.parent.mkdir(parents=True, exist_ok=True)
            self.HISTORY_FILE.write_text(json.dumps(hist))
        except Exception as e:
            log.debug(f"[press-audit] falha ao persistir historico: {e}")

    # ---------- auditoria ----------
    def check(self):
        now = datetime.now()
        janela_inicio = now - timedelta(hours=6)
        # nao reavalia o que ja' foi auditado
        if self.last_ts:
            try:
                janela_inicio = max(
                    janela_inicio, datetime.strptime(self.last_ts, "%Y-%m-%d %H:%M:%S")
                )
            except ValueError:
                pass
        limite = now - timedelta(seconds=self.SETTLE_SECONDS)
        ultimo = None
        if self.last_ts:
            try:
                ultimo = datetime.strptime(self.last_ts, "%Y-%m-%d %H:%M:%S")
            except ValueError:
                ultimo = None

        todos = self._recent_presses(janela_inicio)
        # Aperto "no futuro" = button-daemon em outro fuso (Pi trocou de fuso e
        # o daemon nao reiniciou; Beach Premier 08/11/2026: daemon em UTC, Pi
        # em -03). Comparar com Events em hora local da' 100% de perda falsa.
        futuros = [t for t, _ in todos if t > now + timedelta(seconds=120)]
        if futuros:
            log.warning(f"[press-audit] {len(futuros)} aperto(s) com hora no futuro "
                        f"(ex.: {futuros[-1]:%Y-%m-%d %H:%M:%S}) — fuso do button-daemon "
                        "diferente do sistema; reinicie gravae-buttons. Auditoria suspensa.")
            alerts.add("press_audit_clock_skew", "warning",
                       "Hora dos apertos no futuro: button-daemon em outro fuso — reiniciar gravae-buttons",
                       {"futuros": len(futuros), "exemplo": f"{futuros[-1]:%Y-%m-%d %H:%M:%S}"})
            return False

        # Estritamente depois do ultimo auditado: com `>=` o ultimo aperto de
        # cada rodada era auditado de novo na seguinte (contagem dupla).
        presses = [(t, l) for t, l in todos
                   if t <= limite and (ultimo is None or t > ultimo)]
        if not presses:
            return False

        label2mids = self._label_to_mids()
        eventos = self._events_since(janela_inicio - timedelta(seconds=self.LOCK_WINDOW))
        if eventos is None:
            log.debug("[press-audit] sem acesso ao banco do Shinobi; pulando")
            return False
        videos = self._videos_since(janela_inicio)

        auditados = 0
        perdidos = []
        for ts, label in presses:
            mids = label2mids.get(label) or []
            if not mids:
                continue  # rotulo desconhecido: nao da' para auditar
            faltando, travados = [], 0
            for mid in mids:
                ev = eventos.get(mid, [])
                if any(abs((ts - e).total_seconds()) <= self.MATCH_TOLERANCE for e in ev):
                    continue
                # sem Event, mas saiu video com conteudo cobrindo o aperto: ok
                if any(-self.VIDEO_AFTER <= (ts - v).total_seconds() <= self.VIDEO_BEFORE
                       for v in videos.get(mid, [])):
                    continue
                # lockout: houve evento aceito nos 15 s anteriores NESTE monitor?
                if any(0 < (ts - e).total_seconds() <= self.LOCK_WINDOW for e in ev):
                    travados += 1
                    continue
                faltando.append(mid)
            if travados == len(mids):
                continue  # tudo dedup esperado: nao conta como aperto nem como perda
            auditados += 1
            if faltando:
                perdidos.append((ts, label, faltando))

        self.last_ts = presses[-1][0].strftime("%Y-%m-%d %H:%M:%S")
        self._save_state(self.last_ts)

        por_quadra = {}
        for _, lbl, _ in perdidos:
            por_quadra[lbl] = por_quadra.get(lbl, 0) + 1
        exemplos = [
            f"{t:%Y-%m-%d %H:%M:%S} {lbl} (sem evento em: {', '.join(fs)})"
            for t, lbl, fs in perdidos[:10]
        ]

        # Status ACUMULADO na janela (STATUS_TTL). Antes publicava so' a rodada
        # de 5 min: CFE Clayton (31/10-08/11) perdeu todo aperto de uma camera
        # por 8 dias, o log tinha 154 "APERTO SEM VIDEO" e o /phoenix/status
        # mostrava lost=0 porque a ultima rodada calhou de ser limpa.
        corte = (now - timedelta(seconds=self.STATUS_TTL)).strftime("%Y-%m-%d %H:%M:%S")
        hist = [h for h in self._load_history() if h.get("t", "") >= corte]
        hist.append({"t": now.strftime("%Y-%m-%d %H:%M:%S"), "audited": auditados,
                     "lost": [[f"{t:%Y-%m-%d %H:%M:%S}", lbl, fs] for t, lbl, fs in perdidos]})
        self._save_history(hist)
        tot_aud = sum(h.get("audited", 0) for h in hist)
        tot_lost = [x for h in hist for x in h.get("lost", [])]
        quadra_janela = {}
        for _, lbl, _ in tot_lost:
            quadra_janela[lbl] = quadra_janela.get(lbl, 0) + 1
        ex_janela = [f"{t} {lbl} (sem evento em: {', '.join(fs)})" for t, lbl, fs in tot_lost[-10:]]

        # Status sempre publicado (inclusive limpo), para o OPS distinguir
        # "auditado e sem perda" de "sem dado nenhum".
        self._write_status(tot_aud, len(tot_lost), quadra_janela, ex_janela)

        if not perdidos:
            return False

        # Sem limiar: UMA perda ja' e' falha. O lockout ja' foi descontado acima,
        # entao o que sobra aqui e' aperto que o cliente deu e nao virou video.
        ratio = len(perdidos) / auditados if auditados else 1.0
        log.error(
            f"[press-audit] APERTO SEM VIDEO: {len(perdidos)} de {auditados} "
            f"({ratio:.0%}) — {por_quadra}"
        )
        alerts.add(
            "press_without_video",
            "critical",
            f"{len(perdidos)} de {auditados} apertos não geraram vídeo — "
            "o Shinobi respondeu sucesso mas o evento não nasceu",
            {
                "perdidos": len(perdidos),
                "auditados": auditados,
                "ratio": round(ratio, 2),
                "por_quadra": por_quadra,
                "exemplos": exemplos,
                "lock_window_s": self.LOCK_WINDOW,
            },
        )
        return True

    def _write_status(self, auditados, perdidos, por_quadra, exemplos):
        """Publica o resultado para o agent expor em /phoenix/status."""
        try:
            self.STATUS_FILE.parent.mkdir(parents=True, exist_ok=True)
            self.STATUS_FILE.write_text(json.dumps({
                "checkedAt": datetime.now().isoformat(),
                "windowSeconds": self.STATUS_TTL,
                "audited": auditados,
                "lost": perdidos,
                "byCourt": por_quadra,
                "examples": exemplos,
                "lockWindowSeconds": self.LOCK_WINDOW,
            }))
        except Exception as e:
            log.debug(f"[press-audit] falha ao publicar status: {e}")

# === Connectivity Sentinel ===
class ConnectivitySentinel:
    def __init__(self):
        self.is_online = True
        self.offline_since = None
        # Relógio monotônico: o de parede PULA dias numa Pi sem bateria no RTC
        # quando o NTP acerta a hora (às vezes por IPv6, com o IPv4 fora). Medir
        # com datetime.now() fazia o tempo offline saltar de 0 pra "236h" logo
        # no boot e o escalonamento ir direto pro reboot (Glory Soccer, 30/09).
        self._offline_since_mono = None
        self.last_successful_ping = datetime.now()
        self.escalation_level = 0  # 0=none, 1=cloudflared, 2=networking, 3=dhcp_fallback, 4=reboot
        self.actions_taken = []
        self.reboot_timestamps = []  # timestamps of reboots in last 24h
        self.dhcp_fallback_attempted = False  # Only one DHCP fallback per offline event
        self._dhcp_fallback_last_attempt = None  # persisted across reboots for cooldown
        self._dhcp_fallback_method = None  # 'nmcli' or 'dhcpcd', set when fallback runs
        self._load_reboot_state()
        self._load_dhcp_fallback_state()

    def ping(self, host):
        try:
            result = subprocess.run(
                ["ping", "-c", "1", "-W", "5", host],
                capture_output=True, timeout=10
            )
            return result.returncode == 0
        except:
            return False

    def tcp4_check(self, host, port):
        """Conexao TCP forcando IPv4 (AF_INET).

        Fallback pro ping: alguns provedores bloqueiam ICMP. Usa IP literal e
        AF_INET de proposito -- ver check_connectivity() pro porque.
        """
        sock = None
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(5)
            sock.connect((host, port))
            return True
        except Exception:
            return False
        finally:
            if sock is not None:
                try:
                    sock.close()
                except Exception:
                    pass

    def has_ipv4_default_route(self):
        """True se existe rota default IPv4. Na duvida, True (nao acusar sem prova)."""
        try:
            result = subprocess.run(
                ["ip", "-4", "route", "show", "default"],
                capture_output=True, text=True, timeout=5
            )
            return bool(result.stdout.strip())
        except Exception:
            return True

    def check_connectivity(self):
        """Conectividade UTIL para a arena -- ou seja, IPv4.

        ATENCAO: so testar IPv4 aqui e proposital, nao descuido.

        O tunel cloudflared, o pitunnel e as cameras (LAN 192.168.x) dependem
        todos de IPv4. Uma Pi que perdeu o IPv4 e manteve o IPv6 esta morta para
        a operacao, mesmo "navegando" normalmente.

        O bug que isso corrige: o fallback antigo era HTTP por NOME
        (cloudflare.com / google.com). Esses nomes sao dual-stack, entao o
        urllib conectava por IPv6 e devolvia True -- o sentinela se achava
        online, offline_since ficava None e NENHUM degrau de escalonamento
        rodava (nem o dhcp_fallback de 2h, que era exatamente o conserto).
        Caso real: Quadro Padel Garden, 04/08/2026 -- outro aparelho tomou o IP
        da Pi por DAD, o dhcpcd removeu a rota default IPv4 e a arena ficou
        5 DIAS fora sem o Phoenix reagir uma unica vez.
        """
        # Sinal mais direto do modo de falha: sem rota default IPv4 nao ha o que
        # testar -- nada que a arena precisa vai funcionar.
        if not self.has_ipv4_default_route():
            log.warning(
                "Sem rota default IPv4 (possivel conflito de IP/lease perdido) - "
                "tratando como OFFLINE mesmo que o IPv6 esteja funcionando"
            )
            return False

        # ICMP primeiro (barato)
        for target in PING_TARGETS:
            if self.ping(target):
                return True

        # Fallback TCP, IPv4 forcado. NUNCA usar hostname aqui: dual-stack
        # mascara a perda de IPv4 e foi exatamente o que causou o incidente.
        for host, port in TCP4_TARGETS:
            if self.tcp4_check(host, port):
                return True

        return False

    def get_offline_minutes(self):
        if self._offline_since_mono is not None:
            return (time.monotonic() - self._offline_since_mono) / 60
        return 0

    def restart_cloudflared(self):
        # DIRECT: o primeiro degrau é reabrir a VPN (mesmo papel do túnel).
        unit = WG_UNIT if DIRECT_CONNECTION else "cloudflared"
        log.info(f"Escalation: Restarting {unit}")
        try:
            subprocess.run(["systemctl", "restart", unit], timeout=30)
            self.actions_taken.append(("restart_cloudflared", datetime.now().isoformat()))
            alerts.add(
                "connectivity_action",
                "warning",
                f"Restarted {unit} due to connectivity issues",
                {"offline_minutes": self.get_offline_minutes()}
            )
            return True
        except Exception as e:
            log.error(f"Failed to restart cloudflared: {e}")
            return False

    def restart_networking(self):
        log.info("Escalation: Restarting networking")
        try:
            # Try different methods
            subprocess.run(["systemctl", "restart", "networking"], capture_output=True, timeout=30)
            subprocess.run(["systemctl", "restart", "dhcpcd"], capture_output=True, timeout=30)
            # Bookworm/Trixie: quem gerencia é o NetworkManager — os dois acima
            # nem existem. Reativar a conexão da interface força um DHCP novo
            # (lease perdido com o IPv6 ainda de pé era o caso da Glory Soccer).
            self._reactivate_networkmanager()

            self.actions_taken.append(("restart_networking", datetime.now().isoformat()))
            alerts.add(
                "connectivity_action",
                "warning",
                "Restarted networking due to connectivity issues",
                {"offline_minutes": self.get_offline_minutes()}
            )
            return True
        except Exception as e:
            log.error(f"Failed to restart networking: {e}")
            return False

    def _reactivate_networkmanager(self):
        """Reativa a conexão do NetworkManager na interface principal (pede DHCP de novo).

        Não muda configuração nenhuma — só `nmcli connection up` na conexão ativa
        da interface. No-op se o NetworkManager não estiver rodando.
        """
        try:
            if subprocess.run(["systemctl", "is-active", "--quiet", "NetworkManager"], timeout=10).returncode != 0:
                return False
            iface = self._get_primary_interface() or "eth0"
            r = subprocess.run(["nmcli", "-g", "GENERAL.CONNECTION", "device", "show", iface],
                               capture_output=True, text=True, timeout=10)
            conn = (r.stdout or "").strip()
            if not conn:
                subprocess.run(["nmcli", "device", "connect", iface], capture_output=True, timeout=45)
            else:
                subprocess.run(["nmcli", "connection", "up", conn], capture_output=True, timeout=45)
            log.info(f"Escalation: NetworkManager reativado em {iface} ({conn or 'device connect'})")
            return True
        except Exception as e:
            log.error(f"Falha ao reativar NetworkManager: {e}")
            return False

    def _get_primary_interface(self):
        """Get the primary network interface name (usually eth0)."""
        try:
            result = subprocess.run(
                ['ip', '-j', 'route', 'show', 'default'],
                capture_output=True, text=True, timeout=5
            )
            if result.stdout:
                routes = json.loads(result.stdout)
                if routes:
                    return routes[0].get('dev', 'eth0')
        except:
            pass
        return 'eth0'

    def _get_nm_connection_name(self, interface):
        """Get the NetworkManager connection name for an interface."""
        try:
            result = subprocess.run(
                ['nmcli', '-t', '-f', 'NAME,DEVICE', 'connection', 'show', '--active'],
                capture_output=True, text=True, timeout=5
            )
            for line in result.stdout.strip().split('\n'):
                if ':' in line:
                    name, dev = line.rsplit(':', 1)
                    if dev.strip() == interface:
                        return name.strip()
        except:
            pass
        try:
            result = subprocess.run(
                ['nmcli', '-t', '-f', 'NAME,DEVICE', 'connection', 'show'],
                capture_output=True, text=True, timeout=5
            )
            for line in result.stdout.strip().split('\n'):
                if ':' in line:
                    name, dev = line.rsplit(':', 1)
                    if dev.strip() == interface:
                        return name.strip()
        except:
            pass
        return interface

    def _is_networkmanager_running(self):
        """Check if NetworkManager service is active. Returns False on dhcpcd-based Pis."""
        try:
            result = subprocess.run(
                ['systemctl', 'is-active', 'NetworkManager'],
                capture_output=True, text=True, timeout=5
            )
            return result.stdout.strip() == 'active'
        except:
            return False

    def _is_static_ip_nmcli(self, interface):
        """Check static IP via NetworkManager (only valid when NM is running)."""
        try:
            result = subprocess.run(
                ['nmcli', '-t', '-f', 'IP4.METHOD', 'device', 'show', interface],
                capture_output=True, text=True, timeout=5
            )
            if result.returncode != 0:
                return False
            return 'manual' in result.stdout.lower()
        except:
            return False

    def _dhcpcd_static_block_lines(self, interface):
        """Locate the 'interface <iface>' block in /etc/dhcpcd.conf containing a
        'static ip_address=' directive. Returns (start_idx, end_idx) where end is
        exclusive (next 'interface' line or EOF). (None, None) if absent.
        """
        if not DHCPCD_CONF.exists():
            return None, None
        try:
            lines = DHCPCD_CONF.read_text().splitlines()
            block_start = None
            for i, raw in enumerate(lines):
                stripped = raw.strip()
                if stripped.startswith('#'):
                    continue
                if stripped.startswith('interface '):
                    block_start = i if stripped == f'interface {interface}' else None
                elif block_start is not None and stripped.startswith('static ip_address='):
                    end = len(lines)
                    for j in range(block_start + 1, len(lines)):
                        s2 = lines[j].strip()
                        if s2.startswith('interface ') and not s2.startswith('#'):
                            end = j
                            break
                    return block_start, end
            return None, None
        except Exception as e:
            log.debug(f"[dhcpcd-fallback] read failed: {e}")
            return None, None

    def _dhcpcd_has_static(self, interface):
        """True if dhcpcd.conf has a 'static ip_address=' inside an 'interface <iface>' block."""
        s, _ = self._dhcpcd_static_block_lines(interface)
        return s is not None

    def _is_static_ip(self, interface):
        """Detect static IP across both supported backends (nmcli + dhcpcd)."""
        if self._is_networkmanager_running() and self._is_static_ip_nmcli(interface):
            return True
        return self._dhcpcd_has_static(interface)

    def _dhcpcd_get_static_config(self, interface):
        """Extract current static config from dhcpcd.conf for backup/alerts."""
        config = {
            'method': 'dhcpcd',
            'interface': interface,
            'timestamp': datetime.now().isoformat(),
        }
        s, e = self._dhcpcd_static_block_lines(interface)
        if s is None:
            return config
        try:
            block = DHCPCD_CONF.read_text().splitlines()[s:e]
            for line in block:
                stripped = line.strip()
                if stripped.startswith('#'):
                    continue
                if stripped.startswith('static ip_address='):
                    config['ip'] = stripped.split('=', 1)[1].strip()
                elif stripped.startswith('static routers='):
                    config['gateway'] = stripped.split('=', 1)[1].strip()
                elif stripped.startswith('static domain_name_servers='):
                    config['dns'] = stripped.split('=', 1)[1].strip()
        except Exception as e:
            log.warning(f"[dhcpcd-fallback] could not parse static block: {e}")
        return config

    def _switch_dhcpcd_to_auto(self, interface):
        """Comment out the static block for `interface` in /etc/dhcpcd.conf, save a
        binary backup to DHCPCD_BACKUP, and restart dhcpcd. Idempotent — if already
        commented, returns False (nothing to do).
        """
        import shutil
        s, end = self._dhcpcd_static_block_lines(interface)
        if s is None:
            log.warning(f"[dhcpcd-fallback] no static block for {interface}, nothing to do")
            return False
        try:
            shutil.copy2(DHCPCD_CONF, DHCPCD_BACKUP)
            log.info(f"[dhcpcd-fallback] dhcpcd.conf backed up to {DHCPCD_BACKUP}")
        except Exception as e:
            log.error(f"[dhcpcd-fallback] backup failed: {e}")
            return False
        try:
            lines = DHCPCD_CONF.read_text().splitlines(keepends=True)
            for i in range(s, min(end, len(lines))):
                stripped = lines[i].lstrip()
                if stripped.startswith('#'):
                    continue
                if (stripped.startswith('interface ')
                        or stripped.startswith('static ip_address=')
                        or stripped.startswith('static routers=')
                        or stripped.startswith('static domain_name_servers=')):
                    lines[i] = f'# [phoenix-dhcp-fallback] {lines[i]}'
            DHCPCD_CONF.write_text(''.join(lines))
            log.info(f"[dhcpcd-fallback] commented static block for {interface}")
        except Exception as e:
            log.error(f"[dhcpcd-fallback] failed to rewrite dhcpcd.conf: {e}")
            # Try to restore the backup we just made
            try:
                shutil.copy2(DHCPCD_BACKUP, DHCPCD_CONF)
            except Exception:
                pass
            return False
        try:
            subprocess.run(['systemctl', 'restart', 'dhcpcd'],
                          capture_output=True, timeout=30)
            return True
        except Exception as e:
            log.error(f"[dhcpcd-fallback] dhcpcd restart failed: {e}")
            return False

    def _restore_dhcpcd_static(self):
        """Restore /etc/dhcpcd.conf from DHCPCD_BACKUP and restart dhcpcd."""
        import shutil
        if not DHCPCD_BACKUP.exists():
            log.warning("[dhcpcd-fallback] no backup file to restore")
            return False
        try:
            shutil.copy2(DHCPCD_BACKUP, DHCPCD_CONF)
            subprocess.run(['systemctl', 'restart', 'dhcpcd'],
                          capture_output=True, timeout=30)
            log.info("[dhcpcd-fallback] static config restored from backup")
            return True
        except Exception as e:
            log.error(f"[dhcpcd-fallback] restore failed: {e}")
            return False

    def _load_dhcp_fallback_state(self):
        """Load persistent DHCP fallback state. If last attempt was within
        DHCP_FALLBACK_COOLDOWN_HOURS, mark `dhcp_fallback_attempted=True` so we
        don't retry across a reboot — the only loop guard for this escalation.
        """
        try:
            if DHCP_FALLBACK_STATE_FILE.exists():
                data = json.loads(DHCP_FALLBACK_STATE_FILE.read_text())
                ts = data.get('last_attempt_at')
                if ts:
                    self._dhcp_fallback_last_attempt = datetime.fromisoformat(ts)
                    self._dhcp_fallback_method = data.get('method')
                    age_h = (datetime.now() - self._dhcp_fallback_last_attempt).total_seconds() / 3600
                    if age_h < DHCP_FALLBACK_COOLDOWN_HOURS:
                        self.dhcp_fallback_attempted = True
                        log.info(
                            f"[dhcp-fallback] cooldown active "
                            f"({age_h:.1f}h since last {self._dhcp_fallback_method or 'attempt'}; "
                            f"min={DHCP_FALLBACK_COOLDOWN_HOURS}h)"
                        )
        except Exception as e:
            log.debug(f"[dhcp-fallback] could not load state: {e}")

    def _save_dhcp_fallback_state(self, method, outcome):
        """Persist last attempt timestamp + outcome (cross-reboot cooldown)."""
        try:
            LOG_DIR.mkdir(parents=True, exist_ok=True)
            DHCP_FALLBACK_STATE_FILE.write_text(json.dumps({
                'last_attempt_at': datetime.now().isoformat(),
                'method': method,
                'outcome': outcome,
                'version': VERSION,
            }, indent=2))
            self._dhcp_fallback_last_attempt = datetime.now()
            self._dhcp_fallback_method = method
        except Exception as e:
            log.error(f"[dhcp-fallback] could not save state: {e}")

    def _get_current_network_config(self, interface, conn_name):
        """Get current network configuration for backup."""
        config = {
            'interface': interface,
            'connection': conn_name,
            'timestamp': datetime.now().isoformat(),
        }
        try:
            result = subprocess.run(
                ['nmcli', '-t', '-f', 'IP4.ADDRESS', 'device', 'show', interface],
                capture_output=True, text=True, timeout=5
            )
            for line in result.stdout.strip().split('\n'):
                if 'IP4.ADDRESS' in line:
                    config['ip'] = line.split(':', 1)[1].strip()
                    break
            result = subprocess.run(
                ['nmcli', '-t', '-f', 'IP4.GATEWAY', 'device', 'show', interface],
                capture_output=True, text=True, timeout=5
            )
            for line in result.stdout.strip().split('\n'):
                if 'IP4.GATEWAY' in line:
                    config['gateway'] = line.split(':', 1)[1].strip()
                    break
            result = subprocess.run(
                ['nmcli', '-t', '-f', 'IP4.DNS', 'device', 'show', interface],
                capture_output=True, text=True, timeout=5
            )
            dns_servers = []
            for line in result.stdout.strip().split('\n'):
                if 'IP4.DNS' in line:
                    dns_servers.append(line.split(':', 1)[1].strip())
            if dns_servers:
                config['dns'] = ','.join(dns_servers)
        except Exception as e:
            log.warning(f"[dhcp-fallback] Could not read full network config: {e}")
        return config

    def _restore_static_config(self, backup):
        """Restore static IP configuration from backup."""
        conn_name = backup.get('connection', 'eth0')
        ip = backup.get('ip', '')
        gateway = backup.get('gateway', '')
        dns = backup.get('dns', '')
        log.info(f"[dhcp-fallback] Restoring static config: IP={ip}, GW={gateway}, DNS={dns}")
        try:
            commands = [
                ['sudo', 'nmcli', 'connection', 'modify', conn_name, 'ipv4.method', 'manual'],
                ['sudo', 'nmcli', 'connection', 'modify', conn_name, 'ipv4.addresses', ip],
                ['sudo', 'nmcli', 'connection', 'modify', conn_name, 'ipv4.gateway', gateway],
            ]
            if dns:
                commands.append(['sudo', 'nmcli', 'connection', 'modify', conn_name, 'ipv4.dns', dns])
            for cmd in commands:
                result = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
                if result.returncode != 0:
                    log.error(f"[dhcp-fallback] Restore failed: {' '.join(cmd)} -> {result.stderr}")
            subprocess.run(['sudo', 'nmcli', 'connection', 'down', conn_name],
                          capture_output=True, text=True, timeout=10)
            subprocess.run(['sudo', 'nmcli', 'connection', 'up', conn_name],
                          capture_output=True, text=True, timeout=10)
            log.info("[dhcp-fallback] Static config restored successfully")
            return True
        except Exception as e:
            log.error(f"[dhcp-fallback] Failed to restore static config: {e}")
            return False

    def try_dhcp_fallback(self):
        """Try switching to DHCP when static IP has no connectivity.
        Dispatches to nmcli (NetworkManager) or dhcpcd backend automatically.
        At most one attempt per 24h (cooldown persisted in DHCP_FALLBACK_STATE_FILE)
        — that's the loop guard against repeated reboot-then-flap cycles.
        Restores the previous static config if DHCP doesn't help.
        """
        if self.dhcp_fallback_attempted:
            return False

        if NETWORK_CHANGE_KILLSWITCH.exists():
            log.info("[dhcp-fallback] Kill switch active (/etc/gravae/no_network_change), skipping")
            alerts.add("dhcp_fallback_skipped", "info",
                "DHCP fallback skipped: kill switch active",
                {"offline_minutes": self.get_offline_minutes()})
            return False

        interface = self._get_primary_interface()
        nm_running = self._is_networkmanager_running()
        nm_static = nm_running and self._is_static_ip_nmcli(interface)
        dhcpcd_static = self._dhcpcd_has_static(interface)

        if not nm_static and not dhcpcd_static:
            log.info(f"[dhcp-fallback] Interface {interface} is already DHCP "
                     f"(nm_running={nm_running}), skipping")
            return False

        # Prefer the backend that actually has the static config.
        method = 'nmcli' if nm_static else 'dhcpcd'
        offline_min = self.get_offline_minutes()
        self.dhcp_fallback_attempted = True
        log.warning(f"[dhcp-fallback] Attempting after {offline_min:.0f}min offline "
                    f"(interface={interface}, method={method})")

        if method == 'nmcli':
            outcome = self._try_dhcp_fallback_nmcli(interface, offline_min)
        else:
            outcome = self._try_dhcp_fallback_dhcpcd(interface, offline_min)

        self._save_dhcp_fallback_state(method, 'success' if outcome else 'failed')
        return outcome

    def _try_dhcp_fallback_nmcli(self, interface, offline_min):
        """nmcli-based DHCP fallback (legacy path, used on NetworkManager Pis)."""
        conn_name = self._get_nm_connection_name(interface)
        log.info(f"[dhcp-fallback/nmcli] connection={conn_name}")

        # Backup current config
        backup = self._get_current_network_config(interface, conn_name)
        try:
            Path("/etc/gravae").mkdir(parents=True, exist_ok=True)
            NETWORK_BACKUP_FILE.write_text(json.dumps(backup, indent=2))
            log.info(f"[dhcp-fallback/nmcli] Config backed up to {NETWORK_BACKUP_FILE}")
        except Exception as e:
            log.error(f"[dhcp-fallback/nmcli] Failed to save backup, aborting: {e}")
            alerts.add("dhcp_fallback_error", "warning",
                f"DHCP fallback aborted: could not save backup ({e})",
                {"offline_minutes": offline_min})
            return False

        # Switch to DHCP
        try:
            for cmd in [
                ['sudo', 'nmcli', 'connection', 'modify', conn_name, 'ipv4.method', 'auto'],
                ['sudo', 'nmcli', 'connection', 'modify', conn_name, 'ipv4.addresses', ''],
                ['sudo', 'nmcli', 'connection', 'modify', conn_name, 'ipv4.gateway', ''],
                ['sudo', 'nmcli', 'connection', 'modify', conn_name, 'ipv4.dns', ''],
            ]:
                subprocess.run(cmd, capture_output=True, text=True, timeout=10)
            subprocess.run(['sudo', 'nmcli', 'connection', 'down', conn_name],
                          capture_output=True, text=True, timeout=10)
            subprocess.run(['sudo', 'nmcli', 'connection', 'up', conn_name],
                          capture_output=True, text=True, timeout=10)
            log.info("[dhcp-fallback/nmcli] Switched to DHCP, waiting 60s...")
        except Exception as e:
            log.error(f"[dhcp-fallback/nmcli] Failed to switch to DHCP: {e}")
            self._restore_static_config(backup)
            return False

        time.sleep(60)

        if self.check_connectivity():
            log.warning("[dhcp-fallback/nmcli] RESTORED connectivity!")
            alerts.add("dhcp_fallback_success", "warning",
                f"Fallback DHCP (nmcli) restaurou conectividade após {offline_min:.0f}min offline. "
                f"Config anterior salva em {NETWORK_BACKUP_FILE}",
                {"offline_minutes": offline_min, "method": "nmcli",
                 "backup": str(NETWORK_BACKUP_FILE)})
            self.actions_taken.append(("dhcp_fallback_nmcli_success", datetime.now().isoformat()))
            return True
        else:
            log.warning("[dhcp-fallback/nmcli] Did NOT restore connectivity, reverting")
            self._restore_static_config(backup)
            alerts.add("dhcp_fallback_failed", "warning",
                f"DHCP fallback (nmcli) falhou após {offline_min:.0f}min offline. Config restaurada.",
                {"offline_minutes": offline_min, "method": "nmcli"})
            self.actions_taken.append(("dhcp_fallback_nmcli_failed", datetime.now().isoformat()))
            return False

    def _try_dhcp_fallback_dhcpcd(self, interface, offline_min):
        """dhcpcd-based DHCP fallback for Pis without NetworkManager.
        Comments the static block, restarts dhcpcd, validates connectivity.
        Reverts the file from .gravae-backup if it didn't help.
        """
        # Save semantic backup (JSON) for alerting/observability
        backup = self._dhcpcd_get_static_config(interface)
        try:
            Path("/etc/gravae").mkdir(parents=True, exist_ok=True)
            NETWORK_BACKUP_FILE.write_text(json.dumps(backup, indent=2))
            log.info(f"[dhcp-fallback/dhcpcd] semantic backup -> {NETWORK_BACKUP_FILE}")
        except Exception as e:
            log.warning(f"[dhcp-fallback/dhcpcd] could not save semantic backup: {e}")

        if not self._switch_dhcpcd_to_auto(interface):
            log.error("[dhcp-fallback/dhcpcd] switch to DHCP failed, attempting restore")
            self._restore_dhcpcd_static()
            alerts.add("dhcp_fallback_error", "warning",
                "DHCP fallback (dhcpcd) abortado: erro ao reescrever dhcpcd.conf",
                {"offline_minutes": offline_min, "method": "dhcpcd"})
            return False

        log.info("[dhcp-fallback/dhcpcd] dhcpcd restarted, waiting 60s for lease...")
        time.sleep(60)

        if self.check_connectivity():
            log.warning("[dhcp-fallback/dhcpcd] RESTORED connectivity!")
            alerts.add("dhcp_fallback_success", "warning",
                f"Fallback DHCP (dhcpcd) restaurou conectividade após {offline_min:.0f}min offline. "
                f"Backup do dhcpcd.conf em {DHCPCD_BACKUP}",
                {"offline_minutes": offline_min, "method": "dhcpcd",
                 "backup": str(DHCPCD_BACKUP), "previous_static": backup})
            self.actions_taken.append(("dhcp_fallback_dhcpcd_success", datetime.now().isoformat()))
            return True
        else:
            log.warning("[dhcp-fallback/dhcpcd] Did NOT restore connectivity, reverting")
            self._restore_dhcpcd_static()
            alerts.add("dhcp_fallback_failed", "warning",
                f"DHCP fallback (dhcpcd) falhou após {offline_min:.0f}min offline. Config restaurada.",
                {"offline_minutes": offline_min, "method": "dhcpcd"})
            self.actions_taken.append(("dhcp_fallback_dhcpcd_failed", datetime.now().isoformat()))
            return False

    def _load_reboot_state(self):
        """Load reboot timestamps from persistent file."""
        try:
            if REBOOT_STATE_FILE.exists():
                data = json.loads(REBOOT_STATE_FILE.read_text())
                self.reboot_timestamps = data.get("timestamps", [])
                # Prune entries older than 24h
                cutoff = (datetime.now() - timedelta(hours=24)).isoformat()
                self.reboot_timestamps = [t for t in self.reboot_timestamps if t > cutoff]
        except Exception as e:
            log.debug(f"Could not load reboot state: {e}")
            self.reboot_timestamps = []

    def _save_reboot_state(self):
        """Save reboot timestamps to persistent file."""
        try:
            LOG_DIR.mkdir(parents=True, exist_ok=True)
            REBOOT_STATE_FILE.write_text(json.dumps({
                "timestamps": self.reboot_timestamps,
                "version": VERSION,
            }))
        except Exception as e:
            log.error(f"Could not save reboot state: {e}")

    def _get_uptime_seconds(self):
        """Get system uptime in seconds."""
        try:
            with open("/proc/uptime", "r") as f:
                return float(f.read().split()[0])
        except:
            return 999999  # Assume long uptime if we can't read

    def _can_reboot(self):
        """Check if it's safe to reboot."""
        # Anti boot-loop: don't reboot if system just started
        uptime = self._get_uptime_seconds()
        if uptime < MIN_UPTIME_BEFORE_REBOOT:
            log.warning(f"Reboot blocked: uptime only {uptime:.0f}s (need {MIN_UPTIME_BEFORE_REBOOT}s)")
            return False

        # Max reboots per day
        cutoff = (datetime.now() - timedelta(hours=24)).isoformat()
        recent_reboots = [t for t in self.reboot_timestamps if t > cutoff]
        if len(recent_reboots) >= MAX_REBOOTS_PER_DAY:
            log.warning(f"Reboot blocked: already {len(recent_reboots)} reboots in last 24h (max {MAX_REBOOTS_PER_DAY})")
            return False

        return True

    def reboot_system(self):
        """Reboot the system as last resort after extended connectivity loss."""
        if not self._can_reboot():
            return False

        offline_min = self.get_offline_minutes()
        reboot_count = len(self.reboot_timestamps) + 1
        log.warning(f"Escalation: REBOOTING system after {offline_min:.0f}min offline (reboot {reboot_count}/{MAX_REBOOTS_PER_DAY} today)")

        # Record this reboot BEFORE rebooting
        self.reboot_timestamps.append(datetime.now().isoformat())
        self._save_reboot_state()

        alerts.add(
            "system_reboot",
            "critical",
            f"Reiniciando sistema após {offline_min:.0f} min sem internet (reboot {reboot_count}/{MAX_REBOOTS_PER_DAY} hoje)",
            {"offline_minutes": offline_min, "reboot_count": reboot_count, "uptime": self._get_uptime_seconds()}
        )

        self.actions_taken.append(("reboot", datetime.now().isoformat()))

        try:
            # Sync filesystem before reboot
            subprocess.run(["sync"], timeout=10)
            # Use systemctl reboot (clean shutdown)
            subprocess.run(["systemctl", "reboot"], timeout=10)
        except Exception as e:
            log.error(f"Reboot failed: {e}")
            return False

        return True

    def update(self):
        was_online = self.is_online
        self.is_online = self.check_connectivity()

        if self.is_online:
            if not was_online:
                offline_duration = self.get_offline_minutes()
                log.info(f"Connectivity restored after {offline_duration:.1f} minutes")
                alerts.add(
                    "connectivity_restored",
                    "info",
                    f"Connectivity restored after {offline_duration:.1f} minutes offline",
                    {"offline_minutes": offline_duration, "actions_taken": self.actions_taken}
                )

            # Reset state
            self.offline_since = None
            self._offline_since_mono = None
            self.last_successful_ping = datetime.now()
            self.escalation_level = 0
            self.actions_taken = []
            self.dhcp_fallback_attempted = False
            return True

        # We're offline
        if was_online:
            self.offline_since = datetime.now()
            self._offline_since_mono = time.monotonic()
            log.warning("Connectivity lost")
            alerts.add("connectivity_lost", "warning", "Internet connectivity lost")

        offline_minutes = self.get_offline_minutes()

        # Escalation: cloudflared(30m) → networking(60m) → DHCP fallback(120m) → reboot(240m)
        # UM degrau por ciclo, em ordem: mesmo que o tempo offline já passe de
        # 4h, reiniciar a rede vem antes do reboot (era o que teria resolvido a
        # Glory Soccer — lease DHCP perdido). E o reboot só conta como feito se
        # aconteceu: bloqueado (uptime < 5 min, teto diário) o nível fica em 3 e
        # o próximo ciclo tenta de novo — antes ficava preso em 4 pra sempre.
        if self.escalation_level < 1 and offline_minutes >= ESCALATION_RESTART_CLOUDFLARED:
            self.escalation_level = 1
            self.restart_cloudflared()

        elif self.escalation_level < 2 and offline_minutes >= ESCALATION_RESTART_NETWORKING:
            self.escalation_level = 2
            self.restart_networking()

        elif self.escalation_level < 3 and offline_minutes >= ESCALATION_DHCP_FALLBACK:
            # Level 3: Try DHCP fallback after 2 hours (only for static IP interfaces)
            self.escalation_level = 3
            self.try_dhcp_fallback()

        elif self.escalation_level < 4 and offline_minutes >= ESCALATION_REBOOT:
            # Level 4: Reboot after 4 hours offline (with safety checks)
            if self.reboot_system():
                self.escalation_level = 4

        # After Level 4 (reboot attempted), log periodically
        if offline_minutes >= ESCALATION_REBOOT and self.escalation_level >= 4:
            hours_offline = offline_minutes / 60
            if int(offline_minutes) % 30 == 0:
                log.warning(f"Extended connectivity loss: {hours_offline:.1f}h offline. "
                           f"Reboot was attempted. Waiting for internet to return.")

        return False

# === Tunnel Readiness Watchdog ===
class TunnelReadinessWatchdog:
    """Reinicia o cloudflared quando a internet está boa mas o túnel não sobe.

    O ConnectivitySentinel só olha a internet (ping/TCP por IP). Se ela está ok,
    ele nunca escala, nem quando o cloudflared está preso sem nenhuma conexão
    com a borda. Caso real: Summer Caminho das Árvores, 14/11 11h → 16/11 10h.
    A internet voltou de uma queda, mas o cloudflared ficou 47h tentando o
    mesmo endereço (DNS da operadora devolvendo lixo/IPv6). Speedtest dava
    64 Mbps e a arena aparecia offline no OPS. Ao religar a Pi, o túnel
    conectou de primeira, então um restart do serviço teria resolvido.

    Fonte da verdade: o /ready das métricas locais do cloudflared
    (127.0.0.1:20241-20245), que responde readyConnections. Se o endpoint não
    responde (versão sem métricas, serviço parado), não age, porque o
    ServiceGuardian já cuida de serviço parado.
    """

    METRICS_PORTS = (20241, 20242, 20243, 20244, 20245)
    NOT_READY_MINUTES = 10      # internet ok + túnel com 0 conexões por 10 min → restart
    RESTART_COOLDOWN_MINUTES = 15
    MAX_RESTARTS_PER_DAY = 6

    def __init__(self):
        self._not_ready_since = None   # time.monotonic()
        self._last_restart = None      # time.monotonic()
        self._restarts = []            # time.monotonic() dos restarts nas últimas 24h
        self._port = None

    def _fetch_ready(self, port):
        """(http_status, readyConnections) ou None se a porta não responde."""
        import urllib.request
        import urllib.error
        url = f"http://127.0.0.1:{port}/ready"
        try:
            with urllib.request.urlopen(url, timeout=3) as r:
                body = r.read().decode("utf-8", "replace")
                status = r.status
        except urllib.error.HTTPError as e:
            status = e.code
            try:
                body = e.read().decode("utf-8", "replace")
            except Exception:
                body = ""
        except Exception:
            return None
        try:
            ready = int(json.loads(body).get("readyConnections", 0))
        except Exception:
            ready = 0
        return status, ready

    def ready_connections(self):
        """Número de conexões prontas, ou None se não deu para medir."""
        ports = ([self._port] if self._port else []) + [p for p in self.METRICS_PORTS if p != self._port]
        for port in ports:
            res = self._fetch_ready(port)
            if res is None:
                continue
            self._port = port
            status, ready = res
            return ready if status == 200 else 0
        return None

    def _cloudflared_active(self):
        try:
            r = subprocess.run(["systemctl", "is-active", "cloudflared"],
                               capture_output=True, text=True, timeout=5)
            return r.stdout.strip() == "active"
        except Exception:
            return False

    def _restart(self):
        try:
            subprocess.run(["systemctl", "restart", "cloudflared"], capture_output=True, timeout=30)
            return True
        except Exception as e:
            log.error(f"[tunnel-watchdog] restart cloudflared falhou: {e}")
            return False

    def check(self, internet_online, now=None):
        """Retorna True se reiniciou o cloudflared nesta rodada."""
        now = time.monotonic() if now is None else now
        if DIRECT_CONNECTION or not internet_online:
            # Sem internet quem escala é o ConnectivitySentinel.
            self._not_ready_since = None
            return False
        if not self._cloudflared_active():
            self._not_ready_since = None
            return False

        ready = self.ready_connections()
        if ready is None or ready > 0:
            self._not_ready_since = None
            return False

        if self._not_ready_since is None:
            self._not_ready_since = now
            log.warning("[tunnel-watchdog] internet ok mas cloudflared com 0 conexões prontas")
            return False

        stuck_min = (now - self._not_ready_since) / 60
        if stuck_min < self.NOT_READY_MINUTES:
            return False
        if self._last_restart is not None and (now - self._last_restart) / 60 < self.RESTART_COOLDOWN_MINUTES:
            return False
        self._restarts = [t for t in self._restarts if now - t < 86400]
        if len(self._restarts) >= self.MAX_RESTARTS_PER_DAY:
            if int(stuck_min) % 60 == 0:
                log.warning(f"[tunnel-watchdog] túnel fora há {stuck_min:.0f} min, teto de restarts do dia atingido")
            return False

        log.warning(f"[tunnel-watchdog] túnel sem conexão há {stuck_min:.0f} min com internet ok - reiniciando cloudflared")
        ok = self._restart()
        self._last_restart = now
        self._restarts.append(now)
        alerts.add(
            "tunnel_stuck_restarted",
            "warning",
            f"Internet ok mas túnel Cloudflare sem conexão há {stuck_min:.0f} min - cloudflared reiniciado",
            {"stuck_minutes": round(stuck_min, 1), "restart_ok": ok},
        )
        return True


# NetworkRecovery REMOVED in v1.9.0 - modifying network config is too dangerous.
# Phoenix will NEVER touch dhcpcd.conf or switch between DHCP/static IP.
# DHCP fallback ADDED in v1.11.0 with safety: backup+restore, kill switch, 1 attempt per cycle.
# Reboot RE-ADDED in v1.10.0 with safety: 4h threshold, 3/day limit, 5min uptime guard.


def parse_speedtest_simple(stdout):
    """Lê a saída de `speedtest-cli --simple` → (download, upload) em Mbps (None se faltar)."""
    vals = {}
    for line in (stdout or '').splitlines():
        m = re.match(r'^(Download|Upload):\s+([\d.]+)\s+Mbit/s', line.strip())
        if m:
            vals[m.group(1)] = round(float(m.group(2)), 1)
    return vals.get('Download'), vals.get('Upload')


def curl_speed_mbps(returncode, out):
    """%{speed_*} do curl (B/s) → Mbps. Timeout (rc 28) com bytes transferidos ainda é
    medição válida — é justamente o link lento que estoura o -m. Qualquer outro erro → None."""
    out = (out or '').strip()
    if not out:
        return None
    bps = float(out)
    if returncode == 0 or (returncode == 28 and bps > 0):
        return round(bps * 8 / 1e6, 1)
    return None


def classify_speed(download_mbps, upload_mbps):
    """(slow, very_slow, motivo). Upload baixo pesa tanto quanto download baixo."""
    very = []
    slow = []
    if download_mbps is not None:
        if download_mbps < DOWNLOAD_VERY_SLOW_MBPS:
            very.append(f"download {download_mbps} Mbps")
        elif download_mbps < DOWNLOAD_SLOW_MBPS:
            slow.append(f"download {download_mbps} Mbps")
    if upload_mbps is not None:
        if upload_mbps < UPLOAD_VERY_SLOW_MBPS:
            very.append(f"upload {upload_mbps} Mbps")
        elif upload_mbps < UPLOAD_SLOW_MBPS:
            slow.append(f"upload {upload_mbps} Mbps")
    very_slow = bool(very)
    return (very_slow or bool(slow)), very_slow, ', '.join(very + slow)


# === Resource Monitor ===
class ResourceMonitor:
    def __init__(self):
        self.undervoltage_alerted = False  # Avoid spamming alerts
        self.last_voltage_check = 0  # Timestamp for daily voltage check
        self.last_speed_test = 0  # Timestamp for speed test
        self.download_speed_mbps = None  # Last measured download speed
        self.upload_speed_mbps = None  # Last measured upload speed
        self.slow_internet = False  # download < 30 ou upload < 10 Mbps
        self.very_slow_internet = False  # download < 10 ou upload < 5 Mbps
        self.speedtest_install_tried = False  # apt-get install só uma vez por processo

    def get_throttled(self):
        """Check Raspberry Pi throttling/voltage status via vcgencmd.
        Bit flags from 'vcgencmd get_throttled':
          0: Under-voltage detected (now)
          1: ARM frequency capped (now)
          2: Currently throttled (now)
          3: Soft temperature limit active (now)
         16: Under-voltage has occurred (since boot)
         17: ARM frequency capping has occurred
         18: Throttling has occurred
         19: Soft temperature limit has occurred
        """
        try:
            result = subprocess.run(
                ["vcgencmd", "get_throttled"],
                capture_output=True, text=True, timeout=5
            )
            if result.returncode == 0:
                # Output: throttled=0x50000
                value = result.stdout.strip().split("=")[-1]
                return int(value, 16)
        except:
            pass
        return None

    def get_voltage(self):
        """Read core voltage via vcgencmd. Returns float (e.g. 1.2000)."""
        try:
            result = subprocess.run(
                ["vcgencmd", "measure_volts", "core"],
                capture_output=True, text=True, timeout=5
            )
            if result.returncode == 0:
                # Output: volt=1.2000V
                value = result.stdout.strip().replace("volt=", "").replace("V", "")
                return float(value)
        except:
            pass
        return None

    def get_temperature(self):
        try:
            with open("/sys/class/thermal/thermal_zone0/temp", "r") as f:
                return int(f.read().strip()) / 1000
        except:
            return None

    def get_disk_usage(self):
        try:
            st = os.statvfs("/")
            total = st.f_frsize * st.f_blocks
            used = total - (st.f_frsize * st.f_bavail)
            return (used / total) * 100 if total > 0 else 0
        except:
            return None

    def get_memory_usage(self):
        try:
            with open("/proc/meminfo", "r") as f:
                meminfo = {}
                for line in f:
                    parts = line.split()
                    if len(parts) >= 2:
                        meminfo[parts[0].rstrip(":")] = int(parts[1])

                total = meminfo.get("MemTotal", 0)
                free = meminfo.get("MemFree", 0) + meminfo.get("Buffers", 0) + meminfo.get("Cached", 0)
                used = total - free
                return (used / total) * 100 if total > 0 else 0
        except:
            return None

    def _speedtest_cli(self):
        """speedtest-cli (download + upload). Instala via apt uma vez se faltar."""
        cmd = ['speedtest-cli', '--simple', '--secure']
        try:
            result = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
        except FileNotFoundError:
            if self.speedtest_install_tried:
                return None, None
            self.speedtest_install_tried = True
            # Debian 13 recusa `pip3 install` (PEP 668); o pacote do apt existe.
            try:
                subprocess.run(['apt-get', 'install', '-y', '-q', 'speedtest-cli'],
                               capture_output=True, timeout=300,
                               env={**os.environ, 'DEBIAN_FRONTEND': 'noninteractive'})
                result = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
            except Exception as e:
                log.debug(f"speedtest-cli install failed: {e}")
                return None, None
        except Exception as e:
            log.debug(f"speedtest-cli failed: {e}")
            return None, None
        if result.returncode != 0:
            log.debug(f"speedtest-cli rc={result.returncode}: {result.stderr.strip()[:200]}")
            return None, None
        return parse_speedtest_simple(result.stdout)

    def _speedtest_cloudflare(self):
        """curl contra speed.cloudflare.com — mesmo caminho do túnel e dos clipes."""
        down = up = None
        try:
            r = subprocess.run(['curl', '-s', '-o', '/dev/null', '-m', '40', '-w', '%{speed_download}',
                                CF_SPEED_DOWN_URL], capture_output=True, text=True, timeout=50)
            down = curl_speed_mbps(r.returncode, r.stdout)
        except Exception as e:
            log.debug(f"cloudflare download test failed: {e}")
        try:
            r = subprocess.run(['curl', '-s', '-o', '/dev/null', '-m', '60', '-w', '%{speed_upload}',
                                '--data-binary', '@-', CF_SPEED_UP_URL],
                               input=os.urandom(CF_SPEED_UP_BYTES), capture_output=True, timeout=70)
            up = curl_speed_mbps(r.returncode, r.stdout.decode())
        except Exception as e:
            log.debug(f"cloudflare upload test failed: {e}")
        return down, up

    def check_speed(self):
        """Download e upload. Cloudflare via curl primeiro; speedtest-cli só se o Cloudflare não medir.

        FitSoccer (30/10/2026): o speedtest-cli 2.1.3 não consegue mais a lista de
        servidores, cai num servidor a 2.400 km (Fremont, CA) e devolve 1,9/2,7 Mbps
        num link de 62/27 Mbps — alerta de "internet muito lenta" falso. Como ele
        "funcionava", o Cloudflare (que mede certo) nunca rodava.
        """
        down, up = self._speedtest_cloudflare()
        if down is None and up is None:
            down, up = self._speedtest_cli()

        if down is not None or up is not None:
            self.download_speed_mbps = down
            self.upload_speed_mbps = up
            was_slow = self.slow_internet
            was_very_slow = self.very_slow_internet
            self.slow_internet, self.very_slow_internet, motivo = classify_speed(down, up)
            data = {"speed_mbps": down, "upload_mbps": up}
            if self.very_slow_internet and not was_very_slow:
                alerts.add("very_slow_internet", "critical", f"Internet muito lenta: {motivo}", data)
            elif self.slow_internet and not was_slow and not self.very_slow_internet:
                alerts.add("slow_internet", "warning", f"Internet lenta: {motivo}", data)
            elif not self.slow_internet and was_slow:
                alerts.add("internet_recovered", "info",
                           f"Internet normalizada: download {down} / upload {up} Mbps", data)
            label = '(muito lenta!)' if self.very_slow_internet else '(lenta)' if self.slow_internet else '(ok)'
            log.info(f"Speed test: download {down} / upload {up} Mbps {label}")
            try:
                import json as _json
                with open(SPEED_TEST_FILE, 'w') as _f:
                    _json.dump({"speed_mbps": down, "upload_mbps": up, "slow": self.slow_internet,
                                "very_slow": self.very_slow_internet, "timestamp": time.time()}, _f)
            except Exception:
                pass
        else:
            log.warning("Speed test failed")
        self.last_speed_test = time.time()

    def check_resources(self):
        issues = []

        # Temperature
        temp = self.get_temperature()
        if temp:
            if temp >= TEMP_CRITICAL:
                issues.append(("temperature", "critical", f"CPU temperature critical: {temp}°C"))
                alerts.add("temperature_critical", "critical", f"CPU temperature: {temp}°C")
            elif temp >= TEMP_WARNING:
                issues.append(("temperature", "warning", f"CPU temperature high: {temp}°C"))

        # Disk
        disk = self.get_disk_usage()
        if disk:
            if disk >= DISK_CRITICAL:
                issues.append(("disk", "critical", f"Disk usage critical: {disk:.1f}%"))
                alerts.add("disk_critical", "critical", f"Disk usage: {disk:.1f}%")
                self._cleanup_disk()
            elif disk >= DISK_WARNING:
                issues.append(("disk", "warning", f"Disk usage high: {disk:.1f}%"))

        # Memory
        memory = self.get_memory_usage()
        if memory:
            if memory >= MEMORY_CRITICAL:
                issues.append(("memory", "critical", f"Memory usage critical: {memory:.1f}%"))
                alerts.add("memory_critical", "critical", f"Memory usage: {memory:.1f}%")
            elif memory >= MEMORY_WARNING:
                issues.append(("memory", "warning", f"Memory usage high: {memory:.1f}%"))

        # Voltage / Throttling (Raspberry Pi)
        throttled = self.get_throttled()
        if throttled is not None:
            under_voltage_now = bool(throttled & 0x1)
            freq_capped_now = bool(throttled & 0x2)
            throttled_now = bool(throttled & 0x4)
            under_voltage_boot = bool(throttled & 0x10000)

            if under_voltage_now:
                voltage = self.get_voltage()
                issues.append(("voltage", "critical", "Under-voltage detected - power supply inadequate"))
                if not self.undervoltage_alerted:
                    alerts.add(
                        "undervoltage",
                        "critical",
                        "Tensão baixa detectada - fonte de alimentação inadequada",
                        {"throttled_hex": hex(throttled), "voltage": voltage, "freq_capped": freq_capped_now, "throttled": throttled_now}
                    )
                    self.undervoltage_alerted = True
            elif under_voltage_boot and not under_voltage_now:
                # Voltage recovered but happened since boot
                if self.undervoltage_alerted:
                    voltage = self.get_voltage()
                    alerts.add(
                        "undervoltage_recovered",
                        "warning",
                        "Tensão normalizada, mas houve queda desde o boot",
                        {"throttled_hex": hex(throttled), "voltage": voltage}
                    )
                    self.undervoltage_alerted = False
            else:
                self.undervoltage_alerted = False

            if throttled_now and not under_voltage_now:
                issues.append(("throttling", "warning", "CPU throttled due to thermal/power constraints"))

        return issues

    def _cleanup_disk(self):
        """Clean up disk space when critical"""
        log.warning("Cleaning up disk space")
        try:
            # Clean old logs
            subprocess.run(["journalctl", "--vacuum-time=7d"], capture_output=True)

            # Clean apt cache
            subprocess.run(["apt-get", "clean"], capture_output=True)

            # Clean old phoenix logs (keep last 3)
            log_files = sorted(LOG_DIR.glob("phoenix.log.*"))
            for old_log in log_files[:-3]:
                old_log.unlink()

            alerts.add("disk_cleanup", "info", "Performed disk cleanup due to low space")
        except Exception as e:
            log.error(f"Disk cleanup failed: {e}")

# === Webhook Sender ===
class WebhookSender:
    """Sends Phoenix incidents to the Gravae/Replayme API webhook."""

    # Map Phoenix alert types to webhook event types
    ALERT_TYPE_MAP = {
        "service_down": ("service_down", None),
        "service_recovered": ("service_up", None),
        "service_restarted": ("service_down", None),
        "service_restart_failed": ("service_down", None),
        "connectivity_lost": ("device_offline", "cloudflared"),
        "connectivity_restored": ("service_up", "cloudflared"),
        "connectivity_action": ("service_down", "cloudflared"),
        "tunnel_stuck_restarted": ("service_down", "cloudflared"),
        "monitor_status_change": ("monitor_offline", "camera"),
        "monitor_recovered": ("service_up", "camera"),
        "temperature_critical": ("resource_warning", "temperature"),
        "disk_critical": ("resource_warning", "disk"),
        "memory_critical": ("resource_warning", "memory"),
        "undervoltage": ("resource_warning", "undervoltage"),
        "undervoltage_recovered": ("resource_warning", "undervoltage"),
        "voltage_low": ("resource_warning", "undervoltage"),
        "system_reboot": ("device_offline", None),
    }

    def __init__(self):
        self.webhook_url = None
        self.ops_webhook_url = None
        self.platform = None
        self.device_serial = None
        self.device_name = None
        self.arena_name = None
        self._load_config()

    def _load_config(self):
        try:
            if CONFIG_PATH.exists():
                config = json.loads(CONFIG_PATH.read_text())
                self.arena_name = config.get("arenaName")
                self.device_name = config.get("deviceName", self.arena_name)

                # Detect platform from email or explicit config
                email = config.get("shinobiEmail", "")
                if config.get("platform"):
                    self.platform = config["platform"]
                elif "replayme" in email:
                    self.platform = "replayme"
                else:
                    self.platform = "gravae"

                self.webhook_url = config.get("webhookUrl") or WEBHOOK_URLS.get(self.platform)

                # ⚠️ O instalador grava a URL do OPS como **platformWebhookUrl**,
                # mas por anos so se leu `webhookUrl` acima — chave que NAO existe
                # no device.json. Resultado: o destino do OPS era descartado em
                # silencio e a tabela `phoenix_alerts` ficou vazia na frota
                # inteira. Lido separado (e nao como fallback) pra continuar
                # mandando pro webhook do produto tambem.
                self.ops_webhook_url = config.get("platformWebhookUrl")
                if self.ops_webhook_url == self.webhook_url:
                    self.ops_webhook_url = None

            # Read device serial
            try:
                with open("/proc/cpuinfo") as f:
                    for line in f:
                        if line.startswith("Serial"):
                            self.device_serial = line.split(":")[1].strip()
                            break
            except Exception:
                pass

            log.info(f"Webhook configured: platform={self.platform}, url={self.webhook_url}, ops_url={self.ops_webhook_url}, serial={self.device_serial}")
        except Exception as e:
            log.warning(f"Webhook config load failed: {e}")

    # Map systemd service names to webhook 'what' values
    SERVICE_NAME_MAP = {
        "gravae-agent": "agent",
        "cloudflared": "cloudflared",
        WG_UNIT: "vpn",
        "gravae-buttons": "button_daemon",
        "shinobi": "shinobi",
        "mariadb": "shinobi",  # MariaDB down = Shinobi problem
    }

    def _extract_service_name(self, message):
        """Extract the service name from alert messages like 'Service cloudflared is down'."""
        if "Service " in message:
            # "Service cloudflared is down" → "cloudflared"
            parts = message.split("Service ", 1)
            if len(parts) > 1:
                name = parts[1].split(" ")[0]
                return self.SERVICE_NAME_MAP.get(name, name)
        return None

    def _alert_to_event(self, alert):
        """Convert a Phoenix alert to a webhook event."""
        alert_type = alert.get("type", "")
        message = alert.get("message", "")
        mapped = self.ALERT_TYPE_MAP.get(alert_type)

        if not mapped:
            event_type = "service_down" if "down" in alert_type or "fail" in alert_type else "resource_warning"
            what = alert_type
        else:
            event_type, what = mapped
        if DIRECT_CONNECTION and what == "cloudflared":
            what = "vpn"

        # Extract 'what' from message (service name) or details
        details = alert.get("details") or {}
        if what is None:
            what = self._extract_service_name(message) or details.get("service") or details.get("what") or alert_type

        event = {
            "type": event_type,
            "what": what,
            "device": {
                "serial": self.device_serial,
                "name": self.device_name,
            },
            "arena": {
                "name": self.arena_name,
                "platform": self.platform,
            },
            "timestamp": alert.get("timestamp", datetime.now().isoformat()),
            "summary": alert.get("message", ""),
            "details": details,
        }
        return event

    def send_pending(self, alert_queue):
        """Send all pending alerts as webhook events."""
        if not self.webhook_url:
            return

        pending = alert_queue.get_pending(limit=50)
        if not pending:
            return

        # Convert alerts to webhook events
        events = []
        alert_ids = []
        for alert in pending:
            events.append(self._alert_to_event(alert))
            alert_ids.append(alert["id"])

        payload = {
            "events": events,
            "metadata": {
                "phoenixVersion": VERSION,
                "generatedAt": datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%S.000Z"),
            },
        }

        headers = {
            "Authorization": f"Bearer {WEBHOOK_SECRET}",
            # Cloudflare blocks the default Python-urllib User-Agent with error
            # 1010 (HTTP 403) as if it were a bot, so every webhook silently
            # failed fleet-wide. A non-library User-Agent passes the bot check.
            "User-Agent": "curl/7.88.1",
            "X-Phoenix-Timestamp": str(int(time.time())),
            "X-Phoenix-Event-Id": str(uuid.uuid4()),
            "Content-Type": "application/json",
        }

        # Manda pra TODOS os destinos configurados. Antes so ia pro webhook do
        # produto; o do OPS (`platformWebhookUrl` do device.json) era lido com a
        # chave errada em _load_config e ficava sempre None, entao NENHUM alerta
        # da frota chegou no OPS — `phoenix_alerts` estava zerada.
        targets = [u for u in (self.webhook_url, self.ops_webhook_url) if u]
        if not targets:
            return False

        delivered = False
        for url in targets:
            if self._post_events(url, payload, headers, len(events)):
                delivered = True

        # Basta um destino aceitar pra nao reenviar eternamente.
        if delivered:
            alert_queue.mark_synced(alert_ids)
        return delivered

    def _post_events(self, url, payload, headers, event_count):
        """POST com retry num destino. True se o destino aceitou."""
        for attempt in range(WEBHOOK_MAX_RETRIES):
            try:
                import urllib.request
                req = urllib.request.Request(
                    url,
                    data=json.dumps(payload).encode("utf-8"),
                    headers=headers,
                    method="POST",
                )
                with urllib.request.urlopen(req, timeout=WEBHOOK_TIMEOUT) as resp:
                    status = resp.status
                    # Qualquer 2xx conta. Antes so 200/202 eram aceitos e o
                    # endpoint do produto responde **204**: a fila nunca era
                    # marcada como enviada e os mesmos alertas voltavam pra
                    # sempre (7.387 reenvios observados numa unica Pi).
                    if 200 <= status < 300:
                        log.info(f"Webhook sent: {event_count} event(s), status={status}, url={url}")
                        return True
                    elif status == 429:
                        wait = 2 ** attempt
                        log.warning(f"Webhook rate limited em {url}, retentando em {wait}s")
                        time.sleep(wait)
                    else:
                        log.warning(f"Webhook returned {status} em {url}")
                        return False
            except Exception as e:
                if attempt < WEBHOOK_MAX_RETRIES - 1:
                    time.sleep(2 ** attempt)
                else:
                    log.warning(f"Webhook send failed after {WEBHOOK_MAX_RETRIES} attempts em {url}: {e}")
        return False

# Boot report removed in v1.9.0 - Phoenix no longer reboots the system.

# === Hardware Watchdog (DISABLED) ===
class HardwareWatchdog:
    """Hardware watchdog DISABLED in v1.8.2.

    REASON: Opening /dev/watchdog on Raspberry Pi is extremely dangerous.
    The bcm2835_wdt has a ~15 second timeout. If the process dies or the
    system is slow (SD card I/O, heavy boot), the watchdog fires and causes
    a hard reset. Combined with RuntimeWatchdogSec in systemd, this caused
    infinite reboot loops on multiple production devices.

    The systemd WatchdogSec (software) is sufficient for service monitoring.
    Hardware watchdog should NEVER be used on RPi with SD cards.
    """
    def __init__(self):
        self.enabled = False

    def enable(self):
        log.info("Hardware watchdog DISABLED (removed in v1.8.2 - too dangerous on RPi)")
        return False

    def ping(self):
        pass

    def disable(self):
        pass

# === Main Phoenix Daemon ===
class PhoenixDaemon:
    def __init__(self):
        self.running = True
        self.service_guardian = ServiceGuardian()
        self.connectivity = ConnectivitySentinel()
        self.tunnel_watchdog = TunnelReadinessWatchdog()
        self.resources = ResourceMonitor()
        self.webhook = WebhookSender()
        self.watchdog = HardwareWatchdog()
        self.shinobi_watcher = None  # Lazy loaded to save memory
        self.shinobi_epipe_detector = ShinobiCrashLoopDetector(self.service_guardian)
        self.press_auditor = PressToVideoAuditor()
        self.button_health = ButtonHealthWatcher()
        self.empty_cut_watchdog = EmptyCutWatchdog()

        # Setup signal handlers
        signal.signal(signal.SIGTERM, self._handle_signal)
        signal.signal(signal.SIGINT, self._handle_signal)

    def _get_shinobi_watcher(self):
        """Lazy load Shinobi watcher to save memory"""
        if self.shinobi_watcher is None:
            self.shinobi_watcher = ShinobiMonitorWatcher()
        return self.shinobi_watcher

    def _handle_signal(self, signum, frame):
        log.info(f"Received signal {signum}, shutting down")
        self.running = False
        self.watchdog.disable()

    def _cleanup_legacy_files(self):
        """Remove files from older Phoenix versions that are no longer needed."""
        legacy_files = [
            LOG_DIR / "last_will.json",
            LOG_DIR / "escalation_state.json",
            LOG_DIR / "reboot_count.json",
        ]
        for f in legacy_files:
            try:
                if f.exists():
                    f.unlink()
                    log.info(f"Cleaned up legacy file: {f}")
            except Exception as e:
                log.debug(f"Could not remove {f}: {e}")

        # Also restore dhcpcd.conf if Phoenix had disabled static IP lines
        try:
            dhcpcd = Path("/etc/dhcpcd.conf")
            if dhcpcd.exists():
                content = dhcpcd.read_text()
                if "# PHOENIX_DISABLED:" in content:
                    # Restore the original lines
                    new_lines = []
                    for line in content.splitlines():
                        if line.startswith("# PHOENIX_DISABLED: "):
                            new_lines.append(line.replace("# PHOENIX_DISABLED: ", ""))
                        else:
                            new_lines.append(line)
                    dhcpcd.write_text("\n".join(new_lines) + "\n")
                    subprocess.run(["systemctl", "restart", "dhcpcd"], capture_output=True, timeout=30)
                    log.warning("Restored static IP lines that were disabled by older Phoenix version")
                    alerts.add("network_config_restored", "warning",
                              "Restored static IP config disabled by older Phoenix version")
        except Exception as e:
            log.debug(f"Could not check/restore dhcpcd.conf: {e}")

    def _is_setup_complete(self):
        """Check if the system is fully set up before enabling critical features.
        Without cloudflared configured, the watchdog would cause boot loops
        since Phoenix can't maintain connectivity checks."""
        try:
            if DIRECT_CONNECTION:
                # DIRECT: completo = device.json + wg0 configurado pela instalação.
                if CONFIG_PATH.exists() and WG_CONF.exists():
                    return True
                log.warning("Setup incomplete: DIRECT without device.json or wg0.conf")
                return False
            # Check if cloudflared is actively running (strongest signal)
            try:
                result = subprocess.run(
                    ["systemctl", "is-active", "cloudflared"],
                    capture_output=True, text=True, timeout=5
                )
                if result.stdout.strip() == "active":
                    return True
            except:
                pass

            # Fallback: check config + service file
            if not CONFIG_PATH.exists():
                log.warning("Setup incomplete: device.json not found")
                return False

            result = subprocess.run(
                ["systemctl", "list-unit-files", "cloudflared.service"],
                capture_output=True, text=True, timeout=10
            )
            if "cloudflared.service" not in result.stdout:
                log.warning("Setup incomplete: cloudflared service not installed")
                return False

            return True
        except Exception as e:
            log.warning(f"Setup check failed: {e}")
            return False

    def _run_speed_test(self):
        try:
            self.resources.check_speed()
        except Exception as e:
            log.debug(f"Speed test error: {e}")

    def run(self):
        log.info(f"Phoenix Daemon v{VERSION} starting")

        # Clean up legacy files from older versions
        self._cleanup_legacy_files()

        # Bug6 self-heal: kill any duplicate PM2 God daemons on startup (also periodic below).
        try:
            self.service_guardian._cleanup_duplicate_pm2_daemons()
        except Exception:
            pass

        # sd_notify kept for backwards compatibility (no-op if service is Type=simple)
        def sd_notify(msg):
            try:
                addr = os.environ.get("NOTIFY_SOCKET")
                if not addr:
                    return
                import socket as _sock
                s = _sock.socket(_sock.AF_UNIX, _sock.SOCK_DGRAM)
                if addr[0] == "@":
                    addr = "\0" + addr[1:]
                s.sendto(msg.encode(), addr)
                s.close()
            except:
                pass

        sd_notify("READY=1")
        log.info(f"Phoenix v{VERSION} started (reboot after 4h offline, max {MAX_REBOOTS_PER_DAY}/day, no network config changes)")

        last_service_check = 0
        last_rtsp_heal = 0
        last_connectivity_check = 0
        last_tunnel_check = 0
        last_resource_check = 0
        last_monitor_check = 0
        last_shinobi_epipe_check = 0
        last_press_audit = 0
        last_webhook_send = 0
        last_alert_cleanup = 0
        last_gc = 0
        last_voltage_check = 0
        last_speed_test = 0
        SPEED_TEST_INTERVAL = 4 * 60 * 60  # 4 hours
        speed_thread = None
        SHINOBI_EPIPE_CHECK_INTERVAL = 120  # 2 minutes
        PRESS_AUDIT_INTERVAL = 300  # 5 minutes
        EMPTY_CUT_CHECK_INTERVAL = 120  # 2 minutes
        last_empty_cut_check = 0

        while self.running:
            now = time.time()

            try:

                # Service check (every 2 minutes)
                if now - last_service_check >= CHECK_INTERVAL:
                    self.service_guardian._cleanup_duplicate_pm2_daemons()
                    self.service_guardian.check_all_services_v2()
                    last_service_check = now

                # RTSP-freeze prevention (every 5 min): ensure monitors carry a
                # read timeout so ffmpeg7 reconnects instead of freezing on the
                # last frame (same-video bug), + restart camera if streams froze.
                if now - last_rtsp_heal >= 300:
                    try:
                        self.service_guardian.ensure_rtsp_timeout()
                        self.service_guardian.check_frozen_streams()
                    except Exception:
                        pass
                    last_rtsp_heal = now

                # Connectivity check (every minute)
                if now - last_connectivity_check >= CONNECTIVITY_CHECK_INTERVAL:
                    prev_online = self.connectivity.is_online
                    self.connectivity.update()
                    # Mirror transitions into offline_events so OPS can show
                    # "histórico de offline" on the ticket Device tab.
                    if prev_online and not self.connectivity.is_online:
                        offline_tracker.mark_offline(
                            evidence="ping+http targets unreachable"
                        )
                    elif not prev_online and self.connectivity.is_online:
                        offline_tracker.mark_online()
                    last_connectivity_check = now

                # Túnel preso com internet ok (a cada 2 min)
                if now - last_tunnel_check >= 120:
                    try:
                        self.tunnel_watchdog.check(self.connectivity.is_online)
                    except Exception as e:
                        log.debug(f"Tunnel watchdog error: {e}")
                    last_tunnel_check = now

                # Shinobi monitor check (every 5 minutes, only when online)
                if now - last_monitor_check >= 300 and self.connectivity.is_online:
                    try:
                        watcher = self._get_shinobi_watcher()
                        watcher.check_monitors()
                    except Exception as e:
                        log.debug(f"Monitor check error: {e}")
                    last_monitor_check = now

                # Shinobi EPIPE crash-loop recovery (every 2 minutes)
                # Detects the libs/events/utils.js event-recording bug that
                # leaves Shinobi silently dropping motion-triggered recordings.
                if now - last_shinobi_epipe_check >= SHINOBI_EPIPE_CHECK_INTERVAL:
                    try:
                        self.shinobi_epipe_detector.check()
                    except Exception as e:
                        log.debug(f"Shinobi EPIPE check error: {e}")
                    last_shinobi_epipe_check = now

                # Corte de 0 byte -> reinicia so' aquele monitor (a cada 2 min)
                if now - last_empty_cut_check >= EMPTY_CUT_CHECK_INTERVAL:
                    try:
                        self.empty_cut_watchdog.check()
                    except Exception as e:
                        log.debug(f"Empty-cut check error: {e}")
                    last_empty_cut_check = now

                # Auditoria aperto -> video (a cada 5 minutos)
                # Pega a falha que nenhum outro check enxerga: o Shinobi responde
                # "Trigger Successful" sem esperar o triggerEvent, entao aperto
                # engolido nao aparece como erro em lugar nenhum.
                if now - last_press_audit >= PRESS_AUDIT_INTERVAL:
                    try:
                        self.press_auditor.check()
                    except Exception as e:
                        log.debug(f"Press audit error: {e}")
                    # Botao disparando sozinho ou preso (le o mesmo log de apertos)
                    try:
                        self.button_health.check()
                    except Exception as e:
                        log.debug(f"Button health error: {e}")
                    last_press_audit = now

                # Resource check (every 5 minutes)
                if now - last_resource_check >= 300:
                    self.resources.check_resources()
                    last_resource_check = now

                # Speed test (every 4 hours, only when online)
                # Em thread: com upload + instalação via apt o teste pode levar
                # minutos e não pode segurar o loop (conectividade, serviços).
                if now - last_speed_test >= SPEED_TEST_INTERVAL and self.connectivity.is_online:
                    if speed_thread is None or not speed_thread.is_alive():
                        speed_thread = threading.Thread(target=self._run_speed_test, name="speed-test", daemon=True)
                        speed_thread.start()
                    last_speed_test = now

                # Daily undervoltage check (every 24 hours)
                # Uses get_throttled() bit flags (hardware-level detection) instead of
                # get_voltage() which returns core voltage (~0.85V), NOT the 5V USB supply.
                if now - last_voltage_check >= 86400:
                    throttled = self.resources.get_throttled()
                    if throttled is not None:
                        under_voltage_boot = bool(throttled & 0x10000)
                        if under_voltage_boot:
                            voltage = self.resources.get_voltage()
                            alerts.add(
                                "voltage_low",
                                "warning",
                                f"Subtensão detectada desde o boot (fonte inadequada). Core: {voltage:.2f}V" if voltage else "Subtensão detectada desde o boot (fonte inadequada)",
                                {"throttled_hex": hex(throttled), "core_voltage": voltage, "threshold": VOLTAGE_LOW}
                            )
                    last_voltage_check = now

                # Webhook: send pending alerts (every 5 minutes when online)
                if now - last_webhook_send >= WEBHOOK_SEND_INTERVAL and self.connectivity.is_online:
                    try:
                        self.webhook.send_pending(alerts)
                    except Exception as e:
                        log.debug(f"Webhook send error: {e}")
                    last_webhook_send = now

                # Alert cleanup (daily)
                if now - last_alert_cleanup >= 86400:
                    alerts.cleanup_old()
                    offline_tracker.cleanup_old(days=60)
                    last_alert_cleanup = now

                # Garbage collection (every 10 minutes to free memory)
                if now - last_gc >= 600:
                    import gc
                    gc.collect()
                    last_gc = now

            except Exception as e:
                log.error(f"Phoenix loop error: {e}")

            time.sleep(30)  # Main loop sleep (increased from 10s to reduce CPU)

        log.info("Phoenix Daemon stopped")

# === Entry Point ===
def main():
    daemon = PhoenixDaemon()
    daemon.run()

if __name__ == "__main__":
    main()
