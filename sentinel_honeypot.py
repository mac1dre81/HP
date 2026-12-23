#!/usr/bin/env python3
"""
Sentinel Honeypot SOC - single-file honeypot + live SOC dashboard.
Standard library only. No pip install needed.

Quick start (local mode):
    python sentinel_honeypot.py
    open http://127.0.0.1:8080

Set a dashboard password (required for remote mode):
    python sentinel_honeypot.py --set-password

Remote mode behind Caddy (HTTPS + login + rate limit):
    python sentinel_honeypot.py --mode remote --tls proxy \
        --public-host honeypot.example.com

Every event on the dashboard comes from a real TCP connection to a real
listener. There is no simulated traffic.
"""
import argparse
import base64
import copy
import getpass
import hashlib
import hmac
import html as htmllib
import http.cookies
import ipaddress
import json
import os
import secrets
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request
from collections import Counter, deque
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

try:
    from _ssl import _test_decode_cert
except ImportError:  # pragma: no cover - CPython always has it
    _test_decode_cert = None

APP = "Sentinel Honeypot SOC"
VERSION = "2.0"
HERE = os.path.dirname(os.path.abspath(__file__))
DEFAULT_CONFIG_PATH = os.path.join(HERE, "sentinel_config.json")
RUNNING = True

# ---------------------------------------------------------------------------
# Geography (lat, lon) for common source countries
# ---------------------------------------------------------------------------
COORDS = {
    "US": (39, -98), "CA": (56, -106), "MX": (23, -102), "BR": (-10, -55),
    "AR": (-34, -64), "CL": (-33, -71), "CO": (4, -73), "PE": (-10, -76),
    "VE": (7, -66), "GB": (54, -2), "IE": (53, -8), "FR": (46, 2),
    "DE": (51, 10), "NL": (52.2, 5.3), "BE": (50.6, 4.6), "CH": (46.8, 8.2),
    "AT": (47.5, 14.5), "IT": (42.8, 12.5), "ES": (40, -4), "PT": (39.5, -8),
    "PL": (52, 19), "CZ": (49.8, 15.5), "SE": (62, 15), "NO": (61, 9),
    "FI": (64, 26), "DK": (56, 10), "RU": (60, 90), "UA": (49, 32),
    "BY": (53, 28), "RO": (46, 25), "TR": (39, 35), "GR": (39, 22),
    "HU": (47, 19), "BG": (43, 25), "KZ": (48, 68), "IR": (32, 53),
    "IQ": (33, 44), "SA": (24, 45), "AE": (24, 54), "IL": (31.5, 34.9),
    "EG": (26, 30), "MA": (32, -6), "DZ": (28, 2), "TN": (34, 9),
    "NG": (9, 8), "GH": (8, -1), "SN": (14, -14), "ZA": (-29, 25),
    "KE": (1, 38), "ET": (9, 40), "TZ": (-6, 35), "CD": (-3, 23),
    "AO": (-12, 17), "IN": (21, 78), "PK": (30, 69), "BD": (24, 90),
    "LK": (7.5, 80.7), "NP": (28, 84), "CN": (35, 104), "HK": (22.3, 114.2),
    "TW": (23.7, 121), "JP": (36, 138), "KR": (36.5, 127.8), "KP": (40, 127),
    "MN": (46, 105), "VN": (16, 107), "TH": (15, 101), "PH": (12, 122),
    "MY": (4, 102), "ID": (-2, 118), "SG": (1.35, 103.8), "KH": (12.5, 105),
    "MM": (21, 96), "AU": (-25, 134), "NZ": (-41, 174), "LU": (49.8, 6.1),
}

COUNTRY_NAMES = {
    "US": "United States", "CA": "Canada", "MX": "Mexico", "BR": "Brazil",
    "AR": "Argentina", "CL": "Chile", "CO": "Colombia", "PE": "Peru",
    "VE": "Venezuela", "GB": "United Kingdom", "IE": "Ireland", "FR": "France",
    "DE": "Germany", "NL": "Netherlands", "BE": "Belgium", "CH": "Switzerland",
    "AT": "Austria", "IT": "Italy", "ES": "Spain", "PT": "Portugal",
    "PL": "Poland", "CZ": "Czechia", "SE": "Sweden", "NO": "Norway",
    "FI": "Finland", "DK": "Denmark", "RU": "Russia", "UA": "Ukraine",
    "BY": "Belarus", "RO": "Romania", "TR": "Turkey", "GR": "Greece",
    "HU": "Hungary", "BG": "Bulgaria", "KZ": "Kazakhstan", "IR": "Iran",
    "IQ": "Iraq", "SA": "Saudi Arabia", "AE": "U.A.E.", "IL": "Israel",
    "EG": "Egypt", "MA": "Morocco", "DZ": "Algeria", "TN": "Tunisia",
    "NG": "Nigeria", "GH": "Ghana", "SN": "Senegal", "ZA": "South Africa",
    "KE": "Kenya", "ET": "Ethiopia", "TZ": "Tanzania", "CD": "DR Congo",
    "AO": "Angola", "IN": "India", "PK": "Pakistan", "BD": "Bangladesh",
    "LK": "Sri Lanka", "NP": "Nepal", "CN": "China", "HK": "Hong Kong",
    "TW": "Taiwan", "JP": "Japan", "KR": "South Korea", "KP": "North Korea",
    "MN": "Mongolia", "VN": "Vietnam", "TH": "Thailand", "PH": "Philippines",
    "MY": "Malaysia", "ID": "Indonesia", "SG": "Singapore", "KH": "Cambodia",
    "MM": "Myanmar", "AU": "Australia", "NZ": "New Zealand", "LU": "Luxembourg",
}

# ---------------------------------------------------------------------------
# Event store
# ---------------------------------------------------------------------------
class Store:
    def __init__(self, maxlen=5000):
        self.lock = threading.Lock()
        self.events = deque(maxlen=maxlen)
        self.seq = 0

    def add(self, ev):
        with self.lock:
            self.seq += 1
            ev["id"] = self.seq
            self.events.append(ev)
            return ev

    def after(self, last):
        with self.lock:
            out = [e for e in self.events if e["id"] > last]
        return out[-1000:]

    def all(self):
        with self.lock:
            return list(self.events)

    def clear(self):
        with self.lock:
            self.events.clear()


store = Store()
LISTENERS = {}
CONFIG = {}
CONFIG_PATH = DEFAULT_CONFIG_PATH
SESSIONS = {}
LOGIN_FAILS = {}
SESSIONS_LOCK = threading.Lock()
NEEDS_RESTART = []
_geo_cache = {}
_geo_lock = threading.Lock()

# ---------------------------------------------------------------------------
# Configuration: defaults < config file < command line
# ---------------------------------------------------------------------------
SERVICES = ("ssh", "telnet", "ftp", "http", "redis", "smtp")
DEFAULT_PORTS = {"ssh": 2222, "telnet": 2323, "ftp": 2121,
                 "http": 8081, "redis": 6379, "smtp": 2525}
LOOPBACK = ("127.0.0.1", "::1", "localhost")
RESTART_KEYS = {"mode", "dashboard_bind", "dashboard_port", "public_host",
                "https_port", "tls_mode", "tls_cert", "tls_key",
                "honeypot_bind", "honeypot_ports"}

DEFAULTS = {
    "mode": "local",
    "dashboard_bind": "127.0.0.1",
    "dashboard_port": 8080,
    "public_host": "",
    "https_port": 443,
    "tls_mode": "none",
    "tls_cert": "",
    "tls_key": "",
    "trusted_proxies": ["127.0.0.1", "::1"],
    "honeypot_bind": "127.0.0.1",
    "honeypot_ports": dict(DEFAULT_PORTS),
    "home": None,
    "detect_location": True,
    "auth_user": "admin",
    "auth_hash": "",
    "session_hours": 8,
}


class ConfigError(Exception):
    pass


def deep_copy(value):
    return copy.deepcopy(value)


def merge_config(data):
    cfg = deep_copy(DEFAULTS)
    for key, value in (data or {}).items():
        if key in cfg:
            cfg[key] = value
    return cfg


def load_config_file(path):
    try:
        with open(path, "r", encoding="utf-8") as f:
            data = json.load(f)
    except FileNotFoundError:
        return {}
    except (OSError, ValueError) as e:
        raise ConfigError("cannot read config file %s: %s" % (path, e))
    if not isinstance(data, dict):
        raise ConfigError("config file %s must contain a JSON object" % path)
    return data


def save_config_file(cfg, path):
    try:
        folder = os.path.dirname(path)
        if folder:
            os.makedirs(folder, exist_ok=True)
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(cfg, f, indent=2)
            f.write("\n")
        os.replace(tmp, path)
    except OSError as e:
        raise ConfigError("cannot write config file %s: %s" % (path, e))


def parse_port(value, label, errors, low=1024):
    try:
        port = int(str(value).strip())
    except (TypeError, ValueError):
        errors.append("%s: %r is not a port number" % (label, value))
        return None
    if port < low or port > 65535:
        errors.append("%s: %d is outside %d-65535" % (label, port, low))
        return None
    return port


def validate_config(cfg):
    errors = []
    mode = cfg.get("mode")
    if mode not in ("local", "remote"):
        errors.append("mode: must be 'local' or 'remote'")

    raw_ports = cfg.get("honeypot_ports")
    if not isinstance(raw_ports, dict):
        errors.append("honeypot_ports: must map each service to a port")
        raw_ports = {}
    ports = {}
    for service in SERVICES:
        if service not in raw_ports:
            errors.append("honeypot_ports: missing port for %s" % service)
            continue
        port = parse_port(raw_ports[service], "honeypot port for %s" % service,
                          errors)
        if port is not None:
            ports[service] = port
    owner = {}
    duplicate = False
    for service, port in ports.items():
        if port in owner:
            errors.append("honeypot ports: %s and %s both use port %d" %
                          (owner[port], service, port))
            duplicate = True
        else:
            owner[port] = service
    if len(ports) == len(SERVICES) and not duplicate:
        cfg["honeypot_ports"] = ports

    dash = parse_port(cfg.get("dashboard_port"), "dashboard port", errors,
                      low=1)
    if dash is not None:
        cfg["dashboard_port"] = dash
        if dash in owner:
            errors.append("dashboard port %d is also used by the %s honeypot" %
                          (dash, owner[dash]))
    https_port = parse_port(cfg.get("https_port"), "https port", errors, low=1)
    if https_port is not None:
        cfg["https_port"] = https_port

    if not str(cfg.get("dashboard_bind") or "").strip():
        errors.append("dashboard_bind: must not be empty")
    if not str(cfg.get("honeypot_bind") or "").strip():
        errors.append("honeypot_bind: must not be empty")

    proxies = cfg.get("trusted_proxies")
    if not isinstance(proxies, list):
        errors.append("trusted_proxies: must be a list of addresses")
    else:
        for item in proxies:
            try:
                ipaddress.ip_network(str(item).strip(), strict=False)
            except ValueError:
                errors.append("trusted_proxies: %r is not an address or network" % item)

    try:
        hours = int(cfg.get("session_hours"))
        if not 1 <= hours <= 168:
            errors.append("session_hours: must be between 1 and 168")
        else:
            cfg["session_hours"] = hours
    except (TypeError, ValueError):
        errors.append("session_hours: must be a whole number of hours")

    cfg["detect_location"] = bool(cfg.get("detect_location", True))

    if cfg.get("home") is None:
        cfg["home"] = [52.52, 13.40]
    try:
        lat, lon = [float(x) for x in cfg.get("home") or []]
        if not (-90 <= lat <= 90 and -180 <= lon <= 180):
            errors.append("home: latitude must be -90..90 and longitude -180..180")
        else:
            cfg["home"] = [lat, lon]
    except (TypeError, ValueError):
        errors.append("home: must be [latitude, longitude]")

    if mode == "local":
        if cfg.get("dashboard_bind") not in LOOPBACK:
            errors.append("local mode: dashboard_bind must be 127.0.0.1 "
                          "(use --mode remote for network access)")
        if cfg.get("tls_mode") != "none":
            errors.append("local mode: tls_mode must be 'none' "
                          "(local mode serves plain HTTP on loopback)")
    elif mode == "remote":
        tls_mode = cfg.get("tls_mode")
        if tls_mode not in ("builtin", "proxy"):
            errors.append("remote mode: tls_mode must be 'builtin' or 'proxy' "
                          "(unencrypted remote HTTP is not allowed)")
        if not str(cfg.get("public_host") or "").strip():
            errors.append("remote mode: public_host is required")
        if not cfg.get("auth_hash"):
            errors.append("remote mode: a dashboard password is required "
                          "(run --set-password)")
        if tls_mode == "proxy":
            if cfg.get("dashboard_bind") not in LOOPBACK:
                errors.append("proxy mode: dashboard_bind must be loopback; "
                              "Caddy publishes the HTTPS port")
            if not proxies:
                errors.append("proxy mode: trusted_proxies must contain the "
                              "reverse proxy address")
        if tls_mode == "builtin":
            readable = True
            for key, label in (("tls_cert", "certificate"), ("tls_key", "private key")):
                path = str(cfg.get(key) or "")
                if not path:
                    errors.append("builtin TLS: %s file is required" % label)
                    readable = False
                elif not os.path.isfile(path):
                    errors.append("builtin TLS: %s file not found: %s" % (label, path))
                    readable = False
            if readable:
                ok, message = cert_check(cfg)[:2]
                if not ok:
                    errors.append("builtin TLS: %s" % message)
    return errors


def find_free_port(bind):
    for _ in range(40):
        port = 49152 + secrets.randbelow(16384)
        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            probe.bind((bind, port))
            return port
        except OSError:
            continue
        finally:
            probe.close()
    raise ConfigError("no free port found in 49152-65535 for the dashboard")


# ---------------------------------------------------------------------------
# TLS certificates
# ---------------------------------------------------------------------------
def cert_details(path):
    if _test_decode_cert is None:
        return {"ok": False, "error": "this Python cannot read certificates"}
    try:
        data = _test_decode_cert(path)
    except Exception as e:
        return {"ok": False, "error": "cannot read certificate: %s" % e}
    names = set()
    common = ""
    for rdn in data.get("subject", ()):
        for key, value in rdn:
            if key == "commonName":
                common = value
    if common:
        names.add(common.lower())
    for kind, value in data.get("subjectAltName", ()):
        if kind.lower() == "dns":
            names.add(value.lower())
    days = None
    expires = data.get("notAfter", "")
    try:
        seconds = ssl.cert_time_to_seconds(expires)
        days = int((seconds - time.time()) // 86400)
        expires = datetime.fromtimestamp(seconds, timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    except ValueError:
        days = None
    return {"ok": True, "subject": common, "names": sorted(names),
            "expires": expires, "days_left": days}


def host_matches(host, names):
    host = host.lower()
    for name in names:
        if name == host:
            return True
        if name.startswith("*.") and host.endswith(name[1:]):
            return True
    return False


def cert_check(cfg):
    """Return (usable, message, details) for the configured certificate."""
    details = cert_details(str(cfg.get("tls_cert") or ""))
    if not details.get("ok"):
        return False, details.get("error", "certificate unreadable"), details
    days = details.get("days_left")
    if days is not None and days < 0:
        return False, "certificate expired on %s" % details["expires"], details
    host = str(cfg.get("public_host") or "").lower()
    if host and not host_matches(host, details.get("names") or []):
        return True, ("warning: certificate names (%s) do not cover %s" %
                      (", ".join(details["names"][:3]) or "none", host)), details
    if days is not None and days < 14:
        return True, "warning: certificate expires in %d days" % days, details
    return True, "certificate valid, %s days left" % days, details


def tls_context(cfg):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    try:
        ctx.load_cert_chain(cfg["tls_cert"], cfg.get("tls_key") or None)
    except (OSError, ssl.SSLError, KeyError) as e:
        raise ConfigError("cannot load TLS certificate or key: %s" % e)
    return ctx


def caddyfile(cfg):
    host = cfg.get("public_host") or "honeypot.example.com"
    port = cfg.get("https_port") or 443
    site = host if int(port) == 443 else "%s:%d" % (host, port)
    upstream = "%s:%s" % (cfg.get("dashboard_bind") or "127.0.0.1",
                           cfg.get("dashboard_port"))
    return "\n".join([
        "# Caddyfile for Sentinel Honeypot SOC",
        "# App:    python sentinel_honeypot.py --mode remote --tls proxy --public-host %s" % host,
        "# Caddy:  caddy run --config Caddyfile",
        "",
        "{",
        "\temail admin@%s" % host,
        "}",
        "",
        "%s {" % site,
        "\treverse_proxy %s" % upstream,
        "\tencode zstd gzip",
        "\theader {",
        "\t\tStrict-Transport-Security \"max-age=31536000\"",
        "\t\tX-Content-Type-Options nosniff",
        "\t}",
        "}",
    ]) + "\n"


# ---------------------------------------------------------------------------
# Geographic lookup (real lookup, cached, no invented data)
# ---------------------------------------------------------------------------
def geo_lookup(ip):
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return "??", "Unknown"
    if addr.is_loopback:
        return "--", "Local"
    if addr.is_private or addr.is_link_local or addr.is_reserved:
        return "--", "Private"
    with _geo_lock:
        cached = _geo_cache.get(ip)
    if cached:
        return cached
    result = ("??", "Unknown")
    try:
        req = urllib.request.Request(
            "https://ipinfo.io/%s/json" % ip,
            headers={"User-Agent": "sentinel-honeypot"})
        with urllib.request.urlopen(req, timeout=2.5) as r:
            data = json.loads(r.read().decode("utf-8", "replace"))
        cc = (data.get("country") or "??").upper()
        result = (cc, COUNTRY_NAMES.get(cc, cc))
    except Exception:
        pass
    with _geo_lock:
        _geo_cache[ip] = result
    return result


def _detect_windows_location():
    """Best-effort location from the Windows location service."""
    if sys.platform != "win32":
        return None
    script = (
        "Add-Type -AssemblyName System.Device\n"
        "$w = New-Object System.Device.Location.GeoCoordinateWatcher\n"
        "$w.Start()\n"
        "$deadline = (Get-Date).AddSeconds(2)\n"
        "while ($w.Status -ne 'Ready' -and (Get-Date) -lt $deadline) "
        "{ Start-Sleep -Milliseconds 200 }\n"
        "$loc = $w.Position.Location\n"
        "if (-not $loc.IsUnknown) { Write-Output \"$($loc.Latitude),$($loc.Longitude)\" }\n"
        "$w.Stop()\n"
    )
    try:
        proc = subprocess.run(
            ["powershell.exe", "-NoProfile", "-Command", script],
            capture_output=True, text=True, timeout=3)
    except Exception:
        return None
    lines = [ln.strip() for ln in (proc.stdout or "").splitlines() if ln.strip()]
    if not lines:
        return None
    try:
        lat, lon = (float(x) for x in lines[-1].split(","))
    except (ValueError, TypeError):
        return None
    if not (-90 <= lat <= 90 and -180 <= lon <= 180):
        return None
    return [lat, lon]


def _detect_ip_location():
    """Fallback location from the machine's public IP via ipinfo.io."""
    try:
        req = urllib.request.Request(
            "https://ipinfo.io/json", headers={"User-Agent": "sentinel-honeypot"})
        with urllib.request.urlopen(req, timeout=3) as r:
            data = json.loads(r.read().decode("utf-8", "replace"))
        loc = data.get("loc")
        if not loc:
            return None
        lat, lon = (float(x) for x in str(loc).split(","))
    except (ValueError, TypeError, OSError, json.JSONDecodeError):
        return None
    if not (-90 <= lat <= 90 and -180 <= lon <= 180):
        return None
    return [lat, lon]


def detect_location():
    """Return [lat, lon] for this machine, or None if unavailable."""
    result = _detect_windows_location()
    if result is not None:
        return result
    return _detect_ip_location()


LOCATION_DETECT_NEEDED = False


def _detect_location_worker(cfg):
    """Background worker: detect home location and persist it (best effort)."""
    try:
        result = detect_location()
        if result is not None:
            cfg["home"] = result
            try:
                save_config_file(cfg, CONFIG_PATH)
            except ConfigError:
                pass
    except Exception:
        pass


# ---------------------------------------------------------------------------
# Protocol handlers. Each gets (conn, session) and fills session.
# ---------------------------------------------------------------------------
def rxline(conn, s, maxlen=512):
    buf = b""
    while len(buf) < maxlen:
        try:
            c = conn.recv(1)
        except Exception:
            break
        if not c:
            break
        s["bytes"] += 1
        if c == b"\n":
            break
        buf += c
    return buf.decode("utf-8", "replace").strip()


def send(conn, s, data):
    try:
        conn.sendall(data)
        s["bytes"] += len(data)
    except Exception:
        pass


def banner_ssh(conn, s):
    send(conn, s, b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.4\r\n")
    try:
        data = conn.recv(256)
        s["bytes"] += len(data)
        if data:
            s["extra"] = data[:48].decode("utf-8", "replace").strip()
    except Exception:
        pass


def banner_telnet(conn, s):
    send(conn, s, b"\xff\xfb\x01sentinel login: ")
    user = rxline(conn, s)
    send(conn, s, b"Password: ")
    pw = rxline(conn, s)
    if user:
        s["creds"] = {"user": user, "pass": pw}
        send(conn, s, b"\r\nLogin incorrect\r\n\r\nsentinel login: ")
        time.sleep(0.4)


def banner_ftp(conn, s):
    send(conn, s, b"220 sentinel FTP server ready\r\n")
    for _ in range(4):
        line = rxline(conn, s)
        if not line:
            break
        parts = line.split(" ", 1)
        cmd = parts[0].upper()
        arg = parts[1] if len(parts) > 1 else ""
        if cmd == "USER":
            s["creds"] = {"user": arg, "pass": ""}
            send(conn, s, b"331 Password required\r\n")
        elif cmd == "PASS":
            if s["creds"]:
                s["creds"]["pass"] = arg
            send(conn, s, b"530 Login incorrect\r\n")
        elif cmd == "SYST":
            send(conn, s, b"215 UNIX Type: L8\r\n")
        elif cmd == "QUIT":
            send(conn, s, b"221 Bye\r\n")
            break
        else:
            send(conn, s, b"500 Command not recognized\r\n")


def banner_http(conn, s):
    data = b""
    while len(data) < 2048:
        try:
            chunk = conn.recv(1024)
        except Exception:
            break
        if not chunk:
            break
        s["bytes"] += len(chunk)
        data += chunk
        if b"\r\n\r\n" in data:
            break
    head = data.split(b"\r\n\r\n")[0].decode("utf-8", "replace")
    lines = head.split("\r\n")
    req = lines[0].split(" ") if lines else []
    if len(req) >= 2:
        s["extra"] = req[0] + " " + req[1]
        ua = next((l[9:].strip() for l in lines[1:]
                   if l.lower().startswith("user-agent")), "")
        if ua:
            s["extra"] += " | " + ua[:60]
    body = (b"<!doctype html><html><head><title>Sentinel Appliance</title>"
            b"</head><body><h1>It works!</h1></body></html>")
    hdr = ("HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\nContent-Type: text/html\r\n"
           "Content-Length: %d\r\nConnection: close\r\n\r\n" % len(body))
    send(conn, s, hdr.encode() + body)


def banner_redis(conn, s):
    for _ in range(3):
        line = rxline(conn, s)
        if not line:
            break
        cmd = line.split(" ")[0].upper()
        s["extra"] = line[:80]
        if cmd == "PING":
            send(conn, s, b"+PONG\r\n")
        elif cmd in ("QUIT",):
            send(conn, s, b"+OK\r\n")
            break
        else:
            send(conn, s, b"-ERR unknown command '" + cmd.encode()[:24] + b"'\r\n")


def banner_smtp(conn, s):
    send(conn, s, b"220 mail.sentinel.local ESMTP Postfix\r\n")
    for _ in range(5):
        line = rxline(conn, s)
        if not line:
            break
        cmd = line.split(" ")[0].upper()
        s["extra"] = line[:80]
        if cmd == "EHLO":
            send(conn, s, b"250-sentinel.local\r\n250 AUTH LOGIN PLAIN\r\n")
        elif cmd == "HELO":
            send(conn, s, b"250 sentinel.local\r\n")
        elif cmd in ("MAIL", "RCPT"):
            send(conn, s, b"250 OK\r\n")
        elif cmd == "AUTH":
            send(conn, s, b"535 5.7.8 Authentication failed\r\n")
        elif cmd == "QUIT":
            send(conn, s, b"221 Bye\r\n")
            break
        else:
            send(conn, s, b"502 Command not implemented\r\n")


HANDLERS = {"ssh": banner_ssh, "telnet": banner_telnet, "ftp": banner_ftp,
            "http": banner_http, "redis": banner_redis, "smtp": banner_smtp}


def start_listener(port, service, handler):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    if os.name != "nt":
        # On Windows SO_REUSEADDR lets a second process steal a live port.
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        srv.bind((CONFIG["honeypot_bind"], port))
        srv.listen(16)
    except OSError as e:
        srv.close()
        LISTENERS[str(service)] = {
            "port": port, "service": service, "state": "failed",
            "error": "%s cannot listen on %s:%d: %s" %
                     (service, CONFIG["honeypot_bind"], port, e)}
        return
    LISTENERS[str(service)] = {"port": port, "service": service,
                               "state": "listening", "error": ""}

    def loop():
        while RUNNING:
            try:
                conn, addr = srv.accept()
            except OSError:
                break
            threading.Thread(target=handle_conn,
                             args=(conn, addr, port, service, handler),
                             daemon=True).start()

    threading.Thread(target=loop, daemon=True).start()


def handle_conn(conn, addr, port, service, handler):
    ip = addr[0]
    s = {"bytes": 0, "creds": None, "extra": ""}
    try:
        conn.settimeout(5)
        handler(conn, s)
    except Exception:
        pass
    finally:
        try:
            conn.close()
        except Exception:
            pass
    cc, country = geo_lookup(ip)
    detail = s.get("extra") or ""
    if s.get("creds"):
        detail = "login %s/%s" % (s["creds"].get("user", ""),
                                  s["creds"].get("pass", ""))
    store.add({
        "t": time.time(),
        "port": port,
        "service": service,
        "sensor": "local-sensor",
        "ip": ip,
        "cc": cc,
        "country": country,
        "bytes": s["bytes"],
        "detail": detail,
    })


# ---------------------------------------------------------------------------
# Stats
# ---------------------------------------------------------------------------
def compute_stats(rng=3600):
    now = time.time()
    evs = store.all()

    def within(sec):
        return [e for e in evs if now - e["t"] <= sec]

    m1, h1, d1 = within(60), within(3600), within(86400)

    def uniq(lst):
        return len({e["ip"] for e in lst})

    points, step = (60, 60) if rng <= 3600 else (24, 3600)
    attacks = [0] * points
    psets = [set() for _ in range(points)]
    csets = [set() for _ in range(points)]
    for e in evs:
        age = now - e["t"]
        if age < step * points:
            idx = points - 1 - int(age // step)
            if 0 <= idx < points:
                attacks[idx] += 1
                psets[idx].add(e["port"])
                csets[idx].add(e["cc"])
    ports_series = [len(x) for x in psets]
    countries_series = [len(x) for x in csets]

    top_ports = [[p, c] for p, c in Counter(e["port"] for e in d1).most_common(8)]
    cc_counts = Counter(e["cc"] for e in d1).most_common(8)
    top_countries = [[cc, COUNTRY_NAMES.get(cc, cc), n] for cc, n in cc_counts]

    return {
        "totals": {"m1": len(m1), "h1": len(h1), "d1": len(d1),
                   "u1": uniq(m1), "uh": uniq(h1), "ud": uniq(d1)},
        "series": {"attacks": attacks, "ports": ports_series,
                   "countries": countries_series, "step": step,
                   "points": points},
        "topPorts": top_ports,
        "topCountries": top_countries,
        "listeners": listener_list(),
        "home": CONFIG["home"],
        "ts": now,
    }


def listener_list():
    return [LISTENERS[s] for s in SERVICES if s in LISTENERS]


def dashboard_url():
    if CONFIG.get("mode") == "remote":
        host = CONFIG.get("public_host") or CONFIG.get("dashboard_bind")
        port = int(CONFIG.get("https_port") or 443)
        return "https://%s%s" % (host, "" if port == 443 else ":%d" % port)
    return "http://%s:%d" % (CONFIG.get("dashboard_bind"),
                             int(CONFIG.get("dashboard_port")))


def status_json():
    return {"app": APP, "version": VERSION, "mode": CONFIG.get("mode"),
            "dashboard_url": dashboard_url(), "home": CONFIG["home"],
            "auth_required": bool(CONFIG.get("auth_hash")),
            "user": CONFIG.get("auth_user"),
            "listeners": listener_list(),
            "total": len(store.all()), "ts": time.time(),
            "restart_required": list(NEEDS_RESTART)}


def export_data(fmt):
    evs = store.all()
    if fmt == "json":
        return json.dumps(evs, indent=2)
    lines = ["id,timestamp_utc,sensor,service,port,source_ip,country,bytes,detail"]
    for e in evs:
        ts = datetime.fromtimestamp(e["t"], timezone.utc).strftime("%Y-%m-%d %H:%M:%S")
        detail = str(e.get("detail") or "").replace(",", ";").replace('"', "'")
        lines.append('%d,%s,%s,%s,%d,%s,%s,%d,"%s"' % (
            e["id"], ts, e["sensor"], e["service"], e["port"], e["ip"],
            e["cc"], e["bytes"], detail))
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# Dashboard HTML (embedded, no external assets)
# ---------------------------------------------------------------------------
PAGE = r"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Sentinel Honeypot SOC</title>
<style>
:root{
  --bg:#0a0d12;--panel:#11161d;--panel2:#151b24;--border:#222a35;
  --text:#d7dee8;--muted:#8794a5;--dim:#5c6878;
  --cyan:#22d3ee;--blue:#3b82f6;--amber:#f59e0b;--red:#f87171;
  --green:#34d399;--violet:#a78bfa;--pink:#f472b6;
}
*{box-sizing:border-box}
html,body{margin:0;height:100%;background:var(--bg);color:var(--text);
  font:12px/1.45 "Inter",system-ui,-apple-system,"Segoe UI",sans-serif;overflow:hidden}
button,select,input{font:inherit;color:inherit}
::-webkit-scrollbar{width:8px;height:8px}
::-webkit-scrollbar-thumb{background:#26303c;border-radius:4px}
::-webkit-scrollbar-track{background:transparent}

header{height:52px;display:flex;align-items:center;gap:12px;padding:0 14px;
  background:#0c1016;border-bottom:1px solid var(--border)}
.brand{display:flex;align-items:center;gap:9px;font-size:13px;white-space:nowrap}
.brand svg{width:22px;height:22px;flex:none}
.brand b{letter-spacing:.08em}
.brand span{color:var(--dim);font-size:10px;letter-spacing:.14em;text-transform:uppercase}
.spacer{flex:1}
.live{display:flex;align-items:center;gap:6px;font-size:10px;letter-spacing:.12em;color:var(--green)}
.live i{width:7px;height:7px;border-radius:50%;background:var(--green);
  box-shadow:0 0 8px var(--green);animation:pulse 2s infinite}
.live.down{color:var(--red)}.live.down i{background:var(--red);box-shadow:0 0 8px var(--red);animation:none}
@keyframes pulse{50%{opacity:.35}}

.btn{background:#161d27;border:1px solid var(--border);border-radius:5px;
  padding:5px 10px;cursor:pointer;color:var(--muted);font-size:11px;white-space:nowrap}
.btn:hover{background:#1b2431;color:var(--text)}
.btn.on{border-color:#3b4a5e;color:var(--text)}
.btn.primary{border-color:#1d4ed8;background:#12233f;color:#93c5fd}
select.btn{padding:5px 6px}
header select{background:#161d27;border:1px solid var(--border);border-radius:5px;padding:5px 6px;font-size:11px;color:var(--muted)}

main{display:grid;grid-template-columns:minmax(0,1fr) 352px;
  grid-template-rows:minmax(340px,1fr) 292px;gap:10px;padding:10px;
  height:calc(100vh - 52px)}
.panel{background:var(--panel);border:1px solid var(--border);border-radius:7px;
  display:flex;flex-direction:column;min-height:0;min-width:0;overflow:hidden}
.panel-head{display:flex;align-items:center;gap:8px;padding:9px 12px;
  border-bottom:1px solid var(--border);flex:none;min-height:38px}
.panel-head h2{margin:0;font-size:11px;font-weight:600;letter-spacing:.1em;text-transform:uppercase;color:#aab6c6}
.tag{font-size:9.5px;color:var(--dim);border:1px solid var(--border);border-radius:3px;padding:1px 5px;letter-spacing:.06em;white-space:nowrap}
.grow{flex:1}

#mapPanel{grid-column:1;grid-row:1}
#mapWrap{position:relative;flex:1;min-height:0;overflow:hidden}
#map{width:100%;height:100%;display:block;cursor:grab}
#map.dragging{cursor:grabbing}
.map-ctl{position:absolute;left:10px;top:10px;display:flex;flex-direction:column;gap:4px}
.map-ctl button{width:26px;height:26px;border-radius:5px;background:rgba(17,22,29,.85);
  border:1px solid var(--border);color:var(--muted);cursor:pointer;font-size:14px;line-height:1;backdrop-filter:blur(4px)}
.map-ctl button:hover{color:var(--text);border-color:#334155}
#legend{position:absolute;left:10px;bottom:10px;display:flex;gap:10px;flex-wrap:wrap;
  background:rgba(10,13,18,.72);border:1px solid var(--border);border-radius:5px;padding:5px 9px;backdrop-filter:blur(4px)}
#legend span{display:flex;align-items:center;gap:5px;font-size:9.5px;color:var(--muted);letter-spacing:.04em}
#legend i{width:6px;height:6px;border-radius:50%}
#tooltip{position:absolute;pointer-events:none;display:none;background:#0b1017;
  border:1px solid #334155;border-radius:5px;padding:6px 8px;font-size:10.5px;
  line-height:1.5;box-shadow:0 6px 20px rgba(0,0,0,.5);z-index:5;max-width:240px}
#tooltip b{color:var(--cyan);font-weight:600}
.homelabel{position:absolute;right:10px;top:10px;font-size:9.5px;color:var(--dim);
  border:1px solid var(--border);border-radius:3px;padding:2px 6px;background:rgba(10,13,18,.7)}

#side{grid-column:2;grid-row:1;display:flex;flex-direction:column;gap:10px;min-height:0}
.cards{display:grid;grid-template-columns:repeat(3,1fr);gap:8px;flex:none}
.card{background:var(--panel);border:1px solid var(--border);border-radius:7px;padding:9px 11px;min-width:0}
.card .lbl{display:flex;align-items:center;gap:5px;font-size:9px;letter-spacing:.1em;
  text-transform:uppercase;color:var(--dim);white-space:nowrap}
.card .num{font-size:23px;font-weight:650;letter-spacing:-.01em;margin-top:3px;font-variant-numeric:tabular-nums}
.card .sub{font-size:9.5px;color:var(--dim);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.charts{display:grid;grid-template-columns:repeat(3,1fr);gap:8px;flex:none}
.chart{background:var(--panel);border:1px solid var(--border);border-radius:7px;padding:7px 8px 5px;min-width:0}
.chart .clbl{font-size:9px;letter-spacing:.1em;text-transform:uppercase;color:var(--dim)}
.chart canvas{width:100%;height:46px;display:block;margin-top:2px}
#portsPanel,#sensorsPanel{flex:none}
#portsPanel{flex:1;min-height:0}
#portBars{overflow:auto;padding:6px 12px 8px;flex:1;min-height:0}
.bar-row{display:flex;align-items:center;gap:8px;padding:3px 0}
.bar-label{width:54px;font-size:10.5px;color:var(--muted);font-variant-numeric:tabular-nums;white-space:nowrap}
.bar-track{flex:1;height:6px;background:#161d27;border-radius:3px;overflow:hidden}
.bar-fill{height:100%;border-radius:3px;min-width:2px}
.bar-val{width:44px;text-align:right;font-size:10px;color:var(--dim);font-variant-numeric:tabular-nums}
#sensorList{padding:6px 12px 8px;display:grid;grid-template-columns:1fr 1fr;gap:4px 10px}
.sensor{display:flex;align-items:center;gap:6px;font-size:10.5px;color:var(--muted);white-space:nowrap}
.sensor i{width:6px;height:6px;border-radius:50%;flex:none}
.sensor.fail{color:#b45454}

#logPanel{grid-column:1;grid-row:2}
#countryPanel{grid-column:2;grid-row:2}
.tbl-ctl{display:flex;align-items:center;gap:6px;margin-left:auto}
.tbl-ctl input[type=search]{width:210px;background:#0d1219;border:1px solid var(--border);
  border-radius:5px;padding:5px 8px;font-size:11px;outline:none}
.tbl-ctl input[type=search]:focus{border-color:#2f4a6b}
.tbl-ctl select{background:#0d1219;border:1px solid var(--border);border-radius:5px;
  padding:5px 6px;font-size:11px;color:var(--muted)}
.chip{display:flex;align-items:center;gap:6px;font-size:10px;color:#7dd3fc;
  background:#0e2233;border:1px solid #1e4a66;border-radius:4px;padding:2px 7px}
.chip button{background:none;border:none;color:#7dd3fc;cursor:pointer;padding:0;font-size:11px}
.tbl-wrap{flex:1;overflow:auto;min-height:0}
table{width:100%;border-collapse:collapse;font-size:11px}
thead th{position:sticky;top:0;background:#0f141b;text-align:left;font-size:9px;
  font-weight:600;letter-spacing:.09em;text-transform:uppercase;color:var(--dim);
  padding:7px 9px;border-bottom:1px solid var(--border);cursor:pointer;white-space:nowrap;user-select:none;z-index:2}
thead th:hover{color:var(--text)}
thead th .arr{color:var(--cyan);margin-left:3px}
tbody td{padding:5px 9px;border-bottom:1px solid #171e27;white-space:nowrap;
  overflow:hidden;text-overflow:ellipsis;max-width:230px}
tbody tr{cursor:pointer}
tbody tr:hover{background:#141b24}
tbody tr.new{animation:fadein 1.4s ease-out}
@keyframes fadein{from{background:#14283b}to{background:transparent}}
.mono{font-family:"JetBrains Mono",Consolas,monospace;font-size:10.5px}
.svc{display:inline-flex;align-items:center;gap:5px;font-size:10px;border-radius:3px;
  padding:1px 6px;letter-spacing:.03em}
.svc i{width:5px;height:5px;border-radius:50%}

#countryList{padding:6px 12px 10px;overflow:auto;flex:1;min-height:0}
.crow{display:flex;align-items:center;gap:8px;padding:4px 0;border-bottom:1px solid #161d26;font-size:11px}
.crow:last-child{border-bottom:none}
.crow .fl{font-size:13px;width:18px;flex:none}
.crow .nm{flex:1;color:var(--muted);overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.crow .ct{color:var(--text);font-variant-numeric:tabular-nums;font-size:10.5px}
.crow .sh{width:54px;height:5px;background:#161d27;border-radius:3px;overflow:hidden;flex:none}
.crow .sh div{height:100%;background:#3b82f6;border-radius:3px}

.modal{position:fixed;inset:0;background:rgba(4,7,11,.7);display:none;
  align-items:center;justify-content:center;z-index:20;backdrop-filter:blur(3px)}
.modal.open{display:flex}
.modal-box.wide{width:min(760px,94vw)}
.banner{position:fixed;left:50%;top:62px;transform:translateX(-50%);z-index:30;
  display:none;align-items:center;gap:8px;padding:7px 12px;border-radius:5px;
  background:#2a2210;border:1px solid #6b5015;color:#fbbf24;font-size:11px;max-width:92vw}
.banner.on{display:flex}
.set-form{padding:2px 14px 0}
.set-form fieldset{border:1px solid var(--border);border-radius:6px;padding:8px 10px 10px;margin:0 0 10px}
.set-form legend{font-size:9.5px;letter-spacing:.1em;text-transform:uppercase;color:#8fa0b4;padding:0 5px}
.set-form label{display:grid;grid-template-columns:158px 1fr;align-items:center;gap:8px;padding:3px 0;font-size:11px;color:var(--muted)}
.set-form input,.set-form select{background:#0d1219;border:1px solid var(--border);border-radius:4px;
  padding:4px 7px;font-size:11px;width:100%;box-sizing:border-box}
.set-form label.chk{display:flex;align-items:center;gap:8px;grid-template-columns:none;color:var(--text)}
.set-form label.chk input{width:auto}
.set-form input:focus,.set-form select:focus{outline:none;border-color:#2f4a6b}
.set-form .cert{grid-column:1/-1;font-size:10.5px;color:var(--dim);padding-top:4px;line-height:1.5}
.set-form .cert.bad{color:#f87171}
.set-actions{display:flex;align-items:center;gap:8px;padding:0 14px 12px}
.set-actions #setMsg{flex:1;font-size:10.5px;color:var(--dim)}
.set-actions #setMsg.err{color:#f87171}
.set-actions #setMsg.ok{color:#34d399}
details.caddy{padding:0 14px 14px}
details.caddy summary{font-size:10.5px;color:var(--muted);cursor:pointer}
details.caddy pre{margin:8px 0 0;padding:9px;background:#0b1017;border:1px solid var(--border);
  border-radius:5px;font-size:10px;color:#93a4b8;overflow:auto;max-height:200px;white-space:pre-wrap}
.modal-box{width:min(560px,92vw);max-height:80vh;overflow:auto;background:var(--panel);
  border:1px solid #2b3644;border-radius:8px;box-shadow:0 24px 60px rgba(0,0,0,.6)}
.modal-head{display:flex;align-items:center;padding:11px 14px;border-bottom:1px solid var(--border)}
.modal-head h3{margin:0;font-size:12px;letter-spacing:.06em}
.modal-head .x{margin-left:auto;background:none;border:none;color:var(--muted);font-size:16px;cursor:pointer}
.kv{display:grid;grid-template-columns:130px 1fr;gap:5px 12px;padding:12px 14px;font-size:11.5px}
.kv .k{color:var(--dim)}
.kv .v{font-family:"JetBrains Mono",Consolas,monospace;font-size:11px;word-break:break-all}
pre.raw{margin:0 14px 14px;padding:10px;background:#0b1017;border:1px solid var(--border);
  border-radius:6px;font-size:10.5px;color:#93a4b8;overflow:auto;max-height:220px}

@media (max-width:1180px){
  html,body{overflow:auto}
  main{grid-template-columns:1fr;grid-template-rows:auto auto auto auto auto;
    height:auto;min-height:calc(100vh - 52px)}
  #mapPanel{grid-column:1;grid-row:1;height:360px}
  #side{grid-column:1;grid-row:2}
  #logPanel{grid-column:1;grid-row:3;height:380px}
  #countryPanel{grid-column:1;grid-row:4}
  header{flex-wrap:wrap;height:auto;padding:8px 12px}
  .tbl-ctl input[type=search]{width:130px}
  #legend{display:none}
}
</style>
</head>
<body>

<header>
  <div class="brand">
    <svg viewBox="0 0 24 24" fill="none">
      <path d="M12 2 4 5.5v6c0 5 3.4 8.7 8 10.5 4.6-1.8 8-5.5 8-10.5v-6L12 2Z"
            stroke="#22d3ee" stroke-width="1.5" fill="rgba(34,211,238,.08)"/>
      <circle cx="12" cy="11" r="2.4" stroke="#22d3ee" stroke-width="1.4"/>
      <path d="M12 13.4V17" stroke="#22d3ee" stroke-width="1.4" stroke-linecap="round"/>
    </svg>
    <b>SENTINEL</b><span>Honeypot SOC</span>
  </div>
  <div class="spacer"></div>
  <span class="live" id="liveBadge"><i></i>LIVE</span>
  <span class="tag" id="userTag">__USER__</span>
  <button class="btn" id="settingsBtn" title="Network and security settings">Settings</button>
  <button class="btn" id="logoutBtn" style="display:none" title="Sign out">Sign out</button>
  <button class="btn" id="pauseBtn" title="Pause the live view">Pause</button>
  <button class="btn" id="refreshBtn" title="Refresh now">Refresh</button>
  <select id="rangeSel" title="Chart window">
    <option value="3600">Last hour</option>
    <option value="86400" selected>Last 24h</option>
  </select>
  <button class="btn" id="exportBtn" title="Download all events as CSV">Export</button>
</header>

<div class="banner" id="restartBanner"></div>

<main>
  <section class="panel" id="mapPanel">
    <div class="panel-head">
      <h2>Live Attack Map</h2>
      <span class="tag">last 120 s</span>
      <span class="tag" id="mapCount"></span>
      <div class="spacer"></div>
      <span class="tag" id="homeTag">home: 52.52, 13.40</span>
    </div>
    <div id="mapWrap">
      <canvas id="map"></canvas>
      <div class="map-ctl">
        <button id="zIn" title="Zoom in">+</button>
        <button id="zOut" title="Zoom out">&minus;</button>
        <button id="zReset" title="Reset view">&#8853;</button>
      </div>
      <div id="legend"></div>
      <div id="tooltip"></div>
    </div>
  </section>

  <div id="side">
    <div class="cards">
      <div class="card">
        <div class="lbl">Last minute</div>
        <div class="num" id="m1">0</div>
        <div class="sub" id="m1s">0 sources</div>
      </div>
      <div class="card">
        <div class="lbl">Last hour</div>
        <div class="num" id="h1" style="color:#fb923c">0</div>
        <div class="sub" id="h1s">0 sources</div>
      </div>
      <div class="card">
        <div class="lbl">Last 24 h</div>
        <div class="num" id="d1" style="color:#f59e0b">0</div>
        <div class="sub" id="d1s">0 sources</div>
      </div>
    </div>

    <div class="charts">
      <div class="chart">
        <div class="clbl">Attacks</div>
        <canvas id="spA"></canvas>
      </div>
      <div class="chart">
        <div class="clbl">Ports</div>
        <canvas id="spP"></canvas>
      </div>
      <div class="chart">
        <div class="clbl">Countries</div>
        <canvas id="spC"></canvas>
      </div>
    </div>

    <section class="panel" id="portsPanel">
      <div class="panel-head"><h2>Top Targeted Ports</h2><span class="tag">24 h</span></div>
      <div id="portBars"></div>
    </section>

    <section class="panel" id="sensorsPanel">
      <div class="panel-head"><h2>Listeners</h2><div class="spacer"></div><span class="tag" id="listenerTag">0/0 up</span></div>
      <div id="sensorList"></div>
    </section>
  </div>

  <section class="panel" id="logPanel">
    <div class="panel-head">
      <h2>Attack Log</h2>
      <span class="tag" id="logTag">live</span>
      <span class="tag" id="logCount">0</span>
      <div class="tbl-ctl">
        <span class="chip" id="ccChip" style="display:none"></span>
        <input type="search" id="search" placeholder="Filter ip, service, port, country, detail">
        <select id="svcFilter">
          <option value="">All services</option>
          <option>ssh</option><option>telnet</option><option>ftp</option>
          <option>http</option><option>redis</option><option>smtp</option>
        </select>
        <button class="btn" id="resetFilters">Reset</button>
        <button class="btn" id="clearBtn" title="Delete all logged events">Clear</button>
      </div>
    </div>
    <div class="tbl-wrap">
      <table id="logTable">
        <thead>
          <tr>
            <th data-key="t">Time<span class="arr"></span></th>
            <th data-key="sensor">Sensor<span class="arr"></span></th>
            <th data-key="service">Service<span class="arr"></span></th>
            <th data-key="port">Port<span class="arr"></span></th>
            <th data-key="ip">Source<span class="arr"></span></th>
            <th data-key="cc">Country<span class="arr"></span></th>
            <th data-key="detail">Detail<span class="arr"></span></th>
          </tr>
        </thead>
        <tbody></tbody>
      </table>
    </div>
  </section>

  <section class="panel" id="countryPanel">
    <div class="panel-head"><h2>Top Source Countries</h2><span class="tag">24 h</span></div>
    <div id="countryList"></div>
  </section>
</main>

<div id="modal" class="modal">
  <div class="modal-box">
    <div class="modal-head"><h3>Attack Detail</h3><button class="x" id="modalClose">&times;</button></div>
    <div class="kv" id="modalKv"></div>
    <pre class="raw" id="modalRaw"></pre>
  </div>
</div>

<div id="settings" class="modal">
  <div class="modal-box wide">
    <div class="modal-head"><h3>Network &amp; Security Settings</h3>
      <button class="x" id="setClose">&times;</button></div>
    <form class="set-form" id="setForm">
      <fieldset><legend>Dashboard networking</legend>
        <label>Deployment mode<select name="mode">
          <option value="local">Local - 127.0.0.1, plain HTTP</option>
          <option value="remote">Remote - HTTPS only</option>
        </select></label>
        <label>Dashboard bind<input name="dashboard_bind" autocomplete="off"></label>
        <label>Internal dashboard port<input name="dashboard_port" type="number" min="1" max="65535"></label>
        <label>Public host name<input name="public_host" placeholder="honeypot.example.com"></label>
        <label>External HTTPS port<input name="https_port" type="number" min="1" max="65535"></label>
      </fieldset>
      <fieldset><legend>HTTPS</legend>
        <label>TLS mode<select name="tls_mode">
          <option value="none">none - local only</option>
          <option value="proxy">reverse proxy (Caddy)</option>
          <option value="builtin">built-in TLS</option>
        </select></label>
        <label>Certificate file<input name="tls_cert" placeholder="/etc/ssl/sentinel.crt"></label>
        <label>Private key file<input name="tls_key" placeholder="/etc/ssl/sentinel.key"></label>
        <div class="cert" id="certInfo"></div>
      </fieldset>
      <fieldset><legend>Remote access security</legend>
        <label>Admin user<input name="auth_user" autocomplete="off"></label>
        <label>New password<input name="new_password" type="password" autocomplete="new-password" placeholder="leave empty to keep"></label>
        <label>Session hours<input name="session_hours" type="number" min="1" max="168"></label>
        <label>Trusted proxies<input name="trusted_proxies" placeholder="127.0.0.1, 10.0.0.5"></label>
      </fieldset>
      <fieldset><legend>Location</legend>
        <label class="chk"><input name="detect_location" type="checkbox"> Auto-detect home location on startup</label>
      </fieldset>
      <fieldset><legend>Honeypot listeners</legend>
        <label>Listener bind<input name="honeypot_bind" autocomplete="off"></label>
        <div id="portFields"></div>
        <div class="cert" id="listenerInfo"></div>
      </fieldset>
      <div class="set-actions">
        <span id="setMsg"></span>
        <button type="button" class="btn" id="setCancel">Close</button>
        <button type="submit" class="btn primary">Save</button>
      </div>
    </form>
    <details class="caddy"><summary>Caddyfile for reverse-proxy mode</summary>
      <pre id="caddyText"></pre></details>
  </div>
</div>

<script>
const $ = s => document.querySelector(s);
const CSRF = "__CSRF__";
const esc = s => String(s == null ? "" : s).replace(/[&<>"']/g,
  c => ({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;","'":"&#39;"}[c]));
function postJSON(url, body){
  return fetch(url, {method:"POST",
    headers:{"Content-Type":"application/json", "X-CSRF-Token":CSRF},
    body: JSON.stringify(body || {})});
}
const SVC = {"ssh":"#22d3ee","http":"#3b82f6","redis":"#f59e0b",
             "telnet":"#a78bfa","ftp":"#34d399","smtp":"#fbbf24"};
const CC = __COORDS__;
const LAND = [
  [[-168,66],[-140,70],[-125,60],[-95,70],[-80,73],[-60,60],[-55,47],[-65,44],[-75,35],[-81,25],[-97,26],[-107,30],[-117,32],[-125,40],[-125,49],[-140,60],[-168,66]],
  [[-58,76],[-25,70],[-20,60],[-45,60],[-58,66],[-58,76]],
  [[-81,8],[-60,10],[-50,0],[-35,-8],[-40,-20],[-48,-28],[-58,-38],[-65,-45],[-70,-55],[-75,-45],[-72,-20],[-81,-5],[-81,8]],
  [[-10,36],[0,44],[-2,48],[5,51],[8,54],[5,58],[12,56],[20,55],[28,60],[20,65],[28,70],[45,68],[60,70],[75,73],[100,77],[140,73],[160,70],[180,66],[175,60],[160,60],[155,50],[140,45],[130,42],[122,40],[122,32],[115,22],[108,12],[100,8],[98,16],[90,22],[80,15],[72,20],[66,25],[56,26],[52,30],[48,30],[44,37],[35,36],[28,36],[20,40],[12,44],[5,43],[-2,36],[-10,36]],
  [[-17,15],[-5,36],[10,37],[20,32],[32,31],[35,28],[43,12],[51,12],[48,0],[40,-10],[35,-20],[32,-29],[25,-34],[18,-34],[12,-18],[8,4],[-8,5],[-17,15]],
  [[114,-22],[122,-14],[130,-11],[137,-12],[142,-11],[146,-15],[150,-22],[153,-27],[150,-37],[145,-38],[140,-38],[135,-35],[129,-32],[118,-34],[114,-28],[114,-22]],
  [[130,32],[140,36],[142,42],[145,44],[141,38],[136,33],[130,32]],
  [[-6,50],[-2,52],[-3,58],[-6,58],[-8,54],[-6,50]],
  [[43,-12],[50,-15],[48,-25],[44,-20],[43,-12]],
  [[172,-34],[178,-38],[174,-42],[167,-46],[166,-44],[172,-34]],
  [[95,5],[120,0],[140,-8],[130,-8],[110,-6],[95,5]]
];
const LABELS = [["UNITED STATES",-100,40],["CANADA",-110,58],["BRAZIL",-52,-10],
  ["RUSSIA",95,62],["CHINA",103,35],["INDIA",78,22],["EUROPE",15,50],
  ["AFRICA",20,5],["AUSTRALIA",134,-25],["JAPAN",138,37],["INDONESIA",118,-3]];

let events = [], lastId = 0, paused = false, stats = null, range = 86400;
let filters = {q:"", svc:"", cc:""};
let sort = {key:"t", dir:-1};
let home = [52.52, 13.40];
let markers = [], arcs = [], hits = [];
let zoom = 1, panX = 0, panY = 0;
let W = 0, H = 0, dpr = 1;
let newIds = new Set();

const cv = $("#map"), ctx = cv.getContext("2d");

function fmtNum(n){ return (n||0).toLocaleString("en-US"); }
function fmtTime(t){ return new Date(t*1000).toLocaleTimeString("en-GB",{hour12:false}); }
function flag(cc){
  if(!cc || cc.length !== 2 || cc === "??" || cc === "--") return "\uD83C\uDFF3";
  return cc.toUpperCase().replace(/./g, c => String.fromCodePoint(127397 + c.charCodeAt(0)));
}
function svcColor(s){ return SVC[s] || "#94a3b8"; }

function resize(){
  const r = cv.parentElement.getBoundingClientRect();
  dpr = window.devicePixelRatio || 1;
  W = Math.max(100, r.width); H = Math.max(100, r.height);
  cv.width = Math.floor(W*dpr); cv.height = Math.floor(H*dpr);
}
window.addEventListener("resize", resize);

function project(lon, lat){
  const s = (W/360) * 1.12 * zoom;
  return [W/2 + lon*s + panX, H/2 - lat*s + panY];
}

function drawMap(ts){
  ctx.setTransform(dpr,0,0,dpr,0,0);
  ctx.clearRect(0,0,W,H);
  // graticule
  ctx.strokeStyle = "rgba(120,140,165,0.06)";
  ctx.lineWidth = 1;
  for(let lon=-180; lon<=180; lon+=30){
    const a = project(lon,-80), b = project(lon,80);
    ctx.beginPath(); ctx.moveTo(a[0],a[1]); ctx.lineTo(b[0],b[1]); ctx.stroke();
  }
  for(let lat=-60; lat<=60; lat+=30){
    const a = project(-180,lat), b = project(180,lat);
    ctx.beginPath(); ctx.moveTo(a[0],a[1]); ctx.lineTo(b[0],b[1]); ctx.stroke();
  }
  // land
  ctx.fillStyle = "#141b25";
  ctx.strokeStyle = "#232d3a";
  ctx.lineWidth = 1;
  for(const poly of LAND){
    ctx.beginPath();
    poly.forEach((p,i)=>{
      const q = project(p[0],p[1]);
      if(i === 0) ctx.moveTo(q[0],q[1]); else ctx.lineTo(q[0],q[1]);
    });
    ctx.closePath();
    ctx.fill(); ctx.stroke();
  }
  // labels
  ctx.fillStyle = "rgba(140,155,175,0.32)";
  ctx.font = "9px Inter, system-ui, sans-serif";
  ctx.textAlign = "center";
  for(const l of LABELS){
    const p = project(l[1],l[2]);
    if(p[0] > -60 && p[0] < W+60 && p[1] > -20 && p[1] < H+20){
      ctx.fillText(l[0], p[0], p[1]);
    }
  }
  // arcs
  const now = Date.now()/1000;
  const hp = project(home[1], home[0]);
  for(const a of arcs){
    const age = now - a.t;
    if(age > 90) continue;
    const alpha = Math.max(0, 1 - age/90) * 0.85;
    const p = project(a.lon, a.lat);
    const mx = (p[0]+hp[0])/2, my = Math.min(p[1],hp[1]) - Math.abs(p[0]-hp[0])*0.22 - 30;
    ctx.strokeStyle = svcColor(a.svc);
    ctx.globalAlpha = alpha * 0.7;
    ctx.lineWidth = 1.1;
    ctx.setLineDash([5,9]);
    ctx.lineDashOffset = -(ts/50) % 14;
    ctx.beginPath(); ctx.moveTo(p[0],p[1]); ctx.quadraticCurveTo(mx,my,hp[0],hp[1]); ctx.stroke();
    ctx.setLineDash([]);
    ctx.globalAlpha = 1;
  }
  // markers
  hits = [];
  for(const m of markers){
    const age = now - m.t;
    if(age > 120) continue;
    const p = project(m.lon, m.lat);
    const alpha = Math.max(0.08, 1 - age/120);
    const col = svcColor(m.svc);
    ctx.globalAlpha = alpha;
    ctx.fillStyle = col;
    ctx.shadowColor = col;
    ctx.shadowBlur = 12;
    ctx.beginPath(); ctx.arc(p[0],p[1], Math.max(1, 2.6 + Math.sin(ts/400 + m.t)*0.5), 0, Math.PI*2); ctx.fill();
    ctx.shadowBlur = 0;
    if(age < 30){
      ctx.strokeStyle = col;
      ctx.globalAlpha = alpha*0.4;
      ctx.beginPath(); ctx.arc(p[0],p[1], Math.max(1, 5 + Math.max(0, age)*0.5), 0, Math.PI*2); ctx.stroke();
    }
    ctx.globalAlpha = alpha;
    hits.push({x:p[0], y:p[1], m:m});
    ctx.globalAlpha = 1;
  }
  // home node
  ctx.strokeStyle = "#22d3ee";
  ctx.fillStyle = "#22d3ee";
  ctx.shadowColor = "#22d3ee"; ctx.shadowBlur = 14;
  ctx.beginPath(); ctx.arc(hp[0],hp[1], 3.2, 0, Math.PI*2); ctx.fill();
  ctx.shadowBlur = 0;
  ctx.globalAlpha = 0.5 + 0.3*Math.sin(ts/500);
  ctx.beginPath(); ctx.arc(hp[0],hp[1], 8 + 2*Math.sin(ts/500), 0, Math.PI*2); ctx.stroke();
  ctx.globalAlpha = 1;
  requestAnimationFrame(drawMap);
}

// map interactions
cv.addEventListener("wheel", e => {
  e.preventDefault();
  zoom = Math.min(14, Math.max(0.7, zoom * (e.deltaY < 0 ? 1.15 : 0.87)));
}, {passive:false});
let drag = null;
cv.addEventListener("mousedown", e => {
  drag = {x:e.clientX, y:e.clientY, px:panX, py:panY, moved:false};
  cv.classList.add("dragging");
});
window.addEventListener("mousemove", e => {
  if(drag){
    const dx = e.clientX - drag.x, dy = e.clientY - drag.y;
    if(Math.abs(dx) + Math.abs(dy) > 3) drag.moved = true;
    panX = drag.px + dx; panY = drag.py + dy;
    return;
  }
  const r = cv.getBoundingClientRect();
  const mx = e.clientX - r.left, my = e.clientY - r.top;
  let best = null, bd = 13;
  for(const h of hits){
    const d = Math.hypot(h.x - mx, h.y - my);
    if(d < bd){ bd = d; best = h; }
  }
  const tip = $("#tooltip");
  if(best){
    const m = best.m;
    tip.style.display = "block";
    tip.style.left = Math.min(mx + 14, r.width - 240) + "px";
    tip.style.top = (my + 14) + "px";
    tip.innerHTML = "<b>" + esc(m.svc) + " / " + m.port + "</b><br>" +
      esc(m.ip) + "<br>" + esc(m.cc) + " &middot; " + fmtTime(m.t);
  } else {
    tip.style.display = "none";
  }
});
window.addEventListener("mouseup", () => {
  if(drag && !drag.moved){
    const r = cv.getBoundingClientRect();
    // click on marker: use last mousemove position approximated by drag start
    const mx = drag.x - r.left, my = drag.y - r.top;
    for(const h of hits){
      if(Math.hypot(h.x - mx, h.y - my) < 13){
        filters.cc = h.m.cc;
        renderChip(); renderTable();
        break;
      }
    }
  }
  drag = null;
  cv.classList.remove("dragging");
});
cv.addEventListener("click", e => {
  const r = cv.getBoundingClientRect();
  const mx = e.clientX - r.left, my = e.clientY - r.top;
  for(const h of hits){
    if(Math.hypot(h.x - mx, h.y - my) < 13){
      filters.cc = h.m.cc;
      renderChip(); renderTable();
      return;
    }
  }
});
$("#zIn").onclick = () => { zoom = Math.min(14, zoom*1.3); };
$("#zOut").onclick = () => { zoom = Math.max(0.7, zoom/1.3); };
$("#zReset").onclick = () => { zoom = 1; panX = 0; panY = 0; };

// table
function visibleEvents(){
  const q = filters.q.toLowerCase();
  let arr = events.filter(e => {
    if(filters.svc && e.service !== filters.svc) return false;
    if(filters.cc && e.cc !== filters.cc) return false;
    if(q){
      const hay = (e.ip + " " + e.service + " " + e.port + " " + e.cc + " " +
        (e.country||"") + " " + (e.detail||"")).toLowerCase();
      if(hay.indexOf(q) === -1) return false;
    }
    return true;
  });
  const k = sort.key;
  arr.sort((a,b) => {
    let av = k === "t" ? a.t : a[k];
    let bv = k === "t" ? b.t : b[k];
    if(typeof av === "string" || typeof bv === "string"){
      return String(av).localeCompare(String(bv)) * sort.dir;
    }
    return (av - bv) * sort.dir;
  });
  return arr;
}

function renderTable(){
  const arr = visibleEvents();
  const body = document.querySelector("#logTable tbody");
  let html = "";
  for(const e of arr.slice(0, 200)){
    const col = svcColor(e.service);
    html += '<tr data-id="' + e.id + '">' +
      '<td class="mono">' + fmtTime(e.t) + '</td>' +
      '<td>' + esc(e.sensor) + '</td>' +
      '<td><span class="svc" style="color:' + col + ';background:' + col + '1f">' +
        '<i style="background:' + col + '"></i>' + esc(e.service) + '</span></td>' +
      '<td class="mono">' + e.port + '</td>' +
      '<td class="mono">' + esc(e.ip) + '</td>' +
      '<td>' + flag(e.cc) + ' ' + esc(e.cc) + '</td>' +
      '<td title="' + esc(e.detail) + '">' + esc(e.detail) + '</td>' +
      '</tr>';
  }
  if(!arr.length){
    html = '<tr><td colspan="7" style="color:#5c6878;padding:18px 10px">No events match the filter.</td></tr>';
  }
  body.innerHTML = html;
  document.querySelectorAll("#logTable tbody tr").forEach(tr => {
    tr.onclick = () => {
      const id = Number(tr.dataset.id);
      const e = events.find(x => x.id === id);
      if(e) openModal(e);
    };
  });
  $("#logCount").textContent = fmtNum(arr.length) + " rows";
  $("#mapCount").textContent = fmtNum(markers.filter(m => Date.now()/1000 - m.t < 120).length) + " recent";
  document.querySelectorAll("thead th").forEach(th => {
    const arr2 = th.querySelector(".arr");
    arr2.textContent = th.dataset.key === sort.key ? (sort.dir < 0 ? " \u2193" : " \u2191") : "";
  });
}

function openModal(e){
  const kv = $("#modalKv");
  const rows = [["Time", new Date(e.t*1000).toLocaleString()],
    ["Sensor", e.sensor], ["Service", e.service + " / " + e.port],
    ["Source IP", e.ip], ["Country", e.cc + " " + (e.country||"")],
    ["Bytes", e.bytes], ["Detail", e.detail || "-"]];
  kv.innerHTML = rows.map(r => '<div class="k">' + esc(r[0]) + '</div><div class="v">' + esc(r[1]) + '</div>').join("");
  $("#modalRaw").textContent = JSON.stringify(e, null, 2);
  $("#modal").classList.add("open");
}
$("#modalClose").onclick = () => $("#modal").classList.remove("open");
$("#modal").onclick = e => { if(e.target.id === "modal") $("#modal").classList.remove("open"); };

function renderChip(){
  const chip = $("#ccChip");
  if(filters.cc){
    chip.style.display = "flex";
    chip.innerHTML = "country: " + flag(filters.cc) + " " + esc(filters.cc) +
      ' <button id="chipX" title="Clear country filter">&times;</button>';
    $("#chipX").onclick = () => { filters.cc = ""; renderChip(); renderTable(); };
  } else {
    chip.style.display = "none";
  }
}

// charts
function spark(cvs, arr, color){
  const dpr2 = window.devicePixelRatio || 1;
  const w = cvs.clientWidth || 180, h = cvs.clientHeight || 46;
  cvs.width = Math.floor(w*dpr2); cvs.height = Math.floor(h*dpr2);
  const g = cvs.getContext("2d");
  g.setTransform(dpr2,0,0,dpr2,0,0);
  g.clearRect(0,0,w,h);
  if(!arr || !arr.length) return;
  const max = Math.max(1, Math.max.apply(null, arr));
  const pts = arr.map((v,i) => [
    (i/(arr.length-1||1))*(w-2)+1,
    h-2-(v/max)*(h-7)
  ]);
  g.beginPath();
  pts.forEach((p,i) => i ? g.lineTo(p[0],p[1]) : g.moveTo(p[0],p[1]));
  g.strokeStyle = color; g.lineWidth = 1.6; g.lineJoin = "round"; g.stroke();
  g.lineTo(w-1,h-1); g.lineTo(1,h-1); g.closePath();
  const grad = g.createLinearGradient(0,0,0,h);
  grad.addColorStop(0, color + "44");
  grad.addColorStop(1, color + "00");
  g.fillStyle = grad; g.fill();
}

function renderStats(){
  if(!stats) return;
  const t = stats.totals;
  $("#m1").textContent = fmtNum(t.m1);
  $("#h1").textContent = fmtNum(t.h1);
  $("#d1").textContent = fmtNum(t.d1);
  $("#m1s").textContent = fmtNum(t.u1) + " sources";
  $("#h1s").textContent = fmtNum(t.uh) + " sources";
  $("#d1s").textContent = fmtNum(t.ud) + " sources";
  spark($("#spA"), stats.series.attacks, "#2dd4bf");
  spark($("#spP"), stats.series.ports, "#34d399");
  spark($("#spC"), stats.series.countries, "#f59e0b");

  const tp = stats.topPorts || [];
  const pmax = Math.max(1, ...tp.map(x => x[1]));
  $("#portBars").innerHTML = tp.map(x =>
    '<div class="bar-row"><span class="bar-label">' + x[0] + '/tcp</span>' +
    '<div class="bar-track"><div class="bar-fill" style="width:' +
      Math.max(2, Math.round(x[1]/pmax*100)) + '%;background:#3b82f6"></div></div>' +
    '<span class="bar-val">' + fmtNum(x[1]) + '</span></div>').join("") ||
    '<div style="color:#5c6878;padding:8px 0">No data yet.</div>';

  const tc = stats.topCountries || [];
  const cmax = Math.max(1, ...tc.map(x => x[2]));
  $("#countryList").innerHTML = tc.map(x =>
    '<div class="crow"><span class="fl">' + flag(x[0]) + '</span>' +
    '<span class="nm" title="' + esc(x[1]) + '">' + esc(x[1]) + '</span>' +
    '<span class="sh"><div style="width:' + Math.max(3, Math.round(x[2]/cmax*100)) + '%"></div></span>' +
    '<span class="ct">' + fmtNum(x[2]) + '</span></div>').join("") ||
    '<div style="color:#5c6878;padding:8px 0">No data yet.</div>';

  const ls = stats.listeners || [];
  const up = ls.filter(l => l.state === "listening").length;
  $("#listenerTag").textContent = up + "/" + ls.length + " up";
  $("#sensorList").innerHTML = ls.map(l =>
    '<div class="sensor' + (l.state === "failed" ? " fail" : "") + '" title="' +
    esc(l.error || "") + '"><i style="background:' +
    (l.state === "failed" ? "#f87171" : "#34d399") + '"></i>' +
    l.port + " " + esc(l.service) + '</div>').join("") ||
    '<div class="sensor fail"><i style="background:#f87171"></i>no listeners</div>';

  if(stats.home){ home = stats.home; }
}

// polling
let liveOk = true;
function setLive(ok){
  if(ok === liveOk) return;
  liveOk = ok;
  const b = $("#liveBadge");
  b.classList.toggle("down", !ok);
  b.innerHTML = "<i></i>" + (ok ? "LIVE" : "OFFLINE");
}

async function pollEvents(){
  try{
    const r = await fetch("/api/events?after=" + lastId);
    const j = await r.json();
    if(j.events && j.events.length){
      let added = 0;
      for(const e of j.events){
        events.push(e);
        if(e.id > lastId) lastId = e.id;
        if(e.cc && CC[e.cc]){
          const c = CC[e.cc];
          const m = {lon:c[1], lat:c[0], svc:e.service, t:e.t, cc:e.cc,
                     ip:e.ip, port:e.port};
          markers.push(m); arcs.push(m); added++;
        }
      }
      if(markers.length > 500) markers = markers.slice(-500);
      if(arcs.length > 90) arcs = arcs.slice(-90);
      if(events.length > 4000) events = events.slice(-4000);
      if(!paused){ renderTable(); }
      if(added) $("#logTag").textContent = "live";
    }
    setLive(true);
  }catch(err){ setLive(false); }
}

async function pollStats(){
  try{
    const r = await fetch("/api/stats?range=" + range);
    stats = await r.json();
    if(!paused) renderStats();
  }catch(err){ /* offline badge handled by events poll */ }
}

// controls
$("#pauseBtn").onclick = () => {
  paused = !paused;
  $("#pauseBtn").textContent = paused ? "Resume" : "Pause";
  $("#pauseBtn").classList.toggle("on", paused);
  $("#logTag").textContent = paused ? "paused" : "live";
  if(!paused){ renderTable(); renderStats(); }
};
$("#refreshBtn").onclick = () => { pollEvents(); pollStats(); };
$("#exportBtn").onclick = () => { window.open("/api/export?fmt=csv"); };
$("#clearBtn").onclick = async () => {
  if(!confirm("Delete all logged events?")) return;
  try{ await postJSON("/api/clear"); }catch(err){}
  events = []; markers = []; arcs = []; lastId = 0;
  renderTable(); pollStats();
};
$("#rangeSel").addEventListener("change", e => {
  range = Number(e.target.value);
  pollStats();
});
$("#search").addEventListener("input", e => {
  filters.q = e.target.value.trim();
  renderTable();
});
$("#svcFilter").addEventListener("change", e => {
  filters.svc = e.target.value;
  renderTable();
});
$("#resetFilters").onclick = () => {
  filters = {q:"", svc:"", cc:""};
  $("#search").value = ""; $("#svcFilter").value = "";
  renderChip(); renderTable();
};

// legend
$("#legend").innerHTML = Object.keys(SVC).map(k =>
  '<span><i style="background:' + SVC[k] + '"></i>' + k + '</span>').join("");

// settings
let setCfg = null;
function setMsg(text, cls){
  const el = $("#setMsg");
  el.textContent = text || "";
  el.className = cls || "";
}
function showBanner(keys){
  const b = $("#restartBanner");
  if(!keys || !keys.length){ b.classList.remove("on"); b.textContent = ""; return; }
  b.textContent = "Restart required to apply: " + keys.join(", ");
  b.classList.add("on");
}
function renderPortFields(ports){
  $("#portFields").innerHTML = Object.keys(ports).map(s =>
    '<label>' + esc(s) + ' port<input name="hp_' + esc(s) +
    '" type="number" min="1024" max="65535" value="' + esc(ports[s]) + '"></label>'
  ).join("");
}
async function openSettings(){
  setMsg("Loading...", "");
  $("#settings").classList.add("open");
  try{
    const r = await fetch("/api/settings");
    const j = await r.json();
    if(!r.ok) throw new Error(j.error || ("HTTP " + r.status));
    setCfg = j;
  }catch(err){
    setMsg("Cannot load settings: " + err.message, "err");
    return;
  }
  const c = setCfg.config, f = $("#setForm");
  f.elements.mode.value = c.mode;
  f.elements.dashboard_bind.value = c.dashboard_bind;
  f.elements.dashboard_port.value = c.dashboard_port;
  f.elements.public_host.value = c.public_host || "";
  f.elements.https_port.value = c.https_port;
  f.elements.tls_mode.value = c.tls_mode;
  f.elements.tls_cert.value = c.tls_cert || "";
  f.elements.tls_key.value = c.tls_key || "";
  f.elements.auth_user.value = c.auth_user || "";
  f.elements.session_hours.value = c.session_hours;
  f.elements.trusted_proxies.value = (c.trusted_proxies || []).join(", ");
  if (f.elements.detect_location) f.elements.detect_location.checked = !!c.detect_location;
  f.elements.honeypot_bind.value = c.honeypot_bind;
  f.elements.new_password.value = "";
  renderPortFields(c.honeypot_ports || {});

  const cert = setCfg.certificate || {};
  const ci = $("#certInfo");
  ci.textContent = "Certificate: " + (cert.message || "-") +
    (cert.expires ? " - expires " + cert.expires : "");
  ci.className = "cert" + (cert.ok === false ? " bad" : "");

  const ls = setCfg.listeners || [];
  const li = $("#listenerInfo");
  li.innerHTML = ls.map(l => l.state === "listening"
    ? l.port + " " + esc(l.service) + " listening"
    : esc(l.error || (l.port + " " + l.service + " failed"))).join("<br>");
  li.className = "cert" + (ls.some(l => l.state !== "listening") ? " bad" : "");

  $("#caddyText").textContent = setCfg.caddyfile || "";
  setMsg("Config file: " + (setCfg.config_path || ""), "");
  showBanner(setCfg.restart_required);
}
$("#settingsBtn").onclick = openSettings;
$("#setClose").onclick = () => $("#settings").classList.remove("open");
$("#setCancel").onclick = () => $("#settings").classList.remove("open");
$("#settings").onclick = e => {
  if(e.target.id === "settings") $("#settings").classList.remove("open");
};
$("#setForm").addEventListener("submit", async ev => {
  ev.preventDefault();
  const f = $("#setForm");
  const ports = {};
  for(const s of ["ssh","telnet","ftp","http","redis","smtp"]){
    const el = f.elements["hp_" + s];
    if(el) ports[s] = el.value;
  }
  const payload = {
    mode: f.elements.mode.value,
    dashboard_bind: f.elements.dashboard_bind.value.trim(),
    dashboard_port: f.elements.dashboard_port.value,
    public_host: f.elements.public_host.value.trim(),
    https_port: f.elements.https_port.value,
    tls_mode: f.elements.tls_mode.value,
    tls_cert: f.elements.tls_cert.value.trim(),
    tls_key: f.elements.tls_key.value.trim(),
    auth_user: f.elements.auth_user.value.trim(),
    session_hours: f.elements.session_hours.value,
    trusted_proxies: f.elements.trusted_proxies.value,
    detect_location: !!(f.elements.detect_location && f.elements.detect_location.checked),
    honeypot_bind: f.elements.honeypot_bind.value.trim(),
    honeypot_ports: ports
  };
  const pw = f.elements.new_password.value;
  if(pw) payload.new_password = pw;
  setMsg("Saving...", "");
  try{
    const r = await postJSON("/api/settings", payload);
    const j = await r.json();
    if(!r.ok){
      setMsg((j.errors || [j.error || "save failed"]).join(" \u00b7 "), "err");
      return;
    }
    f.elements.new_password.value = "";
    setCfg = j.settings;
    const keys = j.restart_required || [];
    if(keys.length){
      setMsg("Saved. Restart the app to apply: " + keys.join(", "), "ok");
      showBanner(keys);
    } else {
      setMsg("Saved. New values are active.", "ok");
      showBanner([]);
    }
  }catch(err){ setMsg("Save failed: " + err.message, "err"); }
});
$("#logoutBtn").onclick = async () => {
  try{ await fetch("/logout", {method:"POST", headers:{"X-CSRF-Token":CSRF}}); }catch(err){}
  location.href = "/login";
};

// boot
async function boot(){
  resize();
  requestAnimationFrame(drawMap);
  try{
    const r = await fetch("/api/status");
    const st = await r.json();
    if(st.home) home = st.home;
    $("#homeTag").textContent = "home: " + home[0].toFixed(2) + ", " + home[1].toFixed(2);
    if(st.auth_required) $("#logoutBtn").style.display = "inline-block";
    if(st.restart_required) showBanner(st.restart_required);
  }catch(err){}
  pollEvents(); pollStats();
  setInterval(pollEvents, 1200);
  setInterval(pollStats, 2500);
}
boot();
</script>
</body>
</html>
"""

PAGE_HTML = PAGE.replace("__COORDS__", json.dumps(COORDS))


def render_page(csrf, user):
    return (PAGE_HTML.replace("__CSRF__", htmllib.escape(csrf))
                     .replace("__USER__", htmllib.escape(user or "local")))


# ---------------------------------------------------------------------------
# Sessions, login and CSRF
# ---------------------------------------------------------------------------
SESSION_COOKIE = "sentinel_sid"
CSRF_HEADER = "X-CSRF-Token"
LOGIN_MAX_FAILS = 5
LOGIN_WINDOW = 900
LOGIN_LOCK = 900

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Content-Security-Policy": (
        "default-src 'self'; img-src 'self' data:; "
        "style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; "
        "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'"),
}


def hash_password(password):
    salt = secrets.token_bytes(16)
    key = hashlib.scrypt(password.encode("utf-8"), salt=salt,
                         n=16384, r=8, p=1, dklen=32)
    return "scrypt$16384$8$1$%s$%s" % (
        base64.b64encode(salt).decode(), base64.b64encode(key).decode())


def verify_password(password, stored):
    try:
        algo, n, r, p, salt, key = (stored or "").split("$")
        if algo != "scrypt":
            return False
        computed = hashlib.scrypt(password.encode("utf-8"),
                                  salt=base64.b64decode(salt), n=int(n),
                                  r=int(r), p=int(p), dklen=32)
        return hmac.compare_digest(computed, base64.b64decode(key))
    except Exception:
        return False


def auth_required():
    return bool(CONFIG.get("auth_hash"))


def new_session(user):
    now = time.time()
    sid = secrets.token_urlsafe(32)
    sess = {"user": user, "csrf": secrets.token_urlsafe(32),
            "expires": now + int(CONFIG.get("session_hours") or 8) * 3600}
    with SESSIONS_LOCK:
        for key in [k for k, v in SESSIONS.items() if v["expires"] < now]:
            del SESSIONS[key]
        SESSIONS[sid] = sess
    return sid, dict(sess)


def get_session(sid):
    if not sid:
        return None
    with SESSIONS_LOCK:
        sess = SESSIONS.get(sid)
        if sess and sess["expires"] < time.time():
            del SESSIONS[sid]
            sess = None
        return dict(sess) if sess else None


def drop_session(sid):
    with SESSIONS_LOCK:
        SESSIONS.pop(sid, None)


def login_blocked(ip):
    record = LOGIN_FAILS.get(ip)
    if record and record.get("lock_until", 0) > time.time():
        return int(record["lock_until"] - time.time())
    return 0


def login_failed(ip):
    now = time.time()
    record = LOGIN_FAILS.setdefault(ip, {"count": 0, "first": now, "lock_until": 0})
    if now - record["first"] > LOGIN_WINDOW:
        record["count"], record["first"] = 0, now
    record["count"] += 1
    if record["count"] >= LOGIN_MAX_FAILS:
        record["lock_until"] = now + LOGIN_LOCK
        record["count"], record["first"] = 0, now


def trusted_networks():
    out = []
    for item in CONFIG.get("trusted_proxies") or []:
        try:
            out.append(ipaddress.ip_network(str(item).strip(), strict=False))
        except ValueError:
            continue
    return out


def is_trusted(ip):
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(addr in net for net in trusted_networks())


def settings_view():
    cfg = deep_copy(CONFIG)
    cfg.pop("auth_hash", None)
    cfg["auth_configured"] = auth_required()
    view = {"config": cfg, "config_path": CONFIG_PATH,
            "listeners": listener_list(),
            "restart_required": list(NEEDS_RESTART),
            "dashboard_url": dashboard_url(),
            "caddyfile": caddyfile(CONFIG)}
    tls_mode = CONFIG.get("tls_mode")
    if tls_mode == "builtin":
        ok, message, details = cert_check(CONFIG)
        view["certificate"] = {"ok": ok, "message": message,
                               "expires": details.get("expires", ""),
                               "days_left": details.get("days_left")}
    elif tls_mode == "proxy":
        view["certificate"] = {"ok": True, "message": "served by the reverse proxy",
                               "expires": "", "days_left": None}
    else:
        view["certificate"] = {"ok": True, "message": "not used (local HTTP)",
                               "expires": "", "days_left": None}
    return view


LOGIN_PAGE = """<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Sign in - Sentinel Honeypot SOC</title>
<style>
body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;
  background:#0a0d12;color:#d7dee8;font:13px/1.5 system-ui,-apple-system,"Segoe UI",sans-serif}
form{width:min(340px,92vw);background:#11161d;border:1px solid #222a35;border-radius:8px;
  padding:22px 22px 18px}
h1{font-size:13px;letter-spacing:.12em;text-transform:uppercase;margin:0 0 4px}
p.sub{margin:0 0 14px;color:#5c6878;font-size:11px}
label{display:block;font-size:10px;letter-spacing:.09em;text-transform:uppercase;
  color:#8794a5;margin:10px 0 4px}
input{width:100%;box-sizing:border-box;background:#0d1219;border:1px solid #222a35;
  border-radius:5px;padding:8px 9px;color:inherit;font:inherit}
input:focus{outline:none;border-color:#2f4a6b}
button{width:100%;margin-top:16px;padding:9px;border-radius:5px;border:1px solid #1d4ed8;
  background:#12233f;color:#93c5fd;font:inherit;cursor:pointer}
button:hover{background:#183055}
.err{background:#2a1214;border:1px solid #6b1f24;color:#f87171;border-radius:5px;
  padding:7px 9px;font-size:11px;margin-bottom:6px}
</style></head><body><form method="post" action="/login">
<h1>Sentinel Honeypot SOC</h1><p class="sub">Administrator sign in</p>
__ERROR__
<label for="user">User</label><input id="user" name="user" autocomplete="username" autofocus>
<label for="password">Password</label>
<input id="password" name="password" type="password" autocomplete="current-password">
<button type="submit">Sign in</button></form></body></html>
"""


def login_page(error=""):
    block = ('<div class="err">%s</div>' % htmllib.escape(error)) if error else ""
    return LOGIN_PAGE.replace("__ERROR__", block)


# ---------------------------------------------------------------------------
# Dashboard HTTP server
# ---------------------------------------------------------------------------
class UIHandler(BaseHTTPRequestHandler):
    server_version = "SentinelUI/" + VERSION

    def log_message(self, *args):
        pass

    # -- request helpers ---------------------------------------------------
    def scheme(self):
        if CONFIG.get("tls_mode") == "builtin":
            return "https"
        if CONFIG.get("tls_mode") == "proxy" and is_trusted(self.client_address[0]):
            return "https"
        return "http"

    def client_ip(self):
        peer = self.client_address[0]
        if not is_trusted(peer):
            return peer
        header = self.headers.get("X-Forwarded-For") or ""
        hops = [h.strip() for h in header.split(",") if h.strip()]
        for hop in reversed(hops):
            if not is_trusted(hop):
                return hop
        return hops[0] if hops else peer

    def cookie_sid(self):
        raw = self.headers.get("Cookie")
        if not raw:
            return ""
        try:
            jar = http.cookies.SimpleCookie(raw)
        except http.cookies.CookieError:
            return ""
        morsel = jar.get(SESSION_COOKIE)
        return morsel.value if morsel else ""

    def session(self):
        return get_session(self.cookie_sid())

    def cookie_header(self, sid, sess, clear=False):
        cookie = http.cookies.SimpleCookie()
        cookie[SESSION_COOKIE] = "" if clear else sid
        cookie[SESSION_COOKIE]["path"] = "/"
        cookie[SESSION_COOKIE]["httponly"] = True
        cookie[SESSION_COOKIE]["samesite"] = "Strict"
        age = 0 if clear else max(0, int(sess["expires"] - time.time()))
        cookie[SESSION_COOKIE]["max-age"] = str(age)
        cookie[SESSION_COOKIE]["secure"] = self.scheme() == "https"
        return cookie[SESSION_COOKIE].OutputString()

    def _send(self, code, body, ctype="application/json; charset=utf-8",
              extra=None, cookie=None):
        if isinstance(body, (dict, list)):
            body = json.dumps(body).encode("utf-8")
        elif isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for key, value in SECURITY_HEADERS.items():
            self.send_header(key, value)
        if self.scheme() == "https":
            self.send_header("Strict-Transport-Security", "max-age=31536000")
        if cookie:
            self.send_header("Set-Cookie", cookie)
        for key, value in (extra or {}).items():
            self.send_header(key, value)
        self.end_headers()
        if body:
            try:
                self.wfile.write(body)
            except OSError:
                pass

    def redirect(self, location, cookie=None):
        self._send(303, b"", "text/plain; charset=utf-8",
                   extra={"Location": location}, cookie=cookie)

    def read_body(self, limit=65536):
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        if length <= 0 or length > limit:
            return b""
        return self.rfile.read(length)

    def read_json(self):
        raw = self.read_body()
        if not raw:
            return {}
        try:
            data = json.loads(raw.decode("utf-8", "replace"))
        except ValueError:
            return None
        return data if isinstance(data, dict) else None

    def query(self):
        return urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query)

    def csrf_ok(self, sess):
        token = self.headers.get(CSRF_HEADER) or ""
        if not sess or not hmac.compare_digest(token, sess["csrf"]):
            return False
        origin = self.headers.get("Origin")
        if origin:
            if urllib.parse.urlparse(origin).netloc != (self.headers.get("Host") or ""):
                return False
        return True

    # -- routes ------------------------------------------------------------
    def do_GET(self):
        path = urllib.parse.urlparse(self.path).path
        if path == "/login":
            if not auth_required():
                return self.redirect("/")
            return self._send(200, login_page(), "text/html; charset=utf-8")
        if path == "/logout":
            return self.handle_logout()

        sess = self.session()
        if auth_required() and not sess:
            if path.startswith("/api/"):
                return self._send(401, {"error": "authentication required"})
            return self.redirect("/login")

        if path == "/":
            cookie = None
            if not sess:
                sid, sess = new_session("local")
                cookie = self.cookie_header(sid, sess)
            else:
                cookie = self.cookie_header(self.cookie_sid(), sess)
            return self._send(200, render_page(sess["csrf"], sess["user"]),
                              "text/html; charset=utf-8", cookie=cookie)
        if path == "/api/events":
            try:
                after = int(self.query().get("after", ["0"])[0] or 0)
            except ValueError:
                after = 0
            return self._send(200, {"events": store.after(after)})
        if path == "/api/stats":
            try:
                span = int(self.query().get("range", ["3600"])[0] or 3600)
            except ValueError:
                span = 3600
            return self._send(200, compute_stats(3600 if span <= 3600 else 86400))
        if path == "/api/status":
            return self._send(200, status_json())
        if path == "/api/settings":
            return self._send(200, settings_view())
        if path == "/api/session":
            return self._send(200, {"csrf": sess["csrf"], "user": sess["user"]})
        if path == "/api/export":
            if self.query().get("fmt", ["csv"])[0] == "json":
                return self._send(200, export_data("json"), "application/json",
                                  {"Content-Disposition": 'attachment; filename="attacks.json"'})
            return self._send(200, export_data("csv"), "text/csv",
                              {"Content-Disposition": 'attachment; filename="attacks.csv"'})
        return self._send(404, {"error": "not found"})

    def do_POST(self):
        path = urllib.parse.urlparse(self.path).path
        if path == "/login":
            return self.handle_login()
        if path == "/logout":
            return self.handle_logout()

        sess = self.session()
        if auth_required() and not sess:
            return self._send(401, {"error": "authentication required"})
        if not self.csrf_ok(sess):
            return self._send(403, {"error": "invalid or missing CSRF token"})
        if path == "/api/clear":
            store.clear()
            return self._send(200, {"ok": True})
        if path == "/api/settings":
            return self.handle_settings()
        return self._send(404, {"error": "not found"})

    # -- auth and settings -------------------------------------------------
    def handle_login(self):
        if not auth_required():
            return self.redirect("/")
        peer = self.client_ip()
        wait = login_blocked(peer)
        if wait:
            return self._send(429, login_page(
                "Too many failed attempts. Try again in %d minutes." % max(1, wait // 60)),
                "text/html; charset=utf-8", extra={"Retry-After": str(wait)})
        form = urllib.parse.parse_qs(self.read_body(4096).decode("utf-8", "replace"))
        user = (form.get("user") or [""])[0].strip()
        password = (form.get("password") or [""])[0]
        if (hmac.compare_digest(user, str(CONFIG.get("auth_user") or ""))
                and verify_password(password, CONFIG.get("auth_hash"))):
            LOGIN_FAILS.pop(peer, None)
            sid, sess = new_session(user)
            return self.redirect("/", cookie=self.cookie_header(sid, sess))
        login_failed(peer)
        return self._send(401, login_page("Wrong user name or password."),
                          "text/html; charset=utf-8")

    def handle_logout(self):
        sid = self.cookie_sid()
        if sid:
            drop_session(sid)
            cookie = self.cookie_header(None, {"expires": 0}, clear=True)
            return self.redirect("/login" if auth_required() else "/", cookie=cookie)
        self.redirect("/login" if auth_required() else "/")

    def handle_settings(self):
        global NEEDS_RESTART
        body = self.read_json()
        if body is None:
            return self._send(400, {"errors": ["body must be a JSON object"]})

        candidate = deep_copy(CONFIG)
        for key in ("mode", "dashboard_bind", "public_host", "tls_mode",
                    "tls_cert", "tls_key", "honeypot_bind", "auth_user"):
            if key in body:
                candidate[key] = str(body[key]).strip()
        for key in ("dashboard_port", "https_port", "session_hours"):
            if key in body:
                candidate[key] = body[key]
        if "trusted_proxies" in body:
            value = body["trusted_proxies"]
            if isinstance(value, str):
                value = [x.strip() for x in value.split(",") if x.strip()]
            candidate["trusted_proxies"] = value
        if "detect_location" in body:
            candidate["detect_location"] = bool(body["detect_location"])
        if isinstance(body.get("honeypot_ports"), dict):
            ports = dict(candidate.get("honeypot_ports") or {})
            for service, port in body["honeypot_ports"].items():
                if service in SERVICES:
                    ports[service] = port
            candidate["honeypot_ports"] = ports

        errors = validate_config(candidate)
        password = str(body.get("new_password") or "")
        if password and len(password) < 12:
            errors.append("new password: use at least 12 characters")
        if errors:
            return self._send(400, {"errors": errors})

        changed = [k for k in candidate if candidate[k] != CONFIG.get(k)]
        CONFIG.update(candidate)
        if password:
            CONFIG["auth_hash"] = hash_password(password)
            changed.append("auth_hash")
        try:
            save_config_file(CONFIG, CONFIG_PATH)
        except ConfigError as e:
            return self._send(500, {"errors": [str(e)]})
        NEEDS_RESTART = [k for k in changed if k in RESTART_KEYS]
        return self._send(200, {"ok": True, "restart_required": list(NEEDS_RESTART),
                                "config_path": CONFIG_PATH,
                                "settings": settings_view()})


class UIServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def handle_error(self, request, client_address):
        err = sys.exc_info()[1]
        if isinstance(err, (ConnectionError, ssl.SSLError, socket.timeout)):
            return
        sys.stderr.write("request error from %s: %s\n" % (client_address[0], err))


# ---------------------------------------------------------------------------
# Command line and startup
# ---------------------------------------------------------------------------
def parse_args(argv=None):
    ap = argparse.ArgumentParser(
        prog="sentinel_honeypot.py",
        description="%s - real TCP honeypot listeners and a live SOC dashboard" % APP,
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""examples:
  local (default)      python sentinel_honeypot.py
  custom ports         python sentinel_honeypot.py --honeypot-ports 2200,2300,2100,8000,6300,2500
  one port at a time   python sentinel_honeypot.py --honeypot-port ssh=2200 --honeypot-port http=8000
  remote via Caddy     python sentinel_honeypot.py --mode remote --tls proxy --public-host honeypot.example.com
  built-in TLS         python sentinel_honeypot.py --mode remote --tls builtin --public-host honeypot.example.com
                       --tls-cert /etc/ssl/sentinel.crt --tls-key /etc/ssl/sentinel.key
  set a password       python sentinel_honeypot.py --set-password
  print Caddyfile      python sentinel_honeypot.py --print-caddy > Caddyfile

precedence: command line > config file > defaults
""")
    ap.add_argument("--mode", choices=("local", "remote"),
                    help="deployment mode (default: local)")
    ap.add_argument("--bind", help="shorthand: binds both dashboard and honeypots")
    ap.add_argument("--dashboard-bind", "--ui-bind", dest="dashboard_bind",
                    help="dashboard listening address")
    ap.add_argument("--ui-port", "--dashboard-port", dest="ui_port", type=int,
                    help="internal dashboard port (0 = pick a free port once)")
    ap.add_argument("--public-host", help="public host name for remote mode")
    ap.add_argument("--https-port", type=int, help="external HTTPS port (default 443)")
    ap.add_argument("--tls", choices=("none", "builtin", "proxy"),
                    help="TLS mode: none, builtin or proxy (Caddy)")
    ap.add_argument("--tls-cert", help="TLS certificate chain file (PEM)")
    ap.add_argument("--tls-key", help="TLS private key file (PEM)")
    ap.add_argument("--trusted-proxy", action="append",
                    help="trusted reverse proxy address or network (repeatable)")
    ap.add_argument("--honeypot-bind", help="honeypot listener bind address")
    ap.add_argument("--honeypot-ports",
                    help="six ports, in this order: %s" % ", ".join(SERVICES))
    ap.add_argument("--honeypot-port", action="append", metavar="SERVICE=PORT",
                    help="port for one service (repeatable)")
    ap.add_argument("--home", help="home sensor latitude,longitude")
    ap.add_argument("--no-location-detect", action="store_true",
                    help="do not auto-detect the home sensor location")
    ap.add_argument("--session-hours", type=int, help="session lifetime in hours")
    ap.add_argument("--auth-user", help="dashboard user name (default admin)")
    ap.add_argument("--set-password", action="store_true",
                    help="prompt for a dashboard password and save it")
    ap.add_argument("--config", default=DEFAULT_CONFIG_PATH,
                    help="config file path")
    ap.add_argument("--print-caddy", action="store_true",
                    help="print a Caddyfile for the current settings and exit")
    return ap.parse_args(argv)


def set_password(config_path, persisted, user):
    if sys.stdin.isatty():
        password = getpass.getpass("New dashboard password: ")
        if password != getpass.getpass("Repeat password: "):
            print("Passwords do not match.")
            return 2
    else:
        password = sys.stdin.readline().rstrip("\r\n")
    if len(password) < 12:
        print("Password must have at least 12 characters.")
        return 2
    cfg = merge_config(persisted)
    cfg["auth_hash"] = hash_password(password)
    if user:
        cfg["auth_user"] = user
    save_config_file(cfg, config_path)
    print("Password saved for user %r in %s" % (cfg["auth_user"], config_path))
    print("The dashboard now asks for a sign in, in local mode too.")
    return 0


def build_config(args, persisted):
    global LOCATION_DETECT_NEEDED
    LOCATION_DETECT_NEEDED = False
    cfg = merge_config(persisted)
    if args.bind:
        cfg["dashboard_bind"] = args.bind
        cfg["honeypot_bind"] = args.bind
    if args.mode:
        cfg["mode"] = args.mode
    if args.dashboard_bind:
        cfg["dashboard_bind"] = args.dashboard_bind
    if args.ui_port is not None:
        cfg["dashboard_port"] = args.ui_port
    if args.public_host is not None:
        cfg["public_host"] = args.public_host
    if args.https_port is not None:
        cfg["https_port"] = args.https_port
    if args.tls:
        cfg["tls_mode"] = args.tls
    if args.tls_cert is not None:
        cfg["tls_cert"] = args.tls_cert
    if args.tls_key is not None:
        cfg["tls_key"] = args.tls_key
    if args.trusted_proxy:
        cfg["trusted_proxies"] = args.trusted_proxy
    if args.honeypot_bind:
        cfg["honeypot_bind"] = args.honeypot_bind
    if args.honeypot_ports is not None:
        parts = [x.strip() for x in args.honeypot_ports.split(",") if x.strip()]
        if len(parts) != len(SERVICES):
            raise ConfigError(
                "--honeypot-ports needs %d comma-separated ports in this order: %s"
                % (len(SERVICES), ", ".join(SERVICES)))
        cfg["honeypot_ports"] = dict(zip(SERVICES, parts))
    for spec in args.honeypot_port or []:
        service, sep, port = spec.partition("=")
        service = service.strip().lower()
        if not sep or service not in SERVICES:
            raise ConfigError(
                "--honeypot-port expects SERVICE=PORT with SERVICE in %s, got %r"
                % (", ".join(SERVICES), spec))
        cfg["honeypot_ports"][service] = port.strip()
    if args.home:
        try:
            lat, lon = [float(x) for x in args.home.split(",")]
        except ValueError:
            raise ConfigError("--home expects latitude,longitude, got %r" % args.home)
        cfg["home"] = [lat, lon]
    else:
        if args.no_location_detect:
            cfg["detect_location"] = False
        current = cfg.get("home")
        old_default = [52.52, 13.40]
        if (cfg.get("detect_location", True)
                and not args.no_location_detect
                and (current is None or current == old_default)):
            if current is None:
                cfg["home"] = [52.52, 13.40]
            LOCATION_DETECT_NEEDED = True
            # Detect in a background thread so startup does not block.
            worker = threading.Thread(
                target=_detect_location_worker, args=(cfg,), daemon=True)
            worker.start()
            worker.join(timeout=0.1)
    if args.session_hours is not None:
        cfg["session_hours"] = args.session_hours

    auto_port = str(cfg.get("dashboard_port")).strip() in ("0", "")
    if auto_port:
        cfg["dashboard_port"] = find_free_port(cfg["dashboard_bind"])
    return cfg, auto_port


def main(argv=None):
    global CONFIG, CONFIG_PATH, NEEDS_RESTART
    args = parse_args(argv)
    CONFIG_PATH = os.path.abspath(args.config)
    try:
        persisted = load_config_file(CONFIG_PATH)
        if args.set_password:
            return set_password(CONFIG_PATH, persisted, args.auth_user)
        cfg, auto_port = build_config(args, persisted)
        if args.print_caddy:
            sys.stdout.write(caddyfile(cfg))
            return 0
        errors = validate_config(cfg)
        if errors:
            raise ConfigError("\n  ".join(errors))
        if (auto_port or cfg != merge_config(persisted) or not os.path.isfile(CONFIG_PATH)) \
                and not LOCATION_DETECT_NEEDED:
            save_config_file(cfg, CONFIG_PATH)
    except ConfigError as e:
        print("configuration error:\n  %s" % e, file=sys.stderr)
        print("run with --help for the options", file=sys.stderr)
        return 2

    CONFIG = cfg
    NEEDS_RESTART = []

    for service in SERVICES:
        start_listener(CONFIG["honeypot_ports"][service], service, HANDLERS[service])

    try:
        httpd = UIServer((CONFIG["dashboard_bind"], int(CONFIG["dashboard_port"])),
                         UIHandler)
    except OSError as e:
        print("cannot start the dashboard on %s:%s: %s" %
              (CONFIG["dashboard_bind"], CONFIG["dashboard_port"], e), file=sys.stderr)
        print("another program may use that port; change it with --ui-port",
              file=sys.stderr)
        return 2

    if CONFIG["tls_mode"] == "builtin":
        try:
            httpd.socket = tls_context(CONFIG).wrap_socket(httpd.socket,
                                                           server_side=True)
        except (ConfigError, OSError, ssl.SSLError) as e:
            print("cannot start HTTPS: %s" % e, file=sys.stderr)
            httpd.server_close()
            return 2

    print("%s %s" % (APP, VERSION))
    print("  pid:        %d" % os.getpid())
    print("  mode:       %s" % CONFIG["mode"])
    print("  dashboard:  %s" % dashboard_url())
    print("  listening:  %s:%s" % (CONFIG["dashboard_bind"], CONFIG["dashboard_port"]))
    print("  auth:       %s" % ("required (user %s)" % CONFIG["auth_user"]
                                if auth_required() else "off (loopback only)"))
    if CONFIG["tls_mode"] == "builtin":
        print("  tls:        %s" % cert_check(CONFIG)[1])
    elif CONFIG["tls_mode"] == "proxy":
        print("  tls:        terminated by the reverse proxy for %s"
              % CONFIG["public_host"])
    else:
        print("  tls:        off (local mode)")
    print("  honeypots:  bind %s" % CONFIG["honeypot_bind"])
    for info in listener_list():
        if info["state"] == "listening":
            print("    %-7s %-5d listening" % (info["service"], info["port"]))
        else:
            print("    %-7s %-5d FAILED: %s" % (info["service"], info["port"],
                                                info["error"]))
    if any(info["state"] != "listening" for info in listener_list()):
        print("  hint:       a failed port is held by another program, or needs")
        print("              privileges. Close that program, or choose other ports:")
        print("              --honeypot-port ssh=2200 --honeypot-port http=8000 ...")
    print("  config:     %s" % CONFIG_PATH)
    if CONFIG["tls_mode"] == "proxy":
        print("  caddy:      --print-caddy > Caddyfile")
    print("  stop with ctrl+c")
    sys.stdout.flush()
    try:
        httpd.serve_forever()
    except KeyboardInterrupt:
        print("\nstopped")
    finally:
        httpd.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
