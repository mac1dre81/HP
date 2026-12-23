# Sentinel Honeypot SOC - User Manual

Version 2.0. Single Python file: `sentinel_honeypot.py`. Uses only the Python standard library. No `pip install` needed.

## 1. What this app does

Sentinel Honeypot SOC runs six fake services (honeypots) on your machine. Each honeypot listens on a TCP port and records every connection it receives. A web dashboard shows those connections live: source IP, country, service, time, and bytes sent.

Every event on the dashboard comes from a real network connection. There is no simulated traffic. If no one connects, the dashboard stays empty and shows zeros.

The six honeypot services are:

| Service | Default port | What it pretends to be |
|---|---|---|
| ssh | 2222 | SSH server |
| telnet | 2323 | Telnet server |
| ftp | 2121 | FTP server |
| http | 8081 | HTTP server |
| redis | 6379 | Redis server |
| smtp | 2525 | SMTP mail server |

## 2. Requirements

- Python 3.8 or newer (tested on 3.15).
- No third-party packages.
- A modern web browser for the dashboard.
- For remote mode: a public host name and either Caddy or your own TLS certificate.

## 3. Quick start (local mode)

Local mode binds to `127.0.0.1` only. No password is needed. No HTTPS is used.

```bash
python sentinel_honeypot.py
```

Then open `http://127.0.0.1:8080` in your browser.

You will see the startup banner in the terminal:

```
Sentinel Honeypot SOC 2.0
  pid:        1234
  mode:       local
  dashboard:  http://127.0.0.1:8080
  listening:  127.0.0.1:8080
  auth:       off (loopback only)
  tls:        off (local mode)
  honeypots:  bind 127.0.0.1
    ssh     2222  listening
    ...
  config:     C:\Dev\HP\sentinel_config.json
  stop with ctrl+c
```

Test a honeypot connection yourself:

```bash
python -c "import socket; s=socket.create_connection(('127.0.0.1',2121)); print(s.recv(200)); s.close()"
```

The FTP banner `220 sentinel FTP server ready` appears, and the dashboard records one event.

Stop the app with `Ctrl+C`.

## 4. Command line options

Run `python sentinel_honeypot.py --help` to see them. Full list:

### Deployment

| Flag | Meaning |
|---|---|
| `--mode local\|remote` | Deployment mode. Default: `local`. |
| `--bind ADDRESS` | Shorthand: sets both dashboard and honeypot bind addresses. |
| `--dashboard-bind ADDRESS` (alias `--ui-bind`) | Dashboard listening address. |
| `--ui-port N` (alias `--dashboard-port`) | Internal dashboard port. `0` picks one free port in 49152-65535 and saves it. Default: 8080. |
| `--public-host NAME` | Public host name. Required in remote mode. |
| `--https-port N` | External HTTPS port. Default: 443. |
| `--tls none\|builtin\|proxy` | TLS mode. Default: `none`. |
| `--tls-cert FILE` | TLS certificate chain (PEM). Required for builtin TLS. |
| `--tls-key FILE` | TLS private key (PEM). Required for builtin TLS. |
| `--trusted-proxy ADDRESS` | Trusted reverse proxy address or network. Repeatable. |

### Honeypots

| Flag | Meaning |
|---|---|
| `--honeypot-bind ADDRESS` | Honeypot listener bind address. |
| `--honeypot-ports P1,...,P6` | Six ports in this order: ssh, telnet, ftp, http, redis, smtp. |
| `--honeypot-port SERVICE=PORT` | Port for one service. Repeatable. Example: `--honeypot-port ssh=2200`. |

### Other

| Flag | Meaning |
|---|---|
| `--home LAT,LON` | Home sensor coordinates on the map. Example: `--home 40.7,-74.0`. |
| `--session-hours N` | Session lifetime in hours. Range 1-168. Default: 8. |
| `--auth-user NAME` | Dashboard user name. Default: `admin`. |
| `--set-password` | Prompt for a dashboard password and save it. Reads stdin if not a terminal. |
| `--config FILE` | Config file path. Default: `sentinel_config.json` next to the script. |
| `--print-caddy` | Print a Caddyfile for the current settings and exit. |

### Examples

Local with custom ports:

```bash
python sentinel_honeypot.py --honeypot-ports 2200,2300,2100,8000,6300,2500 --ui-port 8090
```

One port at a time:

```bash
python sentinel_honeypot.py --honeypot-port ssh=2200 --honeypot-port http=8000
```

Remote behind Caddy:

```bash
python sentinel_honeypot.py --mode remote --tls proxy --public-host honeypot.example.com
```

Built-in TLS:

```bash
python sentinel_honeypot.py --mode remote --tls builtin --public-host honeypot.example.com \
  --tls-cert /etc/ssl/sentinel.crt --tls-key /etc/ssl/sentinel.key
```

Set a password:

```bash
python sentinel_honeypot.py --set-password
```

Print a Caddyfile:

```bash
python sentinel_honeypot.py --print-caddy > Caddyfile
```

## 5. Configuration file and precedence

Settings are stored in `sentinel_config.json` next to the script. You can change the path with `--config`.

Precedence, highest to lowest:

1. Command line flags.
2. Values in the config file.
3. Built-in defaults.

The app writes the config file on startup when something changed, or when the file does not exist. The file contains the password hash (`auth_hash`) when a password is set. Do not commit it. A `.gitignore` is recommended:

```
sentinel_config.json
```

## 6. Default values

| Key | Default |
|---|---|
| mode | `local` |
| dashboard_bind | `127.0.0.1` |
| dashboard_port | `8080` |
| public_host | (empty) |
| https_port | `443` |
| tls_mode | `none` |
| tls_cert | (empty) |
| tls_key | (empty) |
| trusted_proxies | `["127.0.0.1", "::1"]` |
| honeypot_bind | `127.0.0.1` |
| honeypot_ports | ssh 2222, telnet 2323, ftp 2121, http 8081, redis 6379, smtp 2525 |
| home | `[52.52, 13.40]` |
| auth_user | `admin` |
| auth_hash | (empty, no password) |
| session_hours | `8` |

## 7. Honeypot ports

Ports must be between 1024 and 65535. No two services may share a port. The dashboard port may not equal a honeypot port.

The app needs no root or administrator rights for the default ports because they are all above 1024.

Validation errors you may see:

- `honeypot ports: ssh and telnet both use port 2222`
- `honeypot port for ssh: 80 is outside 1024-65535`
- `dashboard port 2222 is also used by the ssh honeypot`

If a port is already in use by another program, that listener shows `FAILED` and a hint is printed. Close the other program or choose different ports.

## 8. Local mode vs remote mode

### Local mode (default)

- Binds to `127.0.0.1` only.
- Plain HTTP. No HTTPS.
- No password by default. You can still set one with `--set-password`; then login is required even on loopback.
- Good for testing and single-machine use.

### Remote mode

- Serves over HTTPS only. Plain remote HTTP is never allowed.
- A dashboard password is required.
- Bind address must be loopback when using a reverse proxy (Caddy). Caddy publishes the public HTTPS port.
- Trusted proxies must be configured when using a reverse proxy, so client IPs are read correctly.

Validation errors you may see:

- `local mode: dashboard_bind must be 127.0.0.1`
- `remote mode: tls_mode must be 'builtin' or 'proxy'`
- `remote mode: a dashboard password is required (run --set-password)`
- `proxy mode: trusted_proxies must contain the reverse proxy address`

## 9. Dashboard features

Open the dashboard URL in your browser. The page polls the server and updates live.

Top bar:

- **Settings** button: opens the Settings modal.
- **Sign out** button: shown only when signed in.
- **Pause** button: pauses the live view.
- **Refresh** button: refreshes now.
- **Range** selector: `1h` or `24h` chart window.
- **Export** button: downloads all events as CSV.
- **Clear** button: deletes all logged events.

Main view:

- **Map**: shows the world map with the home sensor and attack source markers. Map controls: zoom in, zoom out, reset view.
- **Cards**: totals for the current period (attacks in last minute, hour, day, unique IPs, unique countries).
- **Charts**: attacks over time, top ports, top countries.
- **Country filter chip**: appears when a country is selected; clear it with the `x` button.
- **Events table**: sortable columns, search box, service filter, reset filters button. Click a row to open the Attack Detail modal.

Empty state is honest: zeros and "No data yet." when nothing has connected.

## 10. Attack Detail modal

Click any row in the events table. The modal shows the full record for that event: time, IP, country, service, port, bytes, and detail.

## 11. Settings modal

Open it with the **Settings** button. All fields reflect the real running configuration. Save with **Save**. Close with **Close** or the `x`.

Groups:

### Dashboard networking

- Deployment mode: `local` or `remote`.
- Dashboard bind: listening address.
- Internal dashboard port: the port the app listens on.
- Public host name: public host for remote mode.
- External HTTPS port: the public HTTPS port (default 443).

### HTTPS

- TLS mode: `none`, `reverse proxy (Caddy)`, or `built-in TLS`.
- Certificate file: path to PEM certificate chain.
- Private key file: path to PEM private key.
- Certificate info: shows validity and days left. For `none` it shows "not used (local HTTP)". For proxy it shows "served by the reverse proxy".

### Remote access security

- Admin user: dashboard user name.
- New password: leave empty to keep the current password. Minimum 12 characters.
- Session hours: session lifetime, 1-168.
- Trusted proxies: comma-separated list of trusted proxy addresses or networks.

### Honeypot listeners

- Listener bind: honeypot bind address.
- One port field per service (ssh, telnet, ftp, http, redis, smtp).
- Listener info: shows current state (listening or failed).

### Caddyfile

A collapsible section shows a ready-to-use Caddyfile for reverse-proxy mode.

Saving:

- Values are validated before saving. Errors appear in the modal.
- Changes to network/listener settings take effect after a restart. The modal shows a restart-required banner listing the changed keys.
- The app never restarts by itself. Restart it manually.
- The config file is saved immediately.

Restart-required keys: mode, dashboard_bind, dashboard_port, public_host, https_port, tls_mode, tls_cert, tls_key, honeypot_bind, honeypot_ports.

## 12. Authentication

Authentication is off by default in local mode. It turns on when a password is set.

- Set a password: `python sentinel_honeypot.py --set-password`. Minimum 12 characters. Reads from stdin if not a terminal, so you can pipe it: `echo 'my long password' | python sentinel_honeypot.py --set-password`.
- Passwords are stored as scrypt hashes (n=16384, r=8, p=1). The hash is in `sentinel_config.json`.
- Login page at `/login`. After login, a session cookie is set.
- Rate limiting: 5 failed attempts from one IP locks login for 15 minutes.
- Sessions expire after `session_hours` (default 8).
- Logout: `Sign out` button or `/logout`. Clears the session.
- Cookies: HttpOnly, SameSite=Strict, Secure when HTTPS.

Security headers on every response: `X-Content-Type-Options`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, Content-Security-Policy, and HSTS when HTTPS.

CSRF: settings POSTs require an `X-CSRF-Token` header matching the session, plus an Origin check.

## 13. TLS and Caddy

### Option A: Caddy (recommended)

Caddy handles HTTPS, certificates, and renewal. The app runs plain HTTP on loopback behind Caddy.

1. Set a password: `python sentinel_honeypot.py --set-password`.
2. Start the app in remote proxy mode:
   ```bash
   python sentinel_honeypot.py --mode remote --tls proxy --public-host honeypot.example.com
   ```
3. Generate the Caddyfile:
   ```bash
   python sentinel_honeypot.py --print-caddy > Caddyfile
   ```
4. Run Caddy: `caddy run --config Caddyfile`.
5. Configure trusted proxies to include Caddy's address (127.0.0.1 by default).

The generated Caddyfile sets up the site, reverse proxy to `127.0.0.1:8080`, gzip/zstd encoding, HSTS and nosniff headers.

### Option B: built-in TLS

Use your own certificate and key files:

```bash
python sentinel_honeypot.py --mode remote --tls builtin --public-host honeypot.example.com \
  --tls-cert /path/to/cert.pem --tls-key /path/to/key.pem
```

The app reads the certificate expiry and shows it in Settings. It does not renew certificates. Use Caddy for automatic renewal.

## 14. Client IP handling

- By default the peer address is used as the client IP.
- When the peer is a trusted proxy (in `trusted_proxies`), the app reads `X-Forwarded-For` and uses the last untrusted hop.
- Untrusted peers cannot spoof their IP via the header; the header is ignored for them.

## 15. Exports

- **Export** button downloads all stored events as CSV.
- API: `GET /api/export?fmt=csv` or `GET /api/export?fmt=json`.
- **Clear** button deletes all logged events (POST `/api/clear`, CSRF protected).

The store keeps up to 5000 events in memory. Older events are dropped.

## 16. API endpoints

| Method | Path | Purpose |
|---|---|---|
| GET | `/` | Dashboard HTML |
| GET | `/login` | Login page |
| POST | `/login` | Submit login |
| GET/POST | `/logout` | End session |
| GET | `/api/events?after=N` | Events newer than id N |
| GET | `/api/stats?range=3600\|86400` | Aggregated stats |
| GET | `/api/status` | App status and listener states |
| GET | `/api/settings` | Settings view (JSON) |
| POST | `/api/settings` | Save settings |
| GET | `/api/session` | Current CSRF token and user |
| GET | `/api/export?fmt=csv\|json` | Download events |
| POST | `/api/clear` | Delete all events |

## 17. Map and geography

- Source country is looked up from the IP via ipinfo.io. Failures show `??`.
- Loopback and private IPs show as `Local` or `Private`, not on the world map.
- Home sensor coordinates default to Berlin (52.52, 13.40). Change with `--home` or in Settings.
- The map shows only the home node for loopback traffic. That is authentic, not missing data.

## 18. Troubleshooting

### "Only one usage of each socket address" on startup

Another process holds the port. Find and stop it, or use different ports:

```bash
python sentinel_honeypot.py --honeypot-ports 2200,2300,2100,8000,6300,2500 --ui-port 8090
```

On Windows, two stale Python processes may hold the default ports. Stop them in an administrator PowerShell:

```powershell
Stop-Process -Id <PID1>,<PID2> -Force
```

### "cannot start the dashboard on ..."

The dashboard port is in use. Change it with `--ui-port`.

### "remote mode: a dashboard password is required"

Run `python sentinel_honeypot.py --set-password` first.

### "builtin TLS: certificate expired on ..."

Renew the certificate or switch to Caddy.

### Settings save returns 400

Read the `errors` array in the response. Common causes: invalid port, duplicate port, empty bind, bad TLS file path.

### No events appear

That is expected if nothing connected. Connect to a honeypot port to generate an event. There is no simulated traffic.

### Map shows only the home node

Loopback traffic is local. Real remote attackers appear as country markers.

## 19. Files

| File | Purpose |
|---|---|
| `sentinel_honeypot.py` | The whole app. |
| `sentinel_config.json` | Persisted settings and password hash. Do not commit. |
| `MANUAL.md` | This manual. |

## 20. Notes and limits

- No ACME client. Caddy renews certificates; built-in TLS only reports expiry.
- Network and listener changes need a restart. The app never restarts itself.
- The dashboard polls the server. There is no WebSocket.
- Geolocation uses ipinfo.io. Failures stay `??`.
- The store holds up to 5000 events in memory.
- Standard library only. No new dependencies.
