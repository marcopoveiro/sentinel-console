# Sentinel console

**A web console for the [cipher-sentinel](https://github.com/leifdavisson/cipher-sentinel) scanner:
type addresses, watch the scan run live, and read the result as traffic lights with
plain-language advice on what to fix.**

A collaboration between Marco Mata ([@marcopoveiro](https://github.com/marcopoveiro)) and
Leif Davisson ([@leifdavisson](https://github.com/leifdavisson)), author of cipher-sentinel.

> **Status: prototype for internal testing.** The console has no login. Keep it on
> `127.0.0.1` (the default). See [Before you open it to others](#before-you-open-it-to-others).

![Sentinel console: addresses on the left, the live scan session on the right, results with status lights below](screenshots/console-scan.jpg)

---

## Contents

- [What it does](#what-it-does)
- [Quick start](#quick-start)
- [A tour](#a-tour)
- [How it works](#how-it-works)
- [How it stays safe](#how-it-stays-safe)
- [Configuration](#configuration)
- [Before you open it to others](#before-you-open-it-to-others)
- [Limits](#limits)
- [Why a separate repository](#why-a-separate-repository)
- [Files](#files)
- [Licence](#licence)

## What it does

cipher-sentinel checks servers and devices for weak or outdated cryptography (TLS, SSH,
certificates, keys) and for readiness for post-quantum cryptography. It is a command-line
tool. This console puts a simple page in front of it:

| | |
| --- | --- |
| **One box for addresses** | One address per line: a name or IP, with a port if it is not 443, or `ssh://` for SSH. |
| **Live session** | The scanner's progress streams in as it runs, then a readable summary per address. |
| **Traffic lights** | Every finding becomes a coloured light, from *dangerous* to *nothing found*. |
| **Help for every finding** | What it means, why it matters and what to do, in plain words. |
| **Nothing to install but Docker** | One command builds the scanner from source and starts the console. |

## Quick start

### With Docker (recommended)

Needs Docker or Podman. Nothing else is installed on the machine.

```sh
git clone https://github.com/marcopoveiro/sentinel-console.git
cd sentinel-console
docker compose up --build
```

Open <http://127.0.0.1:8088>. The first build compiles the scanner from source and takes a
few minutes; later starts take seconds. Stop it with `Ctrl+C` or `docker compose down`.

- **Scanner version.** The image builds a pinned commit of cipher-sentinel. To build another
  one: `docker compose build --build-arg SENTINEL_REF=<commit or tag>`.
- **Names only this machine knows.** Entries from the host's `/etc/hosts` are not visible
  in the container. List them under `extra_hosts` in `compose.yaml`, or scan by IP address.
- **Another port.** Change the left-hand port in `compose.yaml` and set
  `CONSOLE_ALLOWED_HOSTS` to match, for example `127.0.0.1:9000,localhost:9000`.

### Without Docker

Needs Python 3.9 or newer and a `sentinel` binary. No Python packages.

```sh
SENTINEL_BIN=/path/to/sentinel \
SENTINEL_RULES_DIR=/path/to/cipher-sentinel/crates/sentinel-rules/data \
python3 console.py
```

## A tour

### 1. Enter addresses and pick a depth

<img src="screenshots/address-box.jpg" alt="Address box, depth choice and the private-address switch" width="232" align="right">

Type one address per line, up to 16 per scan:

```text
mail.example.com
vpn.example.com:8443
ssh://10.0.0.5
```

Choose how thorough the scan is:

| Depth | Connections per address | Checks |
| --- | --- | --- |
| **fast** | 1 | The basics: protocol, cipher, key exchange, certificate. |
| **audit** | up to 3 | Also old RSA key exchange. |
| **extensive** | up to 12 | Also old protocols and weak ciphers. |

Private addresses (`10.x`, `172.16`–`31.x`, `192.168.x`) are refused unless you tick
**Allow private addresses**.

<br clear="right">

### 2. Watch it run

The session pane shows the scanner's progress as it happens, then a short summary per
address: protocol and cipher, key exchange and whether it is post-quantum, certificate key
and expiry, SSH host keys, and every finding with its severity.

![Live session: per-address summaries with TLS version, key exchange, certificate and findings](screenshots/live-session.jpg)

### 3. Read the lights

Each address gets one light per finding, so you can see at a glance which systems need work.

![Results: one row per address with coloured lights and a one-line summary](screenshots/results-lights.jpg)

| Light | Meaning | What to do |
| --- | --- | --- |
| 🟣 **Dangerous** | This protection can be broken today. | Fix now. |
| 🔴 **Weak** | Known attacks, or the item has stopped being valid. | Replace soon. |
| 🟡 **Ageing** | Works today but will not last. | Plan to replace. |
| 🔵 **Could be better** | Fine, but there is a better option. | Improve at the next renewal or update. |
| ⚪ **Note** | Worth knowing. | Nothing to do. |
| 🟢 **Nothing found** | The address was checked and no problem was found. | — |
| ◌ **Could not check** | No result: unreachable, refused, blocked. | Read the reason and try again. **This is never shown as green.** |

### 4. Click a light for the advice

<img src="screenshots/finding-detail.jpg" alt="Finding detail: what it means, why it matters, what to do" width="290" align="right">

Every finding opens a card in plain language:

- **What it means**: the problem, without jargon.
- **Why it matters**: what an attacker could do.
- **What to do**: the concrete change, for example which cipher suites to remove.
- **Details from the scanner**: the scanner's own summary, its remediation steps and the
  standards it cites.

<br clear="right">

### 5. The Help tab

A glossary for people who do not work with cryptography every day, and every finding the
scanner can report, searchable.

![Help tab: the lights legend, a glossary, and every finding explained](screenshots/help-legend.jpg)

## How it works

```mermaid
flowchart LR
    B["Browser<br/>(page, no frameworks)"] -- "addresses + depth<br/>(token, same origin)" --> C["console.py<br/>(Python stdlib only)"]
    C -- "argv only, no shell<br/>sentinel scan -t … -f json" --> S["cipher-sentinel<br/>(unmodified binary)"]
    S -- "TLS / SSH probes<br/>(its own budgets and IP rules)" --> T[("Servers and<br/>devices")]
    S -- "progress (stderr)<br/>JSON report (stdout)" --> C
    C -- "live events, cleaned text" --> B
    H["help.json<br/>plain-language advice"] --> B
```

The console is a thin layer. It starts the **unmodified** `sentinel` binary, streams its
progress, reads its JSON report, and turns findings into lights using `help.json`. Nothing
in the scanner changes, so the two can be updated independently.

## How it stays safe

- **Addresses, not commands.** Each entry is checked against a strict pattern and passed to
  the scanner as a separate argument, never through a shell.
- **The scanner's own limits still apply:** its connection budget per address, its rate
  limit, and its refusal to scan loopback, link-local and cloud metadata addresses.
- **Small and serial.** One scan at a time, at most 16 addresses per scan.
- **Server text is treated as hostile.** Control characters and terminal escape codes are
  removed, and the page writes text only. A strict Content-Security-Policy forbids inline
  scripts.
- **No drive-by scans.** Requests must carry a token only the page has, come from the
  console's own origin, and use an allowed host name, so another site open in the same
  browser cannot start scans.
- **Locked-down container.** Unprivileged user, read-only file system, all capabilities
  dropped, port published on `127.0.0.1` only.

## Configuration

| Variable | Default | Purpose |
| --- | --- | --- |
| `CONSOLE_BIND` | `127.0.0.1` | Address the console listens on. |
| `CONSOLE_PORT` | `8088` | Port the console listens on. |
| `CONSOLE_ALLOWED_HOSTS` | `127.0.0.1:<port>,localhost:<port>,[::1]:<port>` | Host names the page may be opened with. |
| `SENTINEL_BIN` | `sentinel` | Path to the scanner binary. |
| `SENTINEL_RULES_DIR` | `/opt/sentinel/rules` | Scanner rule data, used for the help text. |

## Before you open it to others

The console has **no login**. Anyone who can open the page can make this machine scan any
address it can reach. Keep it on `127.0.0.1`. If a team needs to share it, put it behind a
reverse proxy that adds login and TLS, and set `CONSOLE_ALLOWED_HOSTS` to the name people
will use.

## Limits

- **Network scans only.** The scanner's local file scan (`--local`) is not exposed.
- **It shows what the pinned scanner version reports, mistakes included.** The help text
  notes one (self-signed certificates with a short key). Fixes for it and others are
  proposed in cipher-sentinel pull requests
  [#12](https://github.com/leifdavisson/cipher-sentinel/pull/12) to
  [#21](https://github.com/leifdavisson/cipher-sentinel/pull/21); the pin moves forward once
  they are merged.
- **"Could not check" is an empty light, never green.** The pinned scanner version prints
  "no findings" in that case (fixed in
  [#16](https://github.com/leifdavisson/cipher-sentinel/pull/16)).
- **Prototype.** Checked by hand and with a smoke test against a lab of test servers. No
  automated test suite yet, and not tried on phone screens.
- **Licence.** GNU AGPL-3.0-only, the same as cipher-sentinel. See [Licence](#licence).

## Why a separate repository

cipher-sentinel promises a single CLI binary with no web servers or daemons, and removed its
container files on purpose. The console is kept apart so the scanner stays that way: this
repository only builds and drives it.

## Files

| File | What it is |
| --- | --- |
| `console.py` | The server: starts scans, streams output, serves the page |
| `web/` | The page: `index.html`, `app.css`, `app.js`, no dependencies |
| `help.json` | Plain-language explanation of every finding |
| `Dockerfile`, `compose.yaml` | Build and run |
| `screenshots/` | The images in this README (taken against a test lab) |
| `LICENSE` | GNU Affero General Public License v3 |

## Licence

Sentinel console is free and open-source software, licensed under the
**GNU Affero General Public License v3.0 only** (`AGPL-3.0-only`), the same licence as
cipher-sentinel. See [`LICENSE`](LICENSE).

You may use, study, change and share it. If you change it and let others use it over a
network, you must offer them the source code of your changed version under the same licence.

Contributions are welcome. By sending a pull request you agree that your contribution is
licensed under `AGPL-3.0-only`.
