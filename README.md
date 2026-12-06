# Sentinel console (prototype)

A collaboration between Marco Mata ([@marcopoveiro](https://github.com/marcopoveiro)) and
Leif Davisson ([@leifdavisson](https://github.com/leifdavisson)), author of the
[cipher-sentinel](https://github.com/leifdavisson/cipher-sentinel) scanner.

A small web console for the cipher-sentinel scanner, for internal testing. Type addresses, watch the scan run, read the
result as status lights, and look up what each finding means and what to replace.

It is a separate add-on. It starts the unmodified `sentinel` binary and reads
its JSON report, so nothing in the scanner changes and the two can be updated
independently.

## Run it with Docker

Needs Docker or Podman. Nothing else is installed on the machine.

```sh
docker compose up --build
```

Then open <http://127.0.0.1:8088>. The first build compiles the scanner from
source and takes a few minutes. Later starts take seconds. Stop it with
Ctrl+C or `docker compose down`.

- **Scanner version.** The image builds a pinned commit of the scanner. To
  build another one: `docker compose build --build-arg SENTINEL_REF=<commit or tag>`.
- **Names only this machine knows.** Entries from the host's `/etc/hosts` are
  not visible in the container. List them under `extra_hosts` in
  `compose.yaml`, or scan by IP address.
- **Another port.** Change the left-hand port in `compose.yaml` and set
  `CONSOLE_ALLOWED_HOSTS` to match, for example `127.0.0.1:9000,localhost:9000`.

## Run it without Docker

Needs Python 3.9 or newer and a `sentinel` binary. No Python packages.

```sh
SENTINEL_BIN=/path/to/sentinel \
SENTINEL_RULES_DIR=/path/to/cipher-sentinel/crates/sentinel-rules/data \
python3 console.py
```

## How it stays safe

- The page takes addresses, not commands. Each one is checked against a strict
  pattern and passed to the scanner as a separate argument, never through a shell.
- The scanner's own limits still apply: its connection budget per address, its
  rate limit, and its refusal to scan loopback and link-local addresses.
- One scan at a time, at most 16 entries per scan.
- Text that comes back from a scanned server is treated as hostile. Control
  characters and terminal escape codes are removed, and the page writes it as
  text only. A strict Content-Security-Policy forbids inline scripts.
- Requests must carry a token that only the page has, must come from the
  console's own address, and must use one of the allowed host names. This stops
  another web site open in the same browser from starting scans.
- In Docker it runs as an unprivileged user on a read-only file system with all
  capabilities dropped, and the port is published on 127.0.0.1 only.

## Before you open it to others

The console has no login. Anyone who can open the page can make this machine
scan any address it can reach. Keep it on 127.0.0.1. If a team needs to share
it, put it behind a reverse proxy that adds login and TLS, and set
`CONSOLE_ALLOWED_HOSTS` to the name people will use.

## Limits

- Network scans only. The scanner's local file scan (`--local`) is not exposed.
- It shows what the scanner reports, including the known mistakes of the
  pinned scanner version. The help text notes one of them (self-signed
  certificates with a short key); fixes for it and others are proposed in
  cipher-sentinel pull requests #12 to #21.
- "Could not check" is shown as an empty light, never as green. The pinned
  scanner version prints "no findings" in that case (fixed in
  cipher-sentinel #16).
- Prototype. Checked by hand and with a smoke test against a lab of test
  servers; it has no automated test suite yet and has not been tried on phone
  screens.
- Not yet licensed. The licence will be agreed with Leif; cipher-sentinel
  itself is AGPL-3.0-only.

## Why a separate repository

cipher-sentinel promises a single CLI binary with no web servers or daemons,
and it removed its container files on purpose. The console is kept apart so the
scanner stays that way: this repository only builds and drives it.

## Files

| File | What it is |
| --- | --- |
| `console.py` | The server: starts scans, streams output, serves the page |
| `web/` | The page: `index.html`, `app.css`, `app.js`, no dependencies |
| `help.json` | Plain-language explanation of every finding |
| `Dockerfile`, `compose.yaml` | Build and run |
