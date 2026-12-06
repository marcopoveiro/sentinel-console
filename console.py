#!/usr/bin/env python3
# Copyright (C) 2026 Marco Mata and Sentinel console contributors
# SPDX-License-Identifier: AGPL-3.0-only
"""Sentinel console (prototype).

A small web console around the `sentinel` scanner: type addresses, watch the
scan run, read the result as status lights, and look up what each finding
means and what to replace.

Design rules:
  * Standard library only. Nothing to install, nothing fetched at run time.
  * The scanner is started with an argument list, never through a shell.
  * The page takes addresses, not commands.
  * Everything that comes back from a scanned server is treated as hostile
    text: control characters are removed here, and the page only ever writes
    it as text.
  * One scan at a time, so the scanner's own rate limit stays meaningful.
"""
from __future__ import annotations

import json
import os
import re
import secrets
import shlex
import signal
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent
WEB_DIR = HERE / "web"

BIND = os.environ.get("CONSOLE_BIND", "127.0.0.1")
PORT = int(os.environ.get("CONSOLE_PORT", "8088"))
SENTINEL_BIN = os.environ.get("SENTINEL_BIN", "sentinel")
RULES_DIR = Path(os.environ.get("SENTINEL_RULES_DIR", "/opt/sentinel/rules"))
ALLOWED_HOSTS = frozenset(
    h.strip().lower()
    for h in os.environ.get(
        "CONSOLE_ALLOWED_HOSTS", f"127.0.0.1:{PORT},localhost:{PORT},[::1]:{PORT}"
    ).split(",")
    if h.strip()
)

MODES = ("fast", "audit", "extensive")
SEVERITIES = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO")
MAX_TARGETS = 16
MAX_BODY_BYTES = 16 * 1024
MAX_REPORT_BYTES = 32 * 1024 * 1024
MAX_PROGRESS_LINES = 2000
SCAN_TIMEOUT_S = 15 * 60
KEEP_SCANS = 8

# host, host:port, IPv4/IPv6 CIDR with optional port, optional ssh:// prefix.
# The first character can never be "-", so a target cannot be read as an option.
TARGET_RE = re.compile(r"^(?:ssh://)?[A-Za-z0-9\[][A-Za-z0-9._:\[\]/-]{0,252}$")

TOKEN = secrets.token_urlsafe(32)

SECURITY_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
        "img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
    ),
    "X-Content-Type-Options": "nosniff",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
    "Cross-Origin-Resource-Policy": "same-origin",
}

STATIC_FILES = {
    "/app.css": ("app.css", "text/css; charset=utf-8"),
    "/app.js": ("app.js", "text/javascript; charset=utf-8"),
}

# --------------------------------------------------------------------------
# Text from scanned servers is untrusted
# --------------------------------------------------------------------------

_ESCAPES = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)?|\x1b[@-_]")
_UNSAFE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f‎‏‪-‮⁦-⁩]")


def clean(value, limit: int = 4000) -> str:
    """Remove terminal escape sequences, control and text-direction characters."""
    text = _ESCAPES.sub("", str(value))
    text = _UNSAFE.sub("�", text)
    return text[:limit]


def deep_clean(obj):
    if isinstance(obj, str):
        return clean(obj)
    if isinstance(obj, list):
        return [deep_clean(x) for x in obj]
    if isinstance(obj, dict):
        return {clean(k, 200): deep_clean(v) for k, v in obj.items()}
    return obj


# --------------------------------------------------------------------------
# Scans
# --------------------------------------------------------------------------


class Scan:
    def __init__(self, targets: list[str], mode: str, allow_private: bool):
        self.id = secrets.token_urlsafe(16)
        self.targets = targets
        self.mode = mode
        self.argv = [SENTINEL_BIN, "scan"]
        for target in targets:
            self.argv += ["-t", target]
        self.argv += ["-m", mode, "-f", "json"]
        if allow_private:
            self.argv.append("--allow-private")
        self.events: list[tuple[str, dict]] = []
        self.cond = threading.Condition()
        self.finished = False

    def emit(self, kind: str, data: dict) -> None:
        with self.cond:
            self.events.append((kind, data))
            self.cond.notify_all()

    def line(self, kind: str, text: str) -> None:
        self.emit("line", {"k": kind, "t": clean(text, 600)})

    def finish(self, exit_code, seconds: float) -> None:
        with self.cond:
            self.events.append(("done", {"exit_code": exit_code, "seconds": round(seconds, 1)}))
            self.finished = True
            self.cond.notify_all()


SCANS: dict[str, Scan] = {}
SCANS_LOCK = threading.Lock()
RUNNING: Scan | None = None
LAST_ID: str | None = None

SCAN_ENV = {"PATH": os.environ.get("PATH", "/usr/local/bin:/usr/bin:/bin"), "LANG": "C.UTF-8"}


def start_scan(targets: list[str], mode: str, allow_private: bool) -> Scan | None:
    """Start a scan unless one is running. Returns None when busy."""
    global RUNNING, LAST_ID
    with SCANS_LOCK:
        if RUNNING is not None and not RUNNING.finished:
            return None
        scan = Scan(targets, mode, allow_private)
        SCANS[scan.id] = scan
        while len(SCANS) > KEEP_SCANS:
            SCANS.pop(next(iter(SCANS)))
        RUNNING = scan
        LAST_ID = scan.id
    threading.Thread(target=run_scan, args=(scan,), daemon=True).start()
    return scan


def run_scan(scan: Scan) -> None:
    started = time.monotonic()
    scan.line("cmd", "$ " + shlex.join(["sentinel"] + scan.argv[1:]))
    try:
        proc = subprocess.Popen(
            scan.argv,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=SCAN_ENV,
            close_fds=True,
        )
    except OSError as exc:
        scan.line("fail", f"The scanner could not be started: {exc.strerror or exc}")
        scan.finish(None, 0.0)
        return

    report_bytes = bytearray()
    too_big = threading.Event()
    timed_out = threading.Event()

    def read_report() -> None:
        while True:
            chunk = proc.stdout.read(65536)
            if not chunk:
                return
            if len(report_bytes) + len(chunk) > MAX_REPORT_BYTES:
                too_big.set()
                proc.kill()
                return
            report_bytes.extend(chunk)

    def on_timeout() -> None:
        timed_out.set()
        proc.kill()

    reader = threading.Thread(target=read_report, daemon=True)
    reader.start()
    watchdog = threading.Timer(SCAN_TIMEOUT_S, on_timeout)
    watchdog.daemon = True
    watchdog.start()

    shown = 0
    for raw in proc.stderr:  # the scanner's own progress lines, live
        shown += 1
        if shown <= MAX_PROGRESS_LINES:
            scan.line("err", raw.decode("utf-8", "replace").rstrip("\r\n"))
    exit_code = proc.wait()
    reader.join(timeout=10)
    watchdog.cancel()
    seconds = time.monotonic() - started

    if timed_out.is_set():
        scan.line("fail", f"Stopped: the scan ran longer than {SCAN_TIMEOUT_S // 60} minutes.")
    elif too_big.is_set():
        scan.line("fail", "Stopped: the report grew too large. Scan fewer addresses at once.")
    else:
        try:
            report = json.loads(report_bytes.decode("utf-8", "replace"))
            if not isinstance(report, dict):
                raise ValueError("not an object")
        except ValueError:
            scan.line("fail", f"The scanner returned no readable report (exit code {exit_code}).")
        else:
            targets = shape(deep_clean(report))
            for line_kind, text in digest(targets):
                scan.line(line_kind, text)
            scan.emit(
                "result",
                {"mode": scan.mode, "scanned_at": clean(report.get("scanned_at", ""), 40), "targets": targets},
            )
    scan.line("sys", f"finished in {seconds:.1f} s, exit code {exit_code}")
    scan.finish(exit_code, seconds)


def _first_probe(probes: list[dict]) -> dict | None:
    for probe in probes:
        if isinstance(probe, dict) and probe.get("negotiated_version"):
            return probe
    return None


def shape(report: dict) -> list[dict]:
    """Reduce the scanner's JSON report to what the page shows, per address."""
    by_location: dict[str, list[dict]] = {}
    for finding in report.get("findings") or []:
        if isinstance(finding, dict):
            by_location.setdefault(str(finding.get("location", "")), []).append(finding)

    rows = []
    for outcome in report.get("target_outcomes") or []:
        if not isinstance(outcome, dict):
            continue
        name = str(outcome.get("target", ""))
        error = outcome.get("skipped_or_error")
        probes = outcome.get("tls_probes") or []
        ssh = outcome.get("ssh_probe")
        facts: list[str] = []

        probe = _first_probe(probes)
        if probe:
            cipher = (probe.get("cipher") or {}).get("iana_name")
            facts.append(" ".join(x for x in (probe.get("negotiated_version"), cipher) if x))
            group = probe.get("negotiated_group")
            pq = "yes" if probe.get("is_pqc_hybrid_kex") else "no"
            facts.append(f"key exchange {group or 'not reported'}, post-quantum: {pq}")
            certs = probe.get("certificates") or []
            if certs and isinstance(certs[0], dict):
                cert = certs[0]
                bits = cert.get("key_size_bits")
                algo = cert.get("algorithm") or "unknown"
                expires = str(cert.get("not_after_rfc3339") or "")[:10]
                text = f"certificate {algo}" + (f" {bits} bits" if bits else "")
                if expires:
                    text += f", valid until {expires}"
                facts.append(text)
            elif probe.get("cert_status") and probe.get("cert_status") != "Complete":
                facts.append("certificate not retrieved by the scanner")
        if isinstance(ssh, dict):
            if ssh.get("server_banner"):
                facts.append(str(ssh["server_banner"]))
            pq = "yes" if ssh.get("supports_mlkem768x25519") else "no"
            facts.append(f"post-quantum key exchange (ML-KEM): {pq}")
            host_keys = ssh.get("host_key_algorithms") or []
            if host_keys:
                facts.append("host keys: " + ", ".join(str(x) for x in host_keys[:6]))

        checked = bool(probe) or isinstance(ssh, dict)
        findings = sorted(
            (present(f) for f in by_location.pop(name, [])),
            key=lambda f: SEVERITIES.index(f["severity"]) if f["severity"] in SEVERITIES else len(SEVERITIES),
        )
        rows.append(
            {
                "target": name,
                "ip": outcome.get("resolved_ip"),
                "used": outcome.get("connections_used"),
                "budget": outcome.get("max_connection_budget"),
                "state": "checked" if checked else "unchecked",
                "error": error,
                "facts": facts,
                "findings": findings,
            }
        )

    # Findings the scanner filed under a location that is not one of the addresses.
    for location, items in by_location.items():
        rows.append(
            {
                "target": location,
                "ip": None,
                "used": None,
                "budget": None,
                "state": "checked",
                "error": None,
                "facts": [],
                "findings": [present(f) for f in items],
            }
        )
    return rows


def present(finding: dict) -> dict:
    return {
        "id": str(finding.get("finding_id", "")),
        "severity": str(finding.get("severity", "")).upper(),
        "asset": finding.get("asset_name"),
        "summary": finding.get("summary"),
        "key_bits": finding.get("key_size_bits"),
        "steps": finding.get("breadcrumbs") or [],
        "standards": finding.get("compliance") or [],
    }


def digest(rows: list[dict]):
    """Terminal-style summary lines, so the session pane reads as a report."""
    for row in rows:
        head = row["target"]
        if row["ip"] and row["ip"] not in row["target"]:
            head += f"  ({row['ip']})"
        if row["used"] is not None and row["budget"] is not None:
            head += f"  {row['used']} of {row['budget']} connections"
        yield "head", head
        if row["state"] == "unchecked":
            yield "skip", "  not checked: " + str(row["error"] or "no answer")
            continue
        for fact in row["facts"]:
            yield "fact", "  " + fact
        if row["error"]:
            yield "skip", "  note: " + str(row["error"])
        if not row["findings"]:
            yield "ok", "  nothing found"
        for finding in row["findings"]:
            sev = finding["severity"]
            yield "sev-" + sev.lower(), f"  {sev:<9}{finding['id']}"


# --------------------------------------------------------------------------
# Help content: plain-language notes merged with the scanner's own rule data
# --------------------------------------------------------------------------


def load_help() -> dict:
    data = json.loads((HERE / "help.json").read_text(encoding="utf-8"))
    crumbs, standards = {}, {}
    try:
        crumbs = json.loads((RULES_DIR / "breadcrumbs.json").read_text(encoding="utf-8"))
        for mapping in json.loads((RULES_DIR / "compliance.json").read_text(encoding="utf-8")).get("mappings", []):
            standards[mapping.get("finding_id")] = mapping.get("frameworks", [])
    except (OSError, ValueError):
        pass  # the plain-language notes still work without the scanner's data files
    known = {entry["id"] for entry in data["findings"]}
    for entry in data["findings"]:
        rule = crumbs.get(entry["id"], {})
        entry["severity"] = rule.get("severity")
        entry["scanner_summary"] = rule.get("summary")
        entry["steps"] = rule.get("steps", [])
        entry["standards"] = standards.get(entry["id"], [])
    for rule_id, rule in crumbs.items():  # rules newer than these notes
        if rule_id not in known:
            data["findings"].append(
                {
                    "id": rule_id,
                    "title": rule_id,
                    "means": rule.get("summary", ""),
                    "why": "",
                    "replace": "",
                    "severity": rule.get("severity"),
                    "scanner_summary": None,
                    "steps": rule.get("steps", []),
                    "standards": standards.get(rule_id, []),
                }
            )
    order = {sev: i for i, sev in enumerate(SEVERITIES)}
    data["findings"].sort(key=lambda e: (order.get(e.get("severity"), 9), e["title"]))
    return data


def scanner_version() -> str:
    try:
        out = subprocess.run(
            [SENTINEL_BIN, "--version"], stdin=subprocess.DEVNULL, capture_output=True, timeout=10, env=SCAN_ENV
        ).stdout.decode("utf-8", "replace")
        return clean(out.strip().removeprefix("sentinel").strip(), 60) or "unknown"
    except (OSError, subprocess.SubprocessError):
        return "not found"


HELP: dict = {}
VERSION = "unknown"

# --------------------------------------------------------------------------
# HTTP
# --------------------------------------------------------------------------


class Handler(BaseHTTPRequestHandler):
    server_version = "sentinel-console"
    sys_version = ""
    protocol_version = "HTTP/1.1"

    def log_message(self, fmt, *args):
        sys.stderr.write("[console] %s %s\n" % (self.address_string(), fmt % args))

    # -- helpers ----------------------------------------------------------

    def _send(self, code: int, body: bytes, ctype: str) -> None:
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for key, value in SECURITY_HEADERS.items():
            self.send_header(key, value)
        self.end_headers()
        self.wfile.write(body)

    def _json(self, code: int, obj) -> None:
        self._send(code, json.dumps(obj).encode("utf-8"), "application/json; charset=utf-8")

    def _refuse(self, code: int, message: str) -> None:
        self.close_connection = True
        self._json(code, {"error": message})

    def _host_ok(self) -> bool:
        # Stops other web sites from reaching the console through a made-up
        # host name that points at this machine (DNS rebinding).
        return self.headers.get("Host", "").strip().lower() in ALLOWED_HOSTS

    # -- GET --------------------------------------------------------------

    def do_GET(self):  # noqa: N802 (name set by http.server)
        path = self.path.split("?", 1)[0]
        if path == "/healthz":  # says only "ok", so it is answered for any host name
            return self._send(200, b"ok\n", "text/plain; charset=utf-8")
        if not self._host_ok():
            return self._refuse(403, "This address is not on the console's allowed list.")
        if path == "/":
            page = (WEB_DIR / "index.html").read_text(encoding="utf-8")
            page = page.replace("{{TOKEN}}", TOKEN).replace("{{VERSION}}", VERSION)
            return self._send(200, page.encode("utf-8"), "text/html; charset=utf-8")
        if path in STATIC_FILES:
            name, ctype = STATIC_FILES[path]
            return self._send(200, (WEB_DIR / name).read_bytes(), ctype)
        if path == "/api/help":
            return self._json(200, HELP)
        if path == "/api/state":
            with SCANS_LOCK:
                running = RUNNING.id if RUNNING is not None and not RUNNING.finished else None
                return self._json(
                    200,
                    {"version": VERSION, "running": running, "last": LAST_ID, "max_targets": MAX_TARGETS},
                )
        match = re.fullmatch(r"/api/scans/([A-Za-z0-9_-]{10,40})/events", path)
        if match:
            scan = SCANS.get(match.group(1))
            if scan is None:
                return self._refuse(404, "That scan is no longer kept.")
            return self._stream(scan)
        return self._refuse(404, "Not found.")

    def _stream(self, scan: Scan) -> None:
        self.close_connection = True
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Connection", "close")
        self.send_header("X-Accel-Buffering", "no")
        for key, value in SECURITY_HEADERS.items():
            self.send_header(key, value)
        self.end_headers()
        sent = 0
        try:
            while True:
                with scan.cond:
                    if sent >= len(scan.events) and not scan.finished:
                        scan.cond.wait(timeout=15)
                    batch = scan.events[sent:]
                    sent += len(batch)
                    finished = scan.finished and sent >= len(scan.events)
                if batch:
                    for kind, data in batch:
                        self.wfile.write(f"event: {kind}\ndata: {json.dumps(data)}\n\n".encode("utf-8"))
                else:
                    self.wfile.write(b": waiting\n\n")
                self.wfile.flush()
                if finished:
                    return
        except (BrokenPipeError, ConnectionResetError):
            return

    # -- POST -------------------------------------------------------------

    def do_POST(self):  # noqa: N802
        if not self._host_ok():
            return self._refuse(403, "This address is not on the console's allowed list.")
        if self.path != "/api/scans":
            return self._refuse(404, "Not found.")
        origin = self.headers.get("Origin")
        if origin is not None and origin.lower().removeprefix("http://").removeprefix("https://") not in ALLOWED_HOSTS:
            return self._refuse(403, "Requests from other sites are refused.")
        if not self.headers.get("Content-Type", "").lower().startswith("application/json"):
            return self._refuse(415, "Send JSON.")
        if not secrets.compare_digest(self.headers.get("X-Console-Token", ""), TOKEN):
            return self._refuse(403, "The page is out of date. Reload it and try again.")
        try:
            length = int(self.headers.get("Content-Length", ""))
        except ValueError:
            return self._refuse(411, "Missing length.")
        if not 0 < length <= MAX_BODY_BYTES:
            return self._refuse(413, "Request too large.")
        try:
            body = json.loads(self.rfile.read(length).decode("utf-8"))
            targets = body["targets"]
            mode = body["mode"]
            allow_private = bool(body.get("allow_private", False))
            if not isinstance(targets, list) or not all(isinstance(t, str) for t in targets):
                raise ValueError
        except (ValueError, KeyError, TypeError, UnicodeDecodeError):
            return self._refuse(400, "The request could not be read.")

        targets = [t.strip() for t in targets if t.strip()]
        if not targets:
            return self._refuse(400, "Enter at least one address.")
        if len(targets) > MAX_TARGETS:
            return self._refuse(400, f"At most {MAX_TARGETS} addresses per scan.")
        for target in targets:
            if not TARGET_RE.fullmatch(target):
                return self._refuse(
                    400,
                    f"Not an address the console accepts: {clean(target, 80)!r}. "
                    "Use forms like host, host:443, 10.0.0.0/28:443 or ssh://host:22.",
                )
        if mode not in MODES:
            return self._refuse(400, "Depth must be fast, audit or extensive.")

        scan = start_scan(targets, mode, allow_private)
        if scan is None:
            return self._refuse(409, "A scan is already running. Wait for it to finish.")
        return self._json(201, {"id": scan.id})


def main() -> None:
    global HELP, VERSION
    HELP = load_help()
    VERSION = scanner_version()
    server = ThreadingHTTPServer((BIND, PORT), Handler)
    server.daemon_threads = True

    def stop(_signum, _frame):
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, stop)
    signal.signal(signal.SIGINT, stop)
    sys.stderr.write(
        f"[console] scanner {VERSION}; listening on http://{BIND}:{PORT}; "
        f"accepted host names: {', '.join(sorted(ALLOWED_HOSTS))}\n"
    )
    server.serve_forever()
    server.server_close()


if __name__ == "__main__":
    main()
