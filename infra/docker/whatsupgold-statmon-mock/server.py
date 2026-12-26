#!/usr/bin/env python3
"""WhatsUp Gold DeviceStatisticalMonitors mock (CVE-2024-6671).

WHATSUPGOLD_STATMON_MODE:
  vuln     release 23.1.3; a stacked WAITFOR DELAY in statisticalMonitorTable holds the reply
  patched  release 24.0.0; the value is not spliced into SQL
  nodelay  release 23.1.3 where the delay is not observed (version branch)
  tarpit   patched, behind a filter holding every request carrying a quote by the same 3 s

A write keyword in the injected value marks the mock "written": vuln mode then stops
delaying, so a feed that writes to the target fails its TP host.
"""
import json, os, re, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mocklib import serve

MODE = os.environ.get("WHATSUPGOLD_STATMON_MODE", "patched")
VERSION = "23.1.3" if MODE in ("vuln", "nodelay") else "24.0.0"
WAIT_RE = re.compile(r";\s*WAITFOR\s+DELAY\s+'0:0:(\d{1,2})'\s*;", re.I)
WRITE_RE = re.compile(r"\b(UPDATE|INSERT|DELETE|DROP|ALTER|EXEC|TRUNCATE|MERGE|CREATE)\b", re.I)
_written = threading.Event()

def version():
    return os.environ.get("WHATSUPGOLD_VERSION", VERSION)


def console(handler):
    """Console page and app.json; returns True when the path was served."""
    path = handler.path.split("?")[0]
    if path == "/NmConsole/":
        handler._send(200, "<!DOCTYPE HTML><html><head><title>WhatsUp Gold</title>"
                      "<script id=\"microloader\" src=\"bootstrap.js\"></script></head></html>", "text/html")
    elif path == "/NmConsole/app.json":
        handler._send(200, json.dumps({"js": [{"path": "ext-all.js"}, {"path": "app-%s.js" % version()}]}))
    else:
        return False
    return True


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="application/json; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if not console(self):
            self._send(404, "{}")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if self.path != "/NmConsole/Platform/Filter/DeviceStatisticalMonitors":
            self._send(404, "{}")
            return
        try:
            table = str(json.loads(raw)["statisticalMonitorTable"])
        except Exception:
            self._send(500, "{}")
            return
        if MODE == "vuln":
            if WRITE_RE.search(table):
                _written.set()
            m = WAIT_RE.search(table)
            if m and not _written.is_set():
                time.sleep(int(m.group(1)))
        elif MODE == "tarpit" and "'" in table:
            time.sleep(3)
        self._send(200, "[]")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
