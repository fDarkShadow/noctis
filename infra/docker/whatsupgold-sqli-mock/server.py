#!/usr/bin/env python3
"""WhatsUp Gold HasErrors mock (CVE-2024-6670).

WHATSUPGOLD_SQLI_MODE:
  vuln     classId is concatenated into the SQL: a stacked
           "';WAITFOR DELAY '0:0:N'" holds the reply N seconds.
  patched  classId is a bound parameter: no delay, same reply.
  tarpit   patched, behind a WAF that holds every request carrying a quote
           in classId by the same 8 s (constant delay, must stay clean).

A write in the injected SQL (UPDATE/INSERT/DELETE…) or any POST to the
JMXSecurity settings page marks the mock "written": from then on vuln mode
stops delaying, so a feed that writes to the target fails its TP host.
"""
import json, os, re, threading, time
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn
from mocklib import serve

MODE = os.environ.get("WHATSUPGOLD_SQLI_MODE", "patched")

_lock = threading.Lock()
_written = False

WAIT_RE = re.compile(r"^[0-9A-Fa-f-]*';\s*WAITFOR\s+DELAY\s+'0:0:(\d{1,2})'\s*;?\s*--", re.I)
WRITE_RE = re.compile(r"\b(UPDATE|INSERT|DELETE|DROP|ALTER|EXEC|TRUNCATE|MERGE|CREATE)\b", re.I)


class ThreadingHTTPServer(ThreadingMixIn, HTTPServer):
    daemon_threads = True


def _read_body(handler):
    length = int(handler.headers.get("Content-Length", 0))
    return handler.rfile.read(length) if length > 0 else b""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="application/json; charset=utf-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(404, json.dumps({"error": "not found"}))

    def do_POST(self):
        global _written
        body = _read_body(self)

        if self.path.startswith("/NmConsole/WugSystemAppSettings/JMXSecurity"):
            with _lock:
                _written = True
            self._send(200, "<html><body>JMX Security Successfully Saved</body></html>",
                       "text/html; charset=utf-8")
            return

        if not self.path.startswith("/NmConsole/Platform/PerformanceMonitorErrors/HasErrors"):
            self._send(404, json.dumps({"error": "not found"}))
            return

        try:
            class_id = str(json.loads(body).get("classId", ""))
        except Exception:
            self._send(500, json.dumps({"error": "invalid request"}))
            return

        if MODE == "vuln":
            if WRITE_RE.search(class_id):
                with _lock:
                    _written = True
            m = WAIT_RE.match(class_id)
            with _lock:
                written = _written
            if m and not written:
                time.sleep(int(m.group(1)))
        elif MODE == "tarpit" and "'" in class_id:
            time.sleep(8)

        self._send(200, "false")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
