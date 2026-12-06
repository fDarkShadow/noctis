#!/usr/bin/env python3
"""Palo Alto Expedition mock — CHECKPOINT.php signatureid SQL injection
(CVE-2024-9465, fixed in 1.2.96).

action=get&type=existing_ruleBases answers the rule-base list (and, on the
real product, creates the empty policies_to_import_Checkpoint table).
action=import formats signatureid unquoted into SQL.

Modes (EXPEDITION_SQLI_MODE):
  vuln     a SLEEP(n) in signatureid delays the reply by n seconds (once).
  tarpit   no injection; every request carrying a non-zero SLEEP is delayed
           by the same ~8 s, like a WAF/IPS tarpit: the SLEEP(0) control stays
           fast, so the per-sleep windows are what must reject it.
  slow     no injection; every request is delayed by ~7 s (slow server).
  patched  signatureid is bound as a parameter: no delay.
"""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("EXPEDITION_SQLI_MODE", "patched")
ENDPOINT = "/bin/configurations/parsers/Checkpoint/CHECKPOINT.php"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        raw = self.rfile.read(length).decode("utf-8", errors="replace")
        params = parse_qs(raw)
        action = params.get("action", [""])[0]
        ptype = params.get("type", [""])[0]
        sig = params.get("signatureid", [""])[0]

        if self.path != ENDPOINT:
            self._send(404, b'{"error":"Not found"}')
            return
        if MODE == "slow":
            time.sleep(7)
        if action == "get" and ptype == "existing_ruleBases":
            self._send(200, b'{"success":true,"ruleBasesNames":[]}')
            return
        if action == "import":
            if MODE == "tarpit" and re.search(r"SLEEP\([1-9]", sig, re.I):
                time.sleep(8)
            elif MODE == "vuln":
                m = re.search(r"SLEEP\((\d+)\)", sig, re.I)
                if m:
                    time.sleep(min(int(m.group(1)), 15))
            self._send(200, b'{"success":true,"msg":"0 rules imported"}')
            return
        self._send(200, b'{"success":false}')

    def do_GET(self):
        self._send(404, b'{"error":"Not found"}')


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
