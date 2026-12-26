#!/usr/bin/env python3
"""Quiz Maker (CVE-2024-6028): readme and ays_finish_quiz. The vulnerable build sleeps as the injected SLEEP(n) asks."""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote_plus, parse_qsl

from mocklib import serve

VULN = os.environ.get("MOCK_MODE", "patched") == "vuln"
VARIANT = os.environ.get("MOCK_VARIANT", "")
VERSION = "6.5.8.3" if VULN else "6.5.8.4"

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if VARIANT == "other":
            return self._send(200, "<html><body>Welcome</body></html>")
        if VARIANT == "slow":
            time.sleep(6.5)
        path = self.path.split("?")[0]
        if path == "/wp-content/plugins/quiz-maker/README.txt":
            return self._send(200, "=== Quiz Maker ===\nStable tag: %s\n" % VERSION, "text/plain")
        self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        data = self.rfile.read(length).decode("latin-1")
        if VARIANT == "other":
            return self._send(200, "<html><body>Welcome</body></html>")
        if VARIANT == "slow":
            time.sleep(6.5)
        path = self.path.split("?")[0]
        if path == "/wp-admin/admin-ajax.php":
            form = parse_qsl(data, keep_blank_values=True)
            fields = dict(form)
            if fields.get("action") != "ays_finish_quiz" or fields.get("ays_quiz_id") != "1":
                return self._send(500, "critical error")
            for key, _ in form:
                m = re.match(r"ays_questions\[ays-question-0\) AND 0 UNION SELECT SLEEP\((\d)\),1#\]$", key)
                if m and VULN and VARIANT != "slow":
                    time.sleep(int(m.group(1)))
            if "ays_user_email[]" in fields:
                return self._send(500, "There has been a critical error on this website.")
            return self._send(200, '{"status":true}', "application/json")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
