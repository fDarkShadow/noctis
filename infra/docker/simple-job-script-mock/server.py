#!/usr/bin/env python3
"""Simple Job Script stand-in: home page, job applications AJAX endpoint, job search and recruiter registration.

SJS_MODE: vuln, patched (values cast to numbers), other (not Simple Job Script but answers the same POSTs),
slow (Simple Job Script marker, every registration reply is slow), tarpit (any request naming SLEEP is held for a
fixed time, as a filtering proxy would)."""
import json
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

from mocklib import serve

MODE = os.environ.get("SJS_MODE", "patched")
HOME = '<html><title>Job Board</title><script>SimpleJobScript.I18n = {"js": {}};</script></html>'
COMPUTED = re.compile(r"CONCAT\(0x([0-9a-f]+),(\d+)\*(\d+)\)")


def computed(value):
    """What a database would print for the CONCAT of a hex marker and a product."""
    m = COMPUTED.search(value)
    if not m:
        return None
    return bytes.fromhex(m.group(1)).decode() + str(int(m.group(2)) * int(m.group(3)))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path != "/":
            return self._send(404, "Not found")
        self._send(200, "<html>Some other site</html>" if MODE == "other" else HOME)

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")
        form = {k: v[0] for k, v in parse_qs(raw).items()}
        vuln = MODE in ("vuln", "other")
        if self.path == "/get_job_applications_ajax.php":
            job = form.get("job_id", "")
            value = computed(job) if vuln and "UNION SELECT" in job else None
            result = [{"id": "1", "name": value}] if value else "0"
            return self._send(200, json.dumps({"result": result}, separators=(",", ":")))
        if self.path == "/searched":
            loc = form.get("landing_location", "")
            count = (computed(loc) if vuln and "UNION SELECT" in loc else None) or "0"
            return self._send(200, f'<html>Search results <span class="sc">({count})</span></html>')
        if self.path == "/register-recruiters":
            m = re.search(r"SLEEP\((\d+)\)", form.get("employerid", ""))
            if MODE == "slow":
                time.sleep(5.5)
            elif MODE == "tarpit" and m:
                time.sleep(5.5)
            elif vuln and m and form.get("step") == "2" and form.get("updatingEntry"):
                time.sleep(min(int(m.group(1)), 10))
            return self._send(302, "", headers=(("Location", "/dashboard"),))
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
