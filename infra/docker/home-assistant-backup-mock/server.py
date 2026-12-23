#!/usr/bin/env python3
"""Home Assistant onboarding backup upload mock (CVE-2026-64825).

HA_BACKUP_MODE: vuln (accepts a path as backup name, 201), patched (400 "Invalid backup name"),
onboarded (onboarding finished: /api/onboarding 404, upload 401). The mock stores nothing.
"""
import io
import json
import os
import tarfile
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("HA_BACKUP_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/api/onboarding" and MODE != "onboarded":
            steps = [{"step": s, "done": False} for s in ("user", "core_config", "analytics", "integration")]
            return self._send(200, json.dumps(steps, separators=(",", ":")))
        self._send(404, "404: Not Found", "text/plain")

    def do_POST(self):
        url = urlsplit(self.path)
        raw = self.rfile.read(int(self.headers.get("Content-Length", "0") or 0))
        if url.path != "/api/onboarding/backup/upload":
            return self._send(404, "404: Not Found", "text/plain")
        if MODE == "onboarded":
            return self._send(401, "401: Unauthorized", "text/plain")
        if "agent_id" not in parse_qs(url.query):
            return self._send(400, "", "text/plain")
        try:
            tar = raw.split(b"\r\n\r\n", 1)[1].rsplit(b"\r\n--", 1)[0]
            with tarfile.open(fileobj=io.BytesIO(tar), mode="r:") as t:
                data = json.load(t.extractfile("./backup.json"))
            name = data["name"]
        except (IndexError, KeyError, ValueError, tarfile.TarError):
            return self._send(500, "Can't upload backup file", "text/plain")
        if MODE != "vuln" and "/" in name:
            return self._send(400, "Invalid backup name: %r" % name, "text/plain")
        self._send(201, json.dumps({"backup_id": data["slug"]}, separators=(",", ":")))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
