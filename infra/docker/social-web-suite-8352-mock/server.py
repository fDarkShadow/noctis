#!/usr/bin/env python3
"""WordPress + Social Web Suite log download mock (CVE-2024-8352).

SWS_MODE: vuln (4.1.11), nolog (4.1.11 without a recent log), patched (4.1.12: the name is sanitized),
catchall (serves a log for any name, a server that lies), other (no plugin).
"""
import datetime
import os
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("SWS_MODE", "patched")
LOG = "Type: info\t| Date: 01.01.2026 01:00:00\t| Message: Gutenberg is present\n\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", extra=None):
        data = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        query = {k: v[0] for k, v in urllib.parse.parse_qs(url.query).items()}
        if MODE == "other":
            return self._send(404, "Not found")
        if url.path == "/wp-content/plugins/social-web-suite/readme.txt":
            if MODE == "patched":
                head, entry = "4.1.12", "== 4.1.10 - 2024-21-09\n* Fix.\n\n"
            else:
                head, entry = "4.1.8", ""
            body = "\ufeff=== Social Web Suite - Social Media Auto Post ===\nStable tag: %s\n\n== Changelog ==\n\n%s== 4.1.10 - 2024-04-03\n* Release.\n" % (head, entry)
            return self._send(200, body, "text/plain")
        if url.path != "/wp-admin/admin-ajax.php" or query.get("page") != "social-web-suite" or query.get("action") != "download":
            return self._send(400, "0")
        name = query.get("filename", "")
        today = datetime.datetime.now(datetime.timezone.utc).date()
        logs = ["sws-%s.log" % (today - datetime.timedelta(days=3))]
        served = MODE == "catchall" or (MODE == "vuln" and name in ["../social-web-suite/" + n for n in logs])
        if served:
            return self._send(200, LOG, "application/octet-stream", {"Content-Disposition": 'attachment; filename="%s"' % name})
        self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
