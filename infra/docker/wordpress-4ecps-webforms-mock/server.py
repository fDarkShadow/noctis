#!/usr/bin/env python3
"""4ECPS Web Forms mock (CVE-2025-22504).

ECPS_MODE: vuln (0.2.18), patched (0.2.19, upload refused), other (another plugin's readme).
ECPS_CONFIGURED=1: an API key / token is set. ECPS_PHP=off: stored files are served as text.
No PHP is executed: a stored file that prints "NOCTIS".(a*b) answers with the result and is removed.
"""
import datetime
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("ECPS_MODE", "patched")
VULN = MODE == "vuln"
CONFIGURED = os.environ.get("ECPS_CONFIGURED") == "1"
RUN_PHP = os.environ.get("ECPS_PHP", "on") != "off"
FILES = {}


def store(url):
    """file_get_contents(url) saved as basename(url): only the data:// wrapper is modelled."""
    if url.startswith("data://text/plain,"):
        now = datetime.datetime.now(datetime.timezone.utc)
        FILES["/wp-content/uploads/%04d/%02d/%s" % (now.year, now.month, url.rsplit("/", 1)[1])] = url.split(",", 1)[1]


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _raw(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0))

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/wp-content/plugins/4ecps-webforms/readme.txt":
            title = "Another Plugin" if MODE == "other" else "4ECPS Web Forms"
            version = "0.2.19" if MODE == "patched" else "0.2.18"
            return self._send(200, "=== %s ===\nStable tag: %s\n" % (title, version), "text/plain")
        content = FILES.get(path)
        if content is None:
            return self._send(404, "Not found", "text/plain")
        code = re.search(r'<\?php echo "NOCTIS"\.\((\d+)\*(\d+)\); @unlink\(__FILE__\);\?>', content)
        if RUN_PHP and code:
            del FILES[path]
            return self._send(200, "NOCTIS%d%s" % (int(code[1]) * int(code[2]), content[code.end():]))
        self._send(200, content, "text/plain")

    def do_POST(self):
        u = urlsplit(self.path)
        raw = self._raw().decode("utf-8", "replace")
        route = parse_qs(u.query).get("rest_route", [u.path.replace("/wp-json", "", 1)])[0]
        if route != "/activedemand/v1/create-post/":
            return self._send(404, "Not found", "text/plain")
        f = {k: v[0] for k, v in parse_qs(raw, keep_blank_values=True).items()}
        if f.get("api_key") != ("0123456789abcdef" if CONFIGURED or not VULN else ""):
            return self._send(200, '{"error":1,"message":"Invalid Api Key"}', "application/json")
        store(f.get("thumbnail_url", ""))
        self._send(200, '{"error":0,"id":4,"slug":"noctis-test"}', "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
