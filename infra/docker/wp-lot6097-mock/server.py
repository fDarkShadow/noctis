#!/usr/bin/env python3
"""WordPress mock: readme.txt of five closed plugins (MOCK_PRODUCT picks one)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

VULN = os.environ.get("MOCK_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("MOCK_PRODUCT", "legal-plus")
PREFIX = os.environ.get("MOCK_PREFIX", "")

# slug -> (readme header, changelog of the affected releases, a later version for the patched mode)
PLUGINS = {
    "legal-plus": (['=== Legal + ===', 'Contributors: DMSconsulting, TeamRockMotion', 'Tags: legal, cookies', 'Stable tag: 1.0'],
        ['1.0'], "1.1"),
    "custom-coming-soon": (['=== Custom Coming Soon ===', 'Contributors:SuryaBhan', 'Stable tag: 2.2'],
        ['2.0', '1.0.2', '1.0'], "2.3"),
    "one-backend-language": (['=== Plugin Name ===', 'Contributors: Martin Juhasz', 'Tags: translation, admin, backend', '', 'Lets you choose your Backend Language.'],
        ['1.0'], "1.1"),
    "bauernregeln": (['=== Bauernregeln ===', 'Contributors: rvincent', 'Stable tag: trunk/1.0.1'],
        ['1.0.1', '1.0.0', '0.1.9'], "1.0.2"),
    "sticky-chat-button": (['=== Sticky Button - Click to Chat ===', 'Contributors: Asif Shakeel', 'Stable tag: trunk'],
        ['1.0', '1.1'], "1.2"),
}


def readme():
    head, log, fixed = PLUGINS[PRODUCT]
    if os.environ.get("MOCK_OTHER_PRODUCT"):
        head = ["=== Another Plugin ===", "Contributors: someone", "Stable tag: 1.0"]
    if not VULN:
        log = log + [fixed]
    lines = list(head) + ["", "== Changelog ==", ""]
    for version in log:
        lines += ["= %s =" % version, "* change", ""]
    return "\r\n".join(lines)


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

    def do_GET(self):
        path = urlsplit(self.path).path
        if os.environ.get("MOCK_CATCH_ALL"):
            return self._send(200, "<html><body>Welcome</body></html>")
        if path == PREFIX + "/wp-content/plugins/%s/readme.txt" % PRODUCT:
            return self._send(200, readme(), "text/plain")
        if path == PREFIX + "/":
            return self._send(200, "<html><body>WordPress</body></html>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
