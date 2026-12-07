#!/usr/bin/env python3
"""SquirrelMail mock — read_body.php mailbox/passed_id XSS (CVE-2002-1276, CVE-2002-1341).

SQM_MODE:
  vuln     read_body.php prints mailbox / passed_id unencoded.
  patched  same page, parameters HTML-encoded.
  echo     any .php page under the webmail dirs reflects the query (not SquirrelMail).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("SQM_MODE", "patched")
BASES = ("", "/src", "/squirrelmail", "/squirrelmail/src", "/webmail", "/webmail/src", "/mail", "/mail/src")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if MODE == "echo":
            ok = any(u.path.startswith(b + "/") and u.path.endswith(".php") for b in BASES)
        else:
            # the real application lives under /squirrelmail/src only
            ok = u.path == "/squirrelmail/src/read_body.php"
        if not ok:
            return self._send(404, "Not found")
        q = parse_qs(u.query, keep_blank_values=True)
        vals = [q.get("mailbox", [""])[0], q.get("passed_id", [""])[0]]
        if MODE not in ("vuln", "echo"):
            vals = [html.escape(v) for v in vals]
        return self._send(200, "<html><body><h3>Error: Message not found</h3>"
                               "<p>Mailbox: %s</p><p>Message: %s</p></body></html>" % tuple(vals))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
