#!/usr/bin/env python3
import os, re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlparse, parse_qs, unquote_plus
from mocklib import serve

# vuln      : rs/rsargs runs for anonymous requests
# vuln_auth : rs/rsargs only after login (user/pass below), anonymous gets the login page
# patched   : rs/rsargs ignored
MODE = os.environ.get("HASTYMAIL_MODE", "patched")
USER, PASS, COOKIE = "mailuser", "mailpass", "hastymail_session=abc123def456"


def run(cmd):
    m = re.fullmatch(r"echo NOCTIS\$\(\((\d+)\+(\d+)\)\)", cmd)
    return "NOCTIS%d" % (int(m.group(1)) + int(m.group(2))) if m else ""


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html", extra=None):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (extra or {}).items(): self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(200, "<html>Hastymail2 login</html>")

    def do_POST(self):
        u = urlparse(self.path)
        if u.path != "/index.php":
            return self._send(404, "Not found")
        n = int(self.headers.get("Content-Length", 0) or 0)
        raw = self.rfile.read(n).decode()
        form = parse_qs(raw, keep_blank_values=True)
        if parse_qs(u.query).get("page") == ["login"]:
            if form.get("user") == [USER] and form.get("pass") == [PASS]:
                return self._send(303, "", extra={"Location": "?page=mailbox", "Set-Cookie": COOKIE + "; path=/"})
            return self._send(200, "<html>bad login</html>")
        out = ""
        authed = COOKIE in (self.headers.get("Cookie") or "")
        if MODE == "vuln" or (MODE == "vuln_auth" and authed):
            args = form.get("rsargs[]", [])
            if form.get("rs") == ["passthru"] and len(args) == 2:
                out = run(args[1])
        self._send(200, "<html>" + out + "</html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
