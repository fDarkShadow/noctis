#!/usr/bin/env python3
"""Mock for CVE-2020-9465 — Eyes Of Network eonweb user_id cookie SQL injection.

Emulates eonweb's index.php: the Translator class runs
    select user_language from users where user_id='<user_id cookie>'
before index.php sends its 302 to the default page.
  vuln    (EONWEB_MODE=vuln, 5.3-2): the cookie is concatenated. A quote that
          leaves the SQL invalid, or an injected RLIKE whose CASE WHEN picks
          the invalid regexp 0x28 ("("), makes the query fail -> mysqli_result
          fatals -> HTTP 500 with an empty body (display_errors off).
  patched (EONWEB_MODE=patched, 5.3-3+): prepared statement -> always 302.
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote_plus
from mocklib import serve

VULN_MODE = os.environ.get("EONWEB_MODE", "patched") == "vuln"

# ' RLIKE (SELECT (CASE WHEN (<n>[+<n>]=<n>) THEN 1 ELSE 0x28 END))-- <tag>
INJ = re.compile(
    r"^[^']*' RLIKE \(SELECT \(CASE WHEN \((\d+)(?:([+-])(\d+))?=(-?\d+)\) "
    r"THEN 1 ELSE 0x28 END\)\)-- .*$"
)


def user_id(header):
    """user_id as $_COOKIE holds it on EON's PHP 5.4 (CentOS 7): URL-decoded
    with "+" -> space (PHP < 7.4.5 cookie decoding), no quoting rules."""
    for part in (header or "").split(";"):
        k, _, v = part.strip().partition("=")
        if k == "user_id":
            return unquote_plus(v)
    return None


def query_fails(uid):
    """True when the vulnerable concatenated query raises an SQL error."""
    if uid is None or "'" not in uid:
        return False
    m = INJ.match(uid)
    if not m:
        return True  # unbalanced quote / anything else -> SQL syntax error
    a, op, b, c = int(m.group(1)), m.group(2), int(m.group(3) or 0), int(m.group(4))
    val = a - b if op == "-" else a + b
    return val != c  # false -> RLIKE '(' -> "missing )" regexp error


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path in ("/", "/index.php"):
            if VULN_MODE and query_fails(user_id(self.headers.get("Cookie"))):
                self._send(500, "")
            else:
                self._send(302, "", extra={"Location": "./module/dashboard_view/index.php"})
        elif path == "/login.php":
            self._send(200, "<html><head><title>EyesOfNetwork</title></head><body>"
                            "<form action='login.php' method='post'></form></body></html>")
        else:
            self._send(404, "Not found", ct="text/plain")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
