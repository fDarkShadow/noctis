#!/usr/bin/env python3
"""Redaxscript mock — CVE-2011-5313 (password reset SQLi) and CVE-2011-5314 (path disclosure).

REDAXSCRIPT_MODE:
  vuln     id/password unescaped (odd quote -> MySQL error); templates/default/index.php
           prints a PHP fatal error with the script path.
  patched  parameters escaped, template file not reachable (404).
  other    not Redaxscript: any quote prints a bare MySQL error on every parameter and
           the template path prints an unrelated PHP notice (must stay clean for 5314).
  any      prints the SQL error for ANY quote, even a balanced pair (must stay clean).

CVE-2015-1518 (search_terms SQL injection, 2.2.0) shares these modes through the search
form POSTed to the install root / /redaxscript (session cookie + token required):
  vuln     search_terms is concatenated into a LIKE clause: "%')and(A=B)#" lists the
           results when A=B and prints "Something went wrong" when it does not.
  patched  the term is escaped and searched literally: no results, always the error.
  other    every search lists results (no differential, must stay clean).
  any      every search prints the error (no differential, must stay clean).
"""
import hashlib
import os
import re
import secrets
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("REDAXSCRIPT_MODE", "patched")
DIRS = ("", "/redaxscript")
ERR = ("You have an error in your SQL syntax; check the manual that corresponds to your "
       "MySQL server version for the right syntax to use near '%s' at line 1")
FATAL = ("<br />\n<b>Fatal error</b>:  Call to undefined function  "
         "redaxscript_init() in <b>/var/www/html%s/templates/default/index.php</b> "
         "on line <b>3</b><br />\n")


def _token(sid):
    return hashlib.sha1(("tok" + sid).encode()).hexdigest()[:16]


HOME = ('<html><body><h1>Redaxscript</h1><form method="post" action="">'
        '<input type="text" name="search_terms"><input type="hidden" name="token" value="%s">'
        '<input type="submit" name="search_post" value="Search"></form></body></html>')
INJ = re.compile(r"^%'\)\s*and\s*\((\d+)=(\d+)\)#?$", re.I)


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

    def _home(self):
        sid = secrets.token_hex(8)
        body = (HOME % _token(sid)).encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Set-Cookie", "PHPSESSID=" + secrets.token_hex(8) + "; path=/")
        self.send_header("Set-Cookie", "PHPSESSID=" + sid + "; path=/")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _search(self):
        n = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(n).decode("latin-1"), keep_blank_values=True)
        ck = re.search(r"PHPSESSID=([0-9a-f]+)", self.headers.get("Cookie", ""))
        if not ck or form.get("token", [""])[0] != _token(ck.group(1)) or "search_post" not in form:
            return self._send(200, HOME % "")
        term = form.get("search_terms", [""])[0]
        ok = False
        if MODE == "other":
            ok = True
        elif MODE == "vuln":
            m = INJ.match(term)
            ok = bool(m) and m.group(1) == m.group(2)
        if ok:
            return self._send(200, "<html><body><h2>Search</h2><ul><li>Welcome</li></ul></body></html>")
        return self._send(200, "<html><body><div class=\"rs-box-error\">Something went wrong</div></body></html>")

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path in ("/", "/redaxscript", "/redaxscript/") and not u.query:
            return self._home()
        for d in DIRS:
            if u.path == d + "/templates/default/index.php":
                if MODE == "vuln":
                    return self._send(200, FATAL % d)
                if MODE == "other":
                    return self._send(200, "<b>Notice</b>: Undefined variable: x in <b>/srv/app.php</b>")
                return self._send(404, "Not found")
            if u.path == d + "/index.php":
                q = parse_qs(u.query, keep_blank_values=True)
                if q.get("p", [""])[0] != "password_reset":
                    return self._send(200, "<html><body><h1>Redaxscript</h1></body></html>")
                for k in ("id", "password"):
                    v = q.get(k, [""])[0]
                    odd = v.count("'") % 2 == 1
                    if (MODE == "vuln" and odd) or (MODE in ("any", "other") and "'" in v):
                        return self._send(200, "<html><body>%s</body></html>" % (ERR % v))
                return self._send(200, "<html><body><h1>Redaxscript</h1></body></html>")
        return self._send(404, "Not found")

    def do_POST(self):
        u = urlsplit(self.path)
        if u.path in ("/", "/redaxscript", "/redaxscript/"):
            return self._search()
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
