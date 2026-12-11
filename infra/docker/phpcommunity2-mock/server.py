#!/usr/bin/env python3
"""Mock for CVE-2009-4884 — phpCommunity 2 2.1.8 forum search `wert` SQL injection.

Vuln (magic_quotes_gpc off): index.php?n=guest&c=0&m=search&s=forum&wert=<v> runs a
forum search of the form
    SELECT ... FROM com_forum_posts WHERE title LIKE "%<v>%"
with 6 selected columns; the fifth is printed in the result list. A tiny expression
evaluator emulates MySQL/MariaDB for a UNION [ALL] SELECT row (0x hex literals, integers,
a*b, CONCAT()); "#" / "-- " comment the rest out. Any other search value returns the
empty result page. Patched (magic quotes / escaping): the quote is backslash-escaped, the
injection stays inside the LIKE string and the result list is empty.
PHPCOM2_MODE=reflect (TN) echoes the raw search term in the page without evaluating it.
Added for CVE-2009-4885 / CVE-2009-4886 (existing search endpoint untouched):
  templates/1/login.php?msg=<v>  vuln: msg printed raw; patched: HTML-escaped;
                                 reflect: raw query string echoed (percent-encoded form)
  module/admin/files/show_file.php?file= / show_source.php?path=
                                 vuln: a path with ".." whose target resolves to a
                                 file in the fake root is read (only /etc/passwd exists);
                                 patched: 403; reflect: passwd returned for every request
PHPCOM2_MODE=echo (TN for 4885): every path answers 200 with the raw and decoded request line.
PHPCOM2_DIR (e.g. /phpcom) serves the application under a sub-directory.
"""
import os
import re
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("PHPCOM2_MODE", "patched")
BASE = os.environ.get("PHPCOM2_DIR", "").rstrip("/")


PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"


class SqlError(Exception):
    pass


def split_top(s):
    out, depth, cur = [], 0, ""
    for ch in s:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        if ch == "," and depth == 0:
            out.append(cur)
            cur = ""
        else:
            cur += ch
    out.append(cur)
    return [x.strip() for x in out]


def ev(e):
    e = e.strip()
    m = re.fullmatch(r"(?i)concat\((.*)\)", e, re.S)
    if m:
        return "".join(ev(x) for x in split_top(m.group(1)))
    m = re.fullmatch(r"0x([0-9a-fA-F]+)", e)
    if m and len(m.group(1)) % 2 == 0:
        return bytes.fromhex(m.group(1)).decode("latin1")
    m = re.fullmatch(r"(-?\d+)\s*\*\s*(-?\d+)", e)
    if m:
        return str(int(m.group(1)) * int(m.group(2)))
    if re.fullmatch(r"-?\d+", e) or e.upper() == "NULL":
        return e
    raise SqlError("syntax")


def search(term):
    """Fifth column of each row of the vulnerable forum search."""
    m = re.fullmatch(r'(.*?)%"\s+union\s+(?:all\s+)?select\s+(.*)', term, re.I | re.S)
    if not m:
        return []
    cols = split_top(re.sub(r"(?:--\s.*|#.*)$", "", m.group(2), flags=re.S).strip())
    if len(cols) != 6:
        raise SqlError("column count")
    return [ev(cols[4])]


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _login(self, q, raw):
        msg = q.get("msg", [""])[0]
        if MODE == "vuln":
            shown = msg
        elif MODE == "reflect":
            shown = raw
        else:
            shown = msg.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
        self._send(200, "<html><title>phpCommunity 2</title><body><form>Login</form><p>%s</p></body></html>" % shown)

    def _viewer(self, q, script):
        param = "file" if script == "show_file.php" else "path"
        val = q.get(param, [""])[0]
        if MODE == "reflect":
            return self._send(200, PASSWD, "text/plain")
        if MODE != "vuln":
            return self._send(403, "Forbidden")
        parts = []
        for seg in val.split("/"):
            if seg == "..":
                parts and parts.pop()
            elif seg not in ("", "."):
                parts.append(seg)
        if "/".join(parts) == "etc/passwd":
            return self._send(200, PASSWD, "text/plain")
        self._send(200, "<html><body>File not found</body></html>")

    def do_GET(self):
        u = urllib.parse.urlsplit(self.path)
        q = urllib.parse.parse_qs(u.query, keep_blank_values=True)
        if MODE == "echo":
            # blanket reflector for CVE-2009-4885's control request: raw + decoded request line
            return self._send(200, "<pre>%s\n%s</pre>" % (self.path, urllib.parse.unquote(self.path)))
        if u.path == BASE + "/templates/1/login.php":
            return self._login(q, u.query)
        if u.path in (BASE + "/module/admin/files/show_file.php", BASE + "/module/admin/files/show_source.php"):
            return self._viewer(q, u.path.rsplit("/", 1)[1])
        if u.path != BASE + "/index.php":
            return self._send(404, "Not found")
        if q.get("m") != ["search"] or "wert" not in q:
            return self._send(200, "<html><title>phpCommunity 2</title><body>Welcome</body></html>")
        term = q["wert"][0]
        if MODE == "vuln":
            try:
                rows = search(term)
            except SqlError:
                return self._send(200, "<html><body>Database error</body></html>")
        else:
            rows = []
        out = "".join("<li>%s</li>" % r for r in rows) or "<p>No results.</p>"
        extra = "<p>Search: %s</p>" % term if MODE == "reflect" else ""
        self._send(200, "<html><title>phpCommunity 2</title><body>%s<ul>%s</ul></body></html>" % (extra, out))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
