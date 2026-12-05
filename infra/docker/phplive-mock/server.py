#!/usr/bin/env python3
"""Mock for CVE-2009-3062 — PHP Live! 3.3 message_box.php deptid SQL injection.

<dir>/index.php carries the "Powered by <a …>PHP Live!</a> v<version>" footer.
The home page "/" embeds the PHP Live! chat button code
    <script src="/phplive/js/status_image.php?base_url=…&l=demo&x=1&deptid=0&">
which gives the site login (l) and site id (x); an unrelated /news.php?l=en&x=5
link comes before it.
message_box.php?theme=&l=<login>&x=<id>&deptid=<id>: an unknown l prints
"Invalid site." (the per-site config does not exist); otherwise
Vuln (3.3): runs
    SELECT * FROM chat_asp_departments WHERE aspID = <x> AND deptID = <deptid>
(18 columns, deptid unquoted, the query ends there) and prints column 15 (the
department greeting). A tiny expression evaluator emulates MySQL for UNION SELECT
rows (0x hex literals, integers, a*b, CONCAT()); "-- " / "#" / a bare trailing
"--" end the query; a column-count mismatch gives the MySQL error text.
Patched: deptid is cast to int — the UNION is cut off, -999999 matches no row.

PHPLIVE_MODE:
  vuln      3.3, injectable, chat button on the home page
  nobutton  3.3, injectable, no chat button on the home page (l unknown → only the
            version-based finding can fire)
  patched   later release (PHPLIVE_VERSION, default 3.4), deptid cast to int
  reflect   later release, the raw deptid is echoed back unevaluated (TN)
PHPLIVE_DIR (default /phplive, "" for the web root) is the install directory.
"""
import os
import re
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("PHPLIVE_MODE", "patched")
INJECTABLE = MODE in ("vuln", "nobutton")
VERSION = "3.3" if INJECTABLE else os.environ.get("PHPLIVE_VERSION", "3.4")
BASE = os.environ.get("PHPLIVE_DIR", "/phplive").rstrip("/")
SITE_LOGIN, SITE_ID = "demo", 1
NCOLS = 18
DEPT = ["1", "1", "Sales", "sales@example.com", "1", "0", "0", "0", "0", "0", "0",
        "0", "0", "0", "Welcome to Sales! How can we help?", "0", "0", "0"]
FOOTER = ('<div class="copyright">Powered by <a href="http://www.phplivesupport.com" '
          'target="new">PHP Live!</a> v' + VERSION + ' &copy; OSI Codes Inc.</div>')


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
    if re.fullmatch(r"-?\d+", e):
        return e
    raise SqlError(e)


def run_query(raw):
    m = re.fullmatch(r"\s*(-?\d+)\s*", raw)
    if m:
        return DEPT if int(m.group(1)) == 1 else None
    m = re.fullmatch(r"\s*(-?\d+)\s+union\s+(?:all\s+)?select\s+(.*?)\s*(?:--(?:\s.*)?|#.*)?",
                     raw, re.I | re.S)
    if not m:
        raise SqlError(raw)
    if int(m.group(1)) == 1:
        return DEPT
    cols = split_top(m.group(2))
    if len(cols) != NCOLS:
        raise SqlError("The used SELECT statements have a different number of columns")
    return [ev(c) for c in cols]


def intval(s):
    m = re.match(r"\s*(-?\d+)", s)
    return int(m.group(1)) if m else 0


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode("latin1", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _page(self, title, inner, footer=True):
        return ("<html><head><title>" + title + "</title></head><body>" + inner
                + (FOOTER if footer else "") + "</body></html>")

    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        q = urllib.parse.parse_qs(url.query, keep_blank_values=True)
        if url.path in ("/", "/index.html"):
            button = ""
            if MODE != "nobutton":
                button = ('<script type="text/javascript" src="' + BASE
                          + '/js/status_image.php?base_url=http://www.example.com' + BASE
                          + '&amp;l=' + SITE_LOGIN + '&amp;x=' + str(SITE_ID)
                          + '&amp;deptid=0&amp;"></script>')
            # an unrelated link with l= / x= comes first: only the chat URL names the site
            return self._send(200, '<html><body><h1>Example Corp</h1><a href="/news.php?l=en&amp;x=5">'
                              'News</a>' + button + "</body></html>")
        if url.path == BASE + "/index.php":
            return self._send(200, self._page(
                "PHP Live! Support", '<form method="post" action="index.php">Login: '
                '<input name="login"> Password: <input type="password" name="password"></form>'))
        if url.path != BASE + "/message_box.php":
            return self._send(404, "Not found")
        l = q.get("l", [""])[0]
        x = q.get("x", [""])[0]
        raw = q.get("deptid", ["0"])[0]
        if l != SITE_LOGIN:
            return self._send(200, "<html><body>Invalid site.</body></html>")
        if MODE == "reflect":
            return self._send(200, self._page(
                "Leave a message", "<p>Unknown department " + raw + ".</p>", False))
        if intval(x) != SITE_ID:
            row = None
        else:
            try:
                row = run_query(raw) if INJECTABLE else (DEPT if intval(raw) == 1 else None)
            except SqlError as e:
                return self._send(200, "<html><body>You have an error in your SQL syntax; "
                                  "check the manual that corresponds to your MySQL server "
                                  "version for the right syntax to use near '" + str(e)[:40]
                                  + "'</body></html>")
        if not row:
            return self._send(200, self._page(
                "Leave a message", "<p>Please leave a message.</p>", False))
        return self._send(200, self._page(
            "Leave a message", "<h2>" + row[2] + "</h2><p>" + row[14] + "</p>", False))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
