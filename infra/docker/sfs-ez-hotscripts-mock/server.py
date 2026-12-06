#!/usr/bin/env python3
"""Mock for CVE-2008-6237 — SFS EZ Hotscripts-like Site / EZ Software software-description.php
id SQL injection.

Vuln (software-description.php, no authentication):
    SELECT * FROM software WHERE id=<id> AND approved=1   (trailing clause assumed:
    the source is not public — it checks that the payload comments it out)
(id unquoted; the software table has 27 columns) and the first row is rendered: column 3
is the listing title. The raw id is also copied into the review form's hidden "sid" input
(what the reference check looks for). A failed query prints "Software not found".
A tiny expression evaluator emulates MySQL/MariaDB for the UNION SELECT row (0x hex
literals, integers, a*b, CONCAT()); "-- " / "#" / "/*" comment the rest out.
Modes (SFS_MODE):
  vuln            — as above
  vuln_nodisplay  — vulnerable, but the template does not print column 3 (only the
                    sid echo is left) → reference-check fallback branch
  patched         — id is cast to an integer before the query and the sid field
                    (intval fix) — the UNION never runs, sid shows the integer
  echo_title      — not vulnerable (integer cast before the query) but the raw id is
                    printed in the page heading → must not match the computed value
SFS_DIR (default /software) is the install path; "" serves it from the web root.
"""
import os
import re
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("SFS_MODE", "patched")
BASE = os.environ.get("SFS_DIR", "/software").rstrip("/")
NCOLS = 27
ROW5 = ["5", "2", "EZ Demo Uploader", "Upload files with ease.", "http://example.com/"] \
    + [str(i) for i in range(6, NCOLS + 1)]
TOP = ('<html><head><title>Software Directory - Powered by Scripts For Sites</title></head>'
       '<body><div id="main">\n')
BOTTOM = '<div class="footer">Powered by <a href="http://www.turnkeyzone.com">Scripts For Sites</a></div></div></body></html>\n'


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
    raise SqlError("syntax")


def run_query(raw_id):
    """Rows of SELECT * FROM software WHERE id=<raw_id> AND approved=1."""
    q = raw_id + " AND approved=1"
    commented = re.search(r"(--\s|#|/\*)", q)
    if commented:
        q = q[:commented.start()]
    q = q.strip()
    m = re.fullmatch(r"(-?\d+)(?:\s+AND approved=1)?", q)
    if m:
        return [ROW5] if m.group(1) == "5" else []
    m = re.fullmatch(r"(-?\d+)\s+union\s+(?:all\s+)?select\s+(.*?)(\s+AND approved=1)?", q,
                     re.I | re.S)
    if not m:
        raise SqlError("syntax")
    if m.group(3):
        # the trailing "AND approved=1" lands on the UNION's last column: syntax ok in
        # MySQL ("27 AND approved=1" — approved is unknown there) → Unknown column error
        raise SqlError("Unknown column 'approved'")
    rows = [ROW5] if m.group(1) == "5" else []
    cols = split_top(m.group(2))
    if len(cols) != NCOLS:
        raise SqlError("The used SELECT statements have a different number of columns")
    rows.append([ev(c) for c in cols])
    return rows


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        if isinstance(body, str):
            body = body.encode("utf-8", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        q = urllib.parse.parse_qs(url.query, keep_blank_values=True)
        if url.path in (BASE + "/", BASE + "/index.php"):
            return self._send(200, TOP + '<h2>Software Categories</h2>'
                              '<a href="software-description.php?id=5">EZ Demo Uploader</a>'
                              + BOTTOM)
        if url.path != BASE + "/software-description.php":
            return self._send(404, "<h1>Not Found</h1>")
        raw_id = q.get("id", [""])[0]
        sid = raw_id
        heading = ""
        if MODE in ("patched", "echo_title"):
            m = re.match(r"\s*([+-]?\d+)", raw_id)
            if MODE == "patched":
                sid = m.group(1) if m else "0"
            else:
                heading = "<h1>Software #" + raw_id + "</h1>"
                sid = m.group(1) if m else "0"
            raw_id = m.group(1) if m else "0"
        try:
            rows = run_query(raw_id)
        except SqlError:
            rows = []
        out = TOP + heading
        if rows:
            row = rows[0]
            if MODE != "vuln_nodisplay":
                out += "<h2 class='title'>" + row[2] + "</h2>\n"
            out += "<p>" + row[3] + "</p>\n"
        else:
            out += "<p>Software not found.</p>\n"
        out += ('<form method="post" action="review.php"><input type="hidden" name="sid" value="'
                + sid + '"><textarea name="review"></textarea>'
                '<input type="submit" value="Add review"></form>\n')
        return self._send(200, out + BOTTOM)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
