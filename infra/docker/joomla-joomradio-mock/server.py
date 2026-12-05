#!/usr/bin/env python3
"""JoomRadio (com_joomradio) mock for CVE-2008-2633.

The vulnerable component copies the id parameter of show_video / show_radio
unquoted into a 7-column SELECT and prints the second column as
`var message="..."`. This mock emulates that query for the payload shapes a
UNION SELECT of CONCAT(0x<hex>,<int>*<int>,0x<hex>) columns produces.

JOOMRADIO_MODE: vuln | patched (id cast to int) | reflect (echoes the raw
query string in the page, never evaluates it — a TN for URL reflectors).
JOOMRADIO_DIR: install directory ("" = web root).
"""
import os
import re
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("JOOMRADIO_MODE", "patched")
BASE = os.environ.get("JOOMRADIO_DIR", "")

ROWS = {
    "show_video": (1, "Evening news clip", "http://media.example/clip.flv"),
    "show_radio": (1, "Radio Joomla FM", "http://media.example/live.m3u"),
}

UNION = re.compile(r"^\s*(-?\d+)\s+UNION\s+(?:ALL\s+)?SELECT\s+(.*?)\s*(?:--\s|#|$)", re.I | re.S)
CONCAT = re.compile(r"^CONCAT\(0x([0-9a-f]+),(\d+)\*(\d+),0x([0-9a-f]+)\)$", re.I)


def split_cols(s):
    out, depth, cur = [], 0, ""
    for ch in s:
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
        if ch == "," and depth == 0:
            out.append(cur.strip())
            cur = ""
        else:
            cur += ch
    out.append(cur.strip())
    return out


def eval_col(expr):
    m = CONCAT.match(expr)
    if m:
        return (bytes.fromhex(m.group(1)).decode("latin1") + str(int(m.group(2)) * int(m.group(3)))
                + bytes.fromhex(m.group(4)).decode("latin1"))
    if re.fullmatch(r"-?\d+", expr):
        return expr
    return None


def query(page, raw_id):
    """Return (rows, error) as MySQL would for SELECT * FROM t WHERE id=<raw_id>."""
    row = ROWS[page]
    if re.fullmatch(r"\s*\d+\s*", raw_id):
        return ([row] if int(raw_id) == row[0] else []), None
    m = UNION.match(raw_id)
    if not m:
        return [], "You have an error in your SQL syntax"
    rows = [row] if int(m.group(1)) == row[0] else []
    cols = split_cols(m.group(2))
    if len(cols) != 7:
        return [], "The used SELECT statements have a different number of columns"
    vals = [eval_col(c) for c in cols]
    if any(v is None for v in vals):
        return [], "You have an error in your SQL syntax"
    return rows + [tuple(vals)], None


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
        path, _, qs = self.path.partition("?")
        if path not in (BASE + "/index.php", BASE + "/index2.php", BASE + "/"):
            return self._send(404, "<html><body>404 Not Found</body></html>")
        q = urllib.parse.parse_qs(qs, keep_blank_values=True)
        option = q.get("option", [""])[0]
        if option != "com_joomradio":
            return self._send(200, "<html><head><title>Home</title></head><body>Joomla! site</body></html>")
        page = q.get("page", [""])[0]
        raw_id = q.get("id", [""])[0]
        if page not in ROWS:
            return self._send(200, "<html><body>JoomRadio</body></html>")
        if MODE == "reflect":
            return self._send(200, "<html><body>You asked for: " + urllib.parse.unquote(qs) + "</body></html>")
        if MODE == "vuln":
            rows, err = query(page, raw_id)
        else:
            m = re.match(r"\s*(-?\d+)", raw_id)
            n = int(m.group(1)) if m else 0
            rows, err = ([ROWS[page]] if n == ROWS[page][0] else []), None
        if err:
            return self._send(200, "<html><body>DB function failed with error number 1064<br>" + err + "</body></html>")
        js = "".join('var message="%s";\nvar url="%s";\n' % (r[1], r[2]) for r in rows)
        self._send(200, "<html><head><script type=\"text/javascript\">\n" + js
                   + "</script></head><body>JoomRadio player</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
