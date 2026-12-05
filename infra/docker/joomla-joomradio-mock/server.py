#!/usr/bin/env python3
"""Mock for CVE-2008-2633 — Joomla! EXP JoomRadio (com_joomradio) 1.0 id SQL injection.

Vuln: index.php?option=com_joomradio&page=show_video|show_radio&id=<id> runs
    SELECT * FROM jos_joomradio_<video|radio> WHERE id=<id>
(7 columns, id unquoted) and prints column 2 in `var message="...";`. A tiny
expression evaluator emulates MySQL for UNION SELECT rows (0x hex literals,
integers, a*b, CONCAT(), user()); a column-count mismatch or anything it does not
understand yields the MySQL error page, as Joomla 1.0 shows it.
Patched: id goes through intval() — the UNION is cut off, -1 matches no row.
"""
import os
import re
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("JOOMRADIO_MODE", "patched") == "vuln"

ROWS = {
    "show_video": {1: ["1", "Welcome to JoomRadio TV", "video1.flv", "320", "240", "1", "2008-05-01"]},
    "show_radio": {1: ["1", "Welcome to JoomRadio FM", "http://radio.example/stream", "128", "mp3", "1", "2008-05-01"]},
}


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
    if re.fullmatch(r"(?i)user\(\)", e):
        return "joomla@localhost"
    m = re.fullmatch(r"0x([0-9a-fA-F]+)", e)
    if m and len(m.group(1)) % 2 == 0:
        return bytes.fromhex(m.group(1)).decode("latin1")
    m = re.fullmatch(r"(-?\d+)\s*\*\s*(-?\d+)", e)
    if m:
        return str(int(m.group(1)) * int(m.group(2)))
    if re.fullmatch(r"-?\d+", e):
        return e
    raise SqlError(e)


def run_query(page, raw_id):
    """Return the row the vulnerable component would fetch, or None."""
    m = re.fullmatch(r"\s*(-?\d+)\s*", raw_id)
    if m:
        return ROWS[page].get(int(m.group(1)))
    m = re.fullmatch(r"\s*(-?\d+)\s+union\s+(?:all\s+)?select\s+(.*?)(?:--\s.*|#.*)?",
                     raw_id, re.I | re.S)
    if not m:
        raise SqlError(raw_id)
    first = ROWS[page].get(int(m.group(1)))
    if first:
        return first
    cols = split_top(m.group(2))
    if len(cols) != 7:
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

    def _page(self, inner):
        return ("<html><head><title>JoomRadio - Joomla!</title></head><body>"
                "<div id=\"joomradio\">" + inner + "</div></body></html>")

    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        if url.path not in ("/", "/index.php"):
            return self._send(404, "Not found")
        q = urllib.parse.parse_qs(url.query, keep_blank_values=True)
        if q.get("option", [""])[0] != "com_joomradio":
            return self._send(200, self._page("Joomla! home"))
        page = q.get("page", [""])[0]
        if page not in ROWS:
            return self._send(200, self._page("JoomRadio"))
        raw_id = q.get("id", ["0"])[0]
        try:
            row = run_query(page, raw_id) if VULN_MODE else ROWS[page].get(intval(raw_id))
        except SqlError:
            return self._send(200, self._page(
                "DB function failed with error number 1064<br /><font color=\"red\">"
                "You have an error in your SQL syntax; check the manual that corresponds "
                "to your MySQL server version</font>"))
        if not row:
            return self._send(200, self._page("<p>Item not found.</p>"))
        js = row[1].replace("\\", "\\\\").replace('"', '\\"')
        return self._send(200, self._page(
            "<script type=\"text/javascript\">var message=\"" + js + "\";</script>"
            "<p>" + row[2] + "</p>"))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
