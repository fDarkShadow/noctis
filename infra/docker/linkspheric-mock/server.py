#!/usr/bin/env python3
"""Mock for CVE-2009-3510 — linkSpheric viewListing.php listID SQL injection.

Every page carries the linkSpheric generator meta tag and "Powered by
linkSpheric" footer (all modes), as the real 0.73 / 0.74 releases do.
Vuln (0.74 BETA 6): viewListing.php runs
    SELECT * FROM listings WHERE id = <listID>
with listID escaped (mysql_real_escape_string) but unquoted, 28 columns, and
prints the row's title (column 19) and description (column 20). A tiny
expression evaluator emulates MySQL for UNION SELECT rows (0x hex literals,
integers, a*b, CONCAT()); "/**/" comments count as whitespace; a column-count
mismatch or anything else gives the PHP warning + "No listing for id".
LS_FILTER=1 adds the 0.74 (BETA 1) invalid_query_string() gate: a listID with a
space, quote, backslash, "<" or ">" after its first character is redirected to
index.php before the query runs.
Patched: listID is cast to int — the UNION is cut off and -5 matches no row.
Reflect (TN): linkSpheric pages, the raw listID is echoed back unevaluated.
LS_DIR (e.g. /linkSpheric) serves the application under a sub-directory.
"""
import os
import re
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("LS_MODE", "patched")
VULN_MODE = MODE == "vuln"
FILTER = os.environ.get("LS_FILTER", "") == "1"
BASE = os.environ.get("LS_DIR", "").rstrip("/")
NCOLS = 28
TITLE, DESC = 18, 19   # 0-based: title, description
ROW = ["1"] * NCOLS
ROW[TITLE] = "Example listing"
ROW[DESC] = "An example website."
LISTINGS = {1: ROW}
HEAD = ('<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Strict//EN" '
        '"http://www.w3.org/TR/xhtml1/DTD/xhtml1-strict.dtd">\n'
        '<html xmlns="http://www.w3.org/1999/xhtml"><head>\n'
        '<meta name="author" content="Mike Deibler, Tom Mangan, dataSpheric.com" />\n'
        '<meta name="generator" content="linkSpheric version 0.74 BETA 6 GPL" />'
        ' <!-- leave this for stats -->\n<title>Directory</title></head><body>\n'
        '<div id="logo"></div><div class="content"><div class="box">\n')
FOOTER = ('<div id="footer"><p>Powered by <a href="http://dataspheric.com/services/'
          'software/ls/" style="text-decoration: none; color: #000;"><strong>link'
          '<span style="font-size: 1.3em; color: #f60;">S</span>pheric</strong></a>'
          '</p></div></div></body></html>\n')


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


def run_query(raw_id):
    q = re.sub(r"/\*.*?\*/", " ", raw_id, flags=re.S)   # comments are whitespace
    q = re.sub(r"(?:--\s|#).*", "", q, flags=re.S)
    m = re.fullmatch(r"\s*(-?\d+)\s*", q)
    if m:
        return LISTINGS.get(int(m.group(1)))
    m = re.fullmatch(r"\s*(-?\d+)\s+union\s+(?:all\s+)?select\s+(.*?)\s*", q, re.I | re.S)
    if not m:
        raise SqlError(raw_id)
    first = LISTINGS.get(int(m.group(1)))
    if first:
        return first
    cols = split_top(m.group(2))
    if len(cols) != NCOLS:
        raise SqlError("The used SELECT statements have a different number of columns")
    return [ev(c) for c in cols]


def intval(s):
    m = re.match(r"\s*(-?\d+)", s)
    return int(m.group(1)) if m else 0


def escape(s):
    return (s.replace("\\", "\\\\").replace("'", "\\'").replace('"', '\\"')
            .replace("\n", "\\n").replace("\r", "\\r").replace("\x00", "\\0"))


def invalid_query_string(s):
    return any(s.find(c) > 0 for c in (" ", "\\", "'", '"', "<", ">"))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", extra=None):
        if isinstance(body, str):
            body = body.encode("latin1", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _no_listing(self, shown, warn=False):
        w = ("<br />\n<b>Warning</b>:  mysql_num_rows(): supplied argument is not a "
             "valid MySQL result resource in <b>/var/www/viewListing.php</b> on line "
             "<b>36</b><br />\n") if warn else ""
        return self._send(200, w + HEAD + '<div class="pullout"><h1>No listing for id '
                          + shown + "</h1></div>\n" + FOOTER)

    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        if url.path in (BASE + "/", BASE + "/index.php"):
            return self._send(200, HEAD + '<h1>Directory</h1><ul><li><a href="'
                              'viewListing.php?listID=1">Example listing</a></li></ul>\n'
                              + FOOTER)
        if url.path != BASE + "/viewListing.php":
            return self._send(404, "Not found")
        q = urllib.parse.parse_qs(url.query, keep_blank_values=True)
        raw = q.get("listID", [""])[0]
        if MODE == "reflect":
            return self._no_listing(raw)
        if not VULN_MODE:
            row = LISTINGS.get(intval(raw))
            if not row:
                return self._no_listing(str(intval(raw)))
        else:
            esc = escape(raw)
            if FILTER and invalid_query_string(esc):
                return self._send(302, "", extra={"Location": "index.php"})
            try:
                row = run_query(esc)
            except SqlError:
                return self._no_listing(esc, warn=True)
            if not row:
                return self._no_listing(esc)
        return self._send(200, HEAD + '<div class="pullout"><h1>' + row[TITLE]
                          + '</h1></div>\n<dl class="view_listing"><dt>Website:</dt>'
                          '<dd><a href="' + row[20] + '">' + row[TITLE] + "</a></dd>\n"
                          "<dt>Description:</dt><dd>" + row[DESC] + "</dd>\n</dl>\n"
                          + FOOTER)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
