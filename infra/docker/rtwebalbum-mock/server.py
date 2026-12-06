#!/usr/bin/env python3
"""Mock for CVE-2009-1910 — RTWebalbum < 1.0.574 index.php AlbumId SQL injection.

index.php without AlbumId shows the home page (album links ?AlbumId=<n> and the
SourceForge project link in the footer). With AlbumId <> 0 it runs
    SELECT * FROM pictures WHERE AlbumID=<AlbumId> order by ID
(5 columns: ID, AlbumID, Name, Description, FileName) and renders the rows as
picArray[] JavaScript entries and the <div id="descrp"> / <div id="descrp2">
picture name / description, echoing AlbumId itself unescaped in image paths,
like the real index1.tpl. A tiny evaluator emulates MySQL/MariaDB for the
values the feed sends: integers, "<n> AND <a>=<b>", and
"<n> UNION SELECT <5 exprs>-- -" (0x hex literals, integers, a*b, CONCAT());
anything else is an SQL error, which the real page swallows (no rows).

RTW_MODE:
  vuln     — AlbumId spliced unquoted (1.0.462 / 1.0.572)
  patched  — 1.0.574: is_numeric($AlbumId) checked before the query
  reflect  — TN: AlbumId echoed into the picture name unevaluated, no SQL
RTW_DIR   — serve the application under a sub-directory (e.g. /rtwebalbum)
RTW_COLS  — column count of the pictures table (default 5); another value makes
            the UNION fail so only the boolean differential can fire
RTW_EMPTY — "1": the linked album has no pictures (boolean pair cannot fire)
"""
import html
import os
import re
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("RTW_MODE", "patched")
BASE = os.environ.get("RTW_DIR", "").rstrip("/")
COLS = int(os.environ.get("RTW_COLS", "5"))
EMPTY = os.environ.get("RTW_EMPTY", "") == "1"
ALBUMS = {3: "Wakacje"}
PICTURES = {} if EMPTY else {3: [(1, 3, "Morze", "Zachod slonca", "morze.jpg"),
                                 (2, 3, "Gory", "Tatry", "gory.jpg")]}

FOOTER = ('<a href="http://sourceforge.net/projects/rtwebalbum/">'
          'http://sourceforge.net/projects/rtwebalbum/</a>')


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


def pictures(raw):
    """Rows of SELECT * FROM pictures WHERE AlbumID=<raw> order by ID."""
    m = re.fullmatch(r"\s*(-?\d+)\s*", raw)
    if m:
        return PICTURES.get(int(m.group(1)), [])
    m = re.fullmatch(r"\s*(-?\d+)\s+and\s+(-?\d+)\s*=\s*(-?\d+)\s*", raw, re.I)
    if m:
        return PICTURES.get(int(m.group(1)), []) if m.group(2) == m.group(3) else []
    # "<n> UNION SELECT <exprs>-- -" ("-- " comments out " order by ID")
    m = re.fullmatch(r"\s*(-?\d+)\s+union\s+(?:all\s+)?select\s+(.+?)\s*--\s.*", raw, re.I | re.S)
    if m:
        cols = split_top(m.group(2))
        if len(cols) != COLS:
            raise SqlError("The used SELECT statements have a different number of columns")
        vals = [ev(c) for c in cols]
        return PICTURES.get(int(m.group(1)), []) + [tuple(vals[:5])]
    raise SqlError(raw)


def page(body):
    return ('<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Strict//EN">\n'
            "<html><head><title>My Web Album</title></head>\n"
            '<body bgcolor="black"><table width="940px" border="1">\n'
            '<tr><td class="content"><ul><li><a href="index.php">:: Start</a></li>\n'
            + "".join('<li><a href="?AlbumId=%d">:: %s</a></li>\n' % (i, n) for i, n in ALBUMS.items())
            + "</ul></td>\n" + body
            + '<tr><td class="stopka2">&copy; 2007 Rafal Kucharski ' + FOOTER + "</td></tr>\n"
            "</table></body></html>\n")


def album_page(album_id, rows):
    js = "".join('\tpicArray[%d] = "%s";\n\tpicNameArray[%d] = "%s";\n'
                 % (i, r[4].replace(".jpg", "_th.jpg"), i, r[2]) for i, r in enumerate(rows))
    first = rows[0] if rows else ("", "", "", "", "")
    return ('<script type="text/javascript">\n\tpicArray = new Array(%d);\n%s'
            "\tfunction chimage(nr) { img.src = 'images/albums/%s/'+picArrAct[nr]; }\n"
            "</script>\n"
            '<td class="imgtitle"><div id="descrp">%s</div>\n<div id="descrp2">%s</div></td>\n'
            '<td><img src="images/albums/%s/%s" id="thephoto"></td></tr>\n'
            % (len(rows), js, album_id, first[2], first[3], album_id, first[4]))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        if isinstance(body, str):
            body = body.encode("utf-8", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path, _, query = self.path.partition("?")
        if path not in (BASE + "/index.php", BASE + "/"):
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        qs = urllib.parse.parse_qs(query, keep_blank_values=True)
        album_id = qs.get("AlbumId", ["0"])[0]
        try:
            is_zero = int(float(album_id)) == 0
        except ValueError:
            # PHP 5 "<string> <> 0" compares the leading number
            lead = re.match(r"\s*-?\d+", album_id)
            is_zero = not lead or int(lead.group(0)) == 0
        if is_zero:
            self._send(200, page("<td>Welcome</td></tr>\n"))
            return
        rows = []
        if MODE == "vuln":
            try:
                rows = pictures(album_id)
            except SqlError:
                rows = []
        elif MODE == "patched":
            if re.fullmatch(r"\s*[+-]?(\d+(\.\d*)?|\.\d+)([eE][+-]?\d+)?", album_id):
                rows = PICTURES.get(int(float(album_id)), [])
        elif MODE == "reflect":
            rows = [(0, 0, html.escape(album_id), album_id, "x.jpg")]
        self._send(200, page(album_page(album_id, rows)))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
