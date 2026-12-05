#!/usr/bin/env python3
"""Joomla! YouTube Gallery (com_youtubegallery) mock — 'listid' SQL injection (CVE-2014-4960).

YouTube Gallery <= 4.1.7 accepts any listid whose leading part is an integer
(JRequest::getInt), then pastes the RAW value into getVideoListTableRow():

  SELECT ... FROM `#__youtubegallery_videolists` LEFT JOIN ...
   WHERE #__youtubegallery_videolists.id=<listid>  LIMIT 1

and prints a failed query. Later releases cast listid to (int).

The SQL engine is emulated for the shapes the feed sends:
  * a plain number                                       → gallery / "No video found"
  * 1 AND extractvalue(1,concat(0x7e,<a>*<b>))            → "XPATH syntax error: '~<a×b>'"
  * an unbalanced quote                                  → "You have an error in your
      SQL syntax ... near '<rest>  LIMIT 1' at line 1"
  * anything else that is not a number                   → generic syntax error

Modes (YG_MODE):
  vuln      raw listid, MySQL 5.1+, Joomla 2.5 die($db->stderr()) output (raw).
  j3        raw listid, MySQL 5.1+, Joomla 3 500 error page (message htmlspecialchars'd: ' → &#039;).
  mysql50   raw listid, but the database has no EXTRACTVALUE (MySQL 5.0): only the
            quote syntax error shows.
  patched   listid cast to an integer: never an SQL error.
  reflect   honeypot: echoes the raw listid inside fake XPath and "SQL syntax"
            errors without evaluating anything.
"""
import html
import os
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve  # provided by noctis/py-mock-base

MODE = os.environ.get("YG_MODE", "patched")

QUERY = ("SELECT jos_youtubegallery_videolists.id AS id, jos_youtubegallery_videolists.listname AS listname, "
         "COUNT(jos_youtubegallery_videos.listid) AS TotalVideos FROM `jos_youtubegallery_videolists` "
         "LEFT JOIN jos_youtubegallery_videos ON jos_youtubegallery_videos.listid=jos_youtubegallery_videolists.id "
         "AND jos_youtubegallery_videos.isvideo WHERE jos_youtubegallery_videolists.id=%s  LIMIT 1")
SYNTAX = ("You have an error in your SQL syntax; check the manual that corresponds to your "
          "MySQL server version for the right syntax to use near '%s' at line 1")
XPATH = re.compile(r"^\d+ AND extractvalue\(1,concat\(0x7e,(\d+)\*(\d+)\)\)$", re.I)
LISTS = {1: "Demo playlist"}

PAGE = """<!DOCTYPE html>
<html><head><meta name="generator" content="Joomla! - Open Source Content Management" />
<title>Home</title></head>
<body><div id="content">%s</div></body></html>
"""


class SqlError(Exception):
    def __init__(self, num, msg):
        super().__init__(msg)
        self.num, self.msg = num, msg


def get_int(v):
    """JRequest::getInt: leading signed integer, else 0."""
    m = re.match(r"\s*[+-]?\d+", v)
    return int(m.group(0)) if m else 0


def run_query(listid):
    if re.fullmatch(r"\s*\d+\s*", listid):
        return LISTS.get(int(listid))
    m = XPATH.match(listid)
    if m:
        if MODE == "mysql50":
            raise SqlError(1305, "FUNCTION joomla.extractvalue does not exist")
        raise SqlError(1105, "XPATH syntax error: '~%d'" % (int(m.group(1)) * int(m.group(2))))
    i = listid.find("'")
    if i >= 0:
        raise SqlError(1064, SYNTAX % (listid[i:] + "  LIMIT 1"))
    rest = re.sub(r"^\s*\d+\s*", "", listid)
    raise SqlError(1064, SYNTAX % (rest + "  LIMIT 1"))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path not in ("/", "/index.php"):
            return self._send(404, PAGE % "<h1>404 - Page not found</h1>")
        q = dict(parse_qsl(u.query, keep_blank_values=True))
        if q.get("option") != "com_youtubegallery":
            return self._send(200, PAGE % "<p>Welcome to our site.</p>")
        raw = q.get("listid", "")
        if get_int(raw) == 0:
            return self._send(200, PAGE % "<p>No video found</p>")
        if MODE == "reflect":
            return self._send(200, PAGE % (
                "<p>XPATH syntax error: '~%s'</p><p>%s</p>" % (raw, SYNTAX % raw)))
        listid = str(get_int(raw)) if MODE == "patched" else raw
        try:
            name = run_query(listid)
        except SqlError as e:
            if MODE == "j3":
                return self._send(500, PAGE % ("<h1>500 - %s</h1>" % html.escape("%d %s" % (e.num, e.msg)).replace("&#x27;", "&#039;")))
            # Joomla 2.5: die($db->stderr()) — raw message plus the query.
            return self._send(200, 'DB function failed with error number %d <br /><font color="red">%s SQL=%s</font>'
                              % (e.num, e.msg, QUERY % listid))
        if name is None:
            return self._send(200, PAGE % "<p>No video found</p>")
        return self._send(200, PAGE % ('<div class="youtubegallery"><h3>%s</h3></div>' % html.escape(name)))


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
