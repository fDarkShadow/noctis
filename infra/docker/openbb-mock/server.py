#!/usr/bin/env python3
"""OpenBB (Open Bulletin Board) 1.0.8 mock — read.php TID SQL injection
(CVE-2005-1612) and member.php reverse reflected XSS (CVE-2005-1613).

read.php puts TID unquoted into `SELECT ... FROM topics WHERE id = $TID`; on a
database error OpenBB's errorcheck() prints an "OpenBB SQL" page with
mysql_error() and the query, then exits. member.php?action=list writes the raw
reverse parameter into its paging links (action, page, sortorder, perpage,
reverse — in that order). The error texts are what MariaDB 10.11 answers
behind a reconstructed errorcheck()/read.php sink.

OPENBB_MODE:
  vuln         1.0.8 on MySQL >= 5.1: syntax error quoting the text from the
               quote; TID=N AND extractvalue(1,concat(0x7e,A*B)) -> XPATH error '~<A*B>'
  mysql50      1.0.8 on MySQL 5.0 (no EXTRACTVALUE): syntax error only
  magicquotes  1.0.8 on MySQL >= 5.1 with magic_quotes_gpc=On: request values are
               addslashes()-ed (\' and \" come back), still injectable / reflected
  xssonly      read.php fixed (TID floored), member.php still vulnerable
  patched      TID floored, reverse cast to int: clean pages, same 1.0.8 footer
  alwayserror  every read.php page (the control too) prints an OpenBB SQL syntax
               error echoing TID, member.php escaped — must stay clean
  echo         every path answers 200 with the raw and URL-decoded request
               line — must stay clean
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("OPENBB_MODE", "patched")
FOOTER = ('<br>Powered by <a href="http://www.openbb.com/" target="_blank">'
          "Open Bulletin Board</a> 1.0.8<br>")
ERR_HEAD = ('<font face="verdana" size="5">OpenBB SQL</font><br><br><font face="verdana" '
            'size="2">An Error has occured, please contact the system administrator.</font>'
            '<br><br><br><hr><font face="verdana" size="1">')
QUERY = "SELECT forumid, pollid, description, locked FROM topics WHERE id = %s"
SYNTAX = ("You have an error in your SQL syntax; check the manual that corresponds to "
          "your MySQL server version for the right syntax to use near '%s' at line 1")
EV_RE = re.compile(r"^\d+ AND extractvalue\(1,concat\(0x7e,(\d+)\*(\d+)\)\)$")


def page(body):
    return "<html><head><title>OpenBB Forums</title></head><body>%s%s</body></html>" % (body, FOOTER)


def sql_error(msg, tid):
    return ERR_HEAD + msg + "<br>Query:<br>" + QUERY % tid + "</font>"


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

    def _read(self, qs):
        tid = qs.get("TID", [""])[0]
        if MODE == "alwayserror":
            self._send(200, sql_error(SYNTAX % tid[:80], tid))
            return
        if MODE in ("patched", "xssonly") or re.fullmatch(r"\d+", tid):
            self._send(200, page("Topic not found."))
            return
        ev = EV_RE.match(tid)
        if ev and MODE in ("vuln", "magicquotes"):
            prod = int(ev.group(1)) * int(ev.group(2))
            self._send(200, sql_error("XPATH syntax error: '~%d'" % prod, tid))
        elif ev:
            self._send(200, sql_error("FUNCTION obb.extractvalue does not exist", tid))
        elif "'" in tid:
            start = tid.index("'")
            if start and tid[start - 1] == "\\":
                start -= 1  # MariaDB quotes from the backslash: near '\'NOCTIS...'
            self._send(200, sql_error(SYNTAX % tid[start:][:80], tid))
        else:
            self._send(200, sql_error("Unknown column '%s' in 'where clause'" % tid, tid))

    def _members(self, qs):
        def g(k, d):
            return qs.get(k, [d])[0]
        page_no = int(g("page", "1") or 1) if g("page", "1").isdigit() else 1
        sortorder, perpage, reverse = g("sortorder", "username"), g("perpage", "25"), g("reverse", "0")
        if MODE in ("patched", "alwayserror"):
            sortorder = sortorder.replace("&", "&amp;").replace('"', "&quot;").replace("<", "&lt;").replace(">", "&gt;")
            perpage = str(int(perpage)) if perpage.isdigit() else "0"
            reverse = str(int(reverse)) if reverse.isdigit() else "0"
        links = ""
        if page_no > 1:
            links = ('<a href="member.php?action=list&page=%d&sortorder=%s&perpage=%s&reverse=%s">'
                     "&lt;</a> &nbsp;&nbsp; " % (page_no - 1, sortorder, perpage, reverse))
        self._send(200, page("Member list " + links))

    def do_GET(self):
        parts = urlsplit(self.path)
        if MODE == "echo":
            line = "%s %s" % (self.command, self.path)
            self._send(200, "<pre>%s\n%s</pre>" % (line, unquote(line)))
            return
        qs = parse_qs(parts.query, keep_blank_values=True)
        if MODE == "magicquotes":
            def addslashes(v):
                return v.replace("\\", "\\\\").replace("'", "\\'").replace('"', '\\"')
            qs = {k: [addslashes(v) for v in vs] for k, vs in qs.items()}
        if parts.path == "/read.php":
            self._read(qs)
        elif parts.path == "/member.php" and qs.get("action", [""])[0] == "list":
            self._members(qs)
        elif parts.path in ("/", "/index.php"):
            self._send(200, page("Forum index"))
        else:
            self._send(404, "Not found", "text/plain")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
