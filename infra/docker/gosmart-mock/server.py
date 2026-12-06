#!/usr/bin/env python3
"""GoSmart Message Board (classic ASP + Access) mock — CVE-2004-1588 / CVE-2004-1589.

GOSMART_MODE:
  vuln     Forum.asp / ReplyToQuestion.asp print Category / MainMessageID raw into
           the page (XSS) and splice QuestionNumber / Category into the Access query
           (SQLi): a malformed value yields the JET "query expression" error page.
  patched  the same pages HTML-encode the reflected values, reject a non-numeric
           QuestionNumber and double quotes in Category (no error, no reflection).
  echo     not GoSmart: a catch-all 200 page echoing the decoded request URL raw
           (generic reflector) — both feeds must stay clean.
GOSMART_DIR: install dir (default /messageboard; "" = web root).
GOSMART_FIXED: comma list of Forum.asp parameters (questionnumber, category) that
  behave as patched in vuln mode — to exercise one vector at a time.
"""
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs, unquote

from mocklib import serve

MODE = os.environ.get("GOSMART_MODE", "patched")
BASE = os.environ.get("GOSMART_DIR", "/messageboard")
FIXED = {x.strip() for x in os.environ.get("GOSMART_FIXED", "").lower().split(",") if x.strip()}

PAGE = """<html><head><title>GoSmart Message Board</title></head>
<body bgcolor="#FFFFFF">
<table width="100%"><tr><td><font face="Verdana" size="2"><b>Message Board</b></font></td></tr></table>
{content}
<p><font size="1">Powered by GoSmart Message Board</font></p>
</body></html>
"""


def jet_error(script, expr):
    # Classic ASP + Jet OLE DB provider: IIS sends the provider error as a 500 page.
    return ("<font face=\"Arial\" size=2>\n<p>Microsoft JET Database Engine</font> "
            "<font face=\"Arial\" size=2>error '80040e14'</font>\n<p>\n"
            "<font face=\"Arial\" size=2>Syntax error (missing operator) in query "
            "expression '%s'.</font>\n<p>\n<font face=\"Arial\" size=2>%s</font>"
            "<font face=\"Arial\" size=2>, line 42</font>\n" % (expr, script))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode("latin-1", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Server", "Microsoft-IIS/5.0")
        self.send_header("X-Powered-By", "ASP.NET")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        # ASP Request() names are case-insensitive
        q = {k.lower(): v[0] for k, v in parse_qs(u.query, keep_blank_values=True).items()}
        path = u.path

        if MODE == "echo":
            self._send(200, PAGE.format(content="<p>You asked for " + unquote(self.path) + "</p>"))
            return

        if path.lower() == (BASE + "/forum.asp").lower():
            self.forum(path, q)
        elif path.lower() == (BASE + "/replytoquestion.asp").lower():
            self.reply(q)
        elif path.lower() in (BASE + "/", BASE + "/default.asp") or (BASE == "" and path == "/"):
            self._send(200, PAGE.format(content='<a href="Forum.asp">Enter the forum</a>'))
        else:
            self._send(404, "<html><body><h1>The page cannot be found</h1></body></html>")

    def forum(self, script, q):
        vuln = MODE == "vuln"
        qn = q.get("questionnumber")
        cat = q.get("category", "")
        if qn is not None:
            if not re.fullmatch(r"[0-9]+", qn):
                if vuln and "questionnumber" not in FIXED:
                    self._send(500, jet_error(script, "QuestionNumber = " + qn))
                else:
                    self._send(200, PAGE.format(content="<p>Invalid question number.</p>"))
                return
            shown = cat if vuln and "category" not in FIXED else html.escape(cat, quote=True)
            content = ('<p><a href="Forum.asp?Category=%s">Back to the category</a></p>'
                       '<p><b>Question #%s</b>: How do I reset my password?</p>' % (shown, qn))
            self._send(200, PAGE.format(content=content))
            return
        if cat:
            if vuln and "category" not in FIXED:
                if not re.fullmatch(r"[0-9]+", cat):
                    self._send(500, jet_error(script, "Category = " + cat))
                    return
            elif not re.fullmatch(r"[0-9]+", cat):
                self._send(200, PAGE.format(content="<p>No messages in this category.</p>"))
                return
            self._send(200, PAGE.format(content="<p>Category %s: 3 questions</p>" % cat))
            return
        self._send(200, PAGE.format(content="<p>Categories: <a href=\"Forum.asp?Category=1\">General</a></p>"))

    def reply(self, q):
        mid = q.get("mainmessageid", "")
        shown = mid if MODE == "vuln" else html.escape(mid, quote=True)
        content = ('<form method="post" action="ReplyToQuestion_Exec.asp">'
                   '<input type="hidden" name="MainMessageID" value="%s">'
                   '<textarea name="Message"></textarea><input type="submit" value="Reply"></form>' % shown)
        self._send(200, PAGE.format(content=content))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
