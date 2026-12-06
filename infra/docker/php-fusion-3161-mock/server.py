#!/usr/bin/env python3
"""PHP-Fusion 6.00.109 / 6.00.110 mock — faq.php cat_id, photogallery.php album
and register.php activate SQL injection (CVE-2005-3161, CVE-2005-3160).

vuln (6.00.109): faq.php / photogallery.php call redirect() — a bare
         header("Location") without exit — when cat_id / album is not numeric
         (or not checked at all), so the value still reaches the quoted SQL
         query. dbquery() echoes mysql_error() on a failed query. Emulated:
           * faq.php cat_id=' UNION SELECT <n>,<a>*<b>-- -  -> FAQ title is the
             product (faq_cats has 2 columns), then the dbcount() query fails
             with the column-count error;
           * photogallery.php album=' GROUP BY album_id UNION SELECT <n>,<a>*<b>,<a>*<b>,<n>,<n>,<n>,<n>-- -
             -> album title is the product (ta.* + 3 aggregates = 7 columns;
             without the GROUP BY the aggregate SELECT returns its own NULL row
             first, so the title stays empty — emulated below);
           * any other value with a quote -> the MySQL syntax error, whose
             "near '...'" part quotes the query text after the error point;
           * register.php activate=<x>' <y> -> syntax error near '<y>''.
patched (6.00.110): non-numeric cat_id / album and an activate code that is not
         32 [0-9a-z] call fallback() -> 302 to the page, empty body, no query.

maincore.php (both versions) kills the request with an empty page when a GET
value contains a double quote or a parenthesised group, so payloads arrive by
POST (extract($_REQUEST) / register_globals make them the same variables).

PF6_MODE=vuln|patched. PF6_SINKS (default "faq,album,register") limits which
pages are vulnerable in vuln mode, so each feed branch can be tested alone.
PF6_DIR (default "") is the install directory, e.g. "/files".
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

VULN_MODE = os.environ.get("PF6_MODE", "patched") == "vuln"
SINKS = {s.strip() for s in os.environ.get("PF6_SINKS", "faq,album,register").split(",") if s.strip()}
DIR = os.environ.get("PF6_DIR", "").rstrip("/")
VERSION = "6.00.109" if VULN_MODE else "6.00.110"

FAQ_UNION = re.compile(r"^[^']*' UNION SELECT (?:\d+|NULL),(\d+)\*(\d+)-- -$", re.I)
ALBUM_UNION = re.compile(
    r"^[^']*' GROUP BY album_id UNION SELECT (?:\d+|NULL),(\d+)\*(\d+),(\d+)\*(\d+),\d+,\d+,\d+,\d+-- -$", re.I
)
GET_KILL = re.compile(r"\([^>]*\"?[^)]*\)|\"")
SYNTAX = (
    "You have an error in your SQL syntax; check the manual that corresponds to your "
    "MySQL server version for the right syntax to use near '%s' at line 1"
)
COLUMNS = "The used SELECT statements have a different number of columns"

PAGE = (
    "<html><head><title>PHP-Fusion Powered Website</title>"
    "<link rel='stylesheet' href='themes/Fusion6/styles.css'></head><body>"
    "<table class='tbl-border'><tr><td>{content}</td></tr></table>"
    "<div align='center'>Powered by <a href='http://www.php-fusion.co.uk' target=_'blank'>"
    "<img src='themes/Fusion6/images/fusion.gif' alt='PHP-Fusion' border='0'></a> v6.00 "
    "&copy; 2003-2005</div></body></html>"
)


def opentable(title, body):
    return "<table class='border'><tr><td class='capmain'>%s</td></tr><tr><td class='main-body'>%s</td></tr></table>" % (title, body)


def near(value):
    """MySQL quotes the query text from the error point: here, after the quote."""
    rest = (value.split("'", 1)[1] if "'" in value else value).lstrip()
    return SYNTAX % (rest + "'")[:80]


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, location=None, ct="text/html"):
        if isinstance(body, str):
            body = body.encode("latin-1", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("X-Powered-By", "PHP/4.4.0")
        if location:
            self.send_header("Location", location)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _params(self):
        url = urlsplit(self.path)
        get = dict(parse_qsl(url.query, keep_blank_values=True))
        post = {}
        if self.command == "POST":
            n = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(n).decode("latin-1") if n else ""
            post = dict(parse_qsl(raw, keep_blank_values=True))
        return url.path, get, post

    def handle_any(self):
        path, get, post = self._params()
        if DIR and not path.startswith(DIR + "/"):
            self._send(404, "Not found", ct="text/plain")
            return
        page = path[len(DIR):]
        if page not in ("/faq.php", "/photogallery.php", "/register.php", "/index.php", "/"):
            self._send(404, "Not found", ct="text/plain")
            return
        # maincore.php "XSS" filter on $_GET only: die() with an empty page.
        if any(GET_KILL.search(v) for v in get.values()):
            self._send(200, "")
            return
        req = dict(get)
        req.update(post)
        if page == "/faq.php":
            self.faq(req)
        elif page == "/photogallery.php":
            self.album(req)
        elif page == "/register.php":
            self.register(req)
        else:
            self._send(200, PAGE.format(content=opentable("Welcome", "PHP-Fusion %s" % VERSION)))

    # faq.php ---------------------------------------------------------------
    def faq(self, req):
        if "cat_id" not in req:
            self._send(200, PAGE.format(content=opentable("FAQ", "<a href='faq.php?cat_id=1'>General</a> (2)")))
            return
        cat = req["cat_id"]
        if cat.isdigit():
            body = opentable("FAQ: General", "<b>What is this?</b><br>\nA demo site.")
            self._send(200, PAGE.format(content=body))
            return
        if not (VULN_MODE and "faq" in SINKS):
            self._send(302, "", location="faq.php")  # fallback(): exit
            return
        # redirect() without exit: the query runs anyway.
        m = FAQ_UNION.match(cat)
        if m:
            prod = int(m.group(1)) * int(m.group(2))
            body = opentable("FAQ: %d" % prod, COLUMNS + "No questions in this category.\n")
            self._send(302, PAGE.format(content=body), location="faq.php")
        elif "'" in cat:
            self._send(302, PAGE.format(content=near(cat)), location="faq.php")
        else:
            self._send(302, PAGE.format(content=""), location="faq.php")

    # photogallery.php ----------------------------------------------------------
    def album(self, req):
        if "album" not in req:
            self._send(200, PAGE.format(content=opentable("Photo Gallery", "<a href='photogallery.php?album=1'>Album</a>")))
            return
        alb = req["album"]
        if alb.isdigit():
            self._send(200, PAGE.format(content=opentable("Album: Holidays", "3 photos")))
            return
        if not (VULN_MODE and "album" in SINKS):
            self._send(302, "", location="photogallery.php")
            return
        # 6.00.109 has no isNum() check at all: the value reaches the query.
        m = ALBUM_UNION.match(alb)
        if m:
            prod = int(m.group(1)) * int(m.group(2))
            info = int(m.group(3)) * int(m.group(4))
            body = opentable("Album: %d" % prod, "<td width='75%%' valign='top'>%d</td>" % info) + COLUMNS
            self._send(200, PAGE.format(content=body))
        elif re.match(r"^[^']*' UNION SELECT ", alb, re.I):
            self._send(200, PAGE.format(content=opentable("Album: ", "<td width='75%' valign='top'></td>")))
        elif "'" in alb:
            self._send(200, PAGE.format(content=near(alb) + opentable("Album: ", "")))
        else:
            self._send(200, PAGE.format(content=opentable("Album: ", "")))

    # register.php -------------------------------------------------------------
    def register(self, req):
        if "activate" not in req:
            self._send(200, PAGE.format(content=opentable("Register", "<form name='inputform' method='post' action='register.php'>")))
            return
        act = req["activate"]
        if re.fullmatch(r"[0-9a-z]{32}", act):
            self._send(302, "", location="index.php")  # unknown code
            return
        if not (VULN_MODE and "register" in SINKS):
            self._send(302, "", location="index.php")  # 6.00.110 fallback()
            return
        if "'" in act:
            warn = "<br />\n<b>Warning</b>:  mysql_num_rows(): supplied argument is not a valid MySQL result resource in <b>/var/www/maincore.php</b> on line <b>107</b><br />\n"
            self._send(302, near(act) + warn, location="index.php")
        else:
            self._send(302, "", location="index.php")

    def do_GET(self):
        self.handle_any()

    def do_POST(self):
        self.handle_any()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
