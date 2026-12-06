#!/usr/bin/env python3
"""TotalCalendar 2.4 mock — CVE-2009-4973 (rss.php selectedCal SQLi) and
CVE-2009-4974 (box_display.php box directory traversal).

Serves, under TC_DIR (default /TotalCalendar):
  index.php                        calendar page with the "Event calendar powered by
                                   TotalCalendar" footer
  box_display.php?box=<box>        box must end in ".htm"; the file
                                   <root>/boxes/<box> is included (PHP < 5.3.4:
                                   the path is cut at a NUL byte)
  rss.php?feedBox=Upcoming_Events&action=SwitchCal&selectedCal=<id>
                                   <id> inside a quoted string of
                                   SELECT * FROM calendars WHERE cal_id='<id>'
Database behaviour reproduced like the other quoted-string mocks (MariaDB 10.11,
errors printed as "Database error: <mysql_error>").

TC_MODE:
  vuln          errors shown; EXTRACTVALUE(1,CONCAT(0x7e,a*b)) raises
                "XPATH syntax error: '~<a*b>'"; any other text after the
                closing quote is a syntax error quoting it; the derived-table
                SLEEP(n) sleeps n s; box traversal reads files.
  vuln_noxpath  as vuln, on a server without EXTRACTVALUE (MySQL 5.0).
  vuln_blind    database errors hidden; only SLEEP(n) is observable.
  tarpit        not vulnerable: a WAF delaying every SLEEP request by 8 s;
                selectedCal escaped, box traversal refused.
  blanket       not vulnerable: every box request answers the same passwd/win.ini
                content (honeypot); SQL escaped.
  patched       selectedCal escaped (mysql_real_escape_string), box reduced to
                basename() and checked against the shipped boxes.
TC_OS: linux (default) | windows — which system files exist.
"""
import os
import posixpath
import re
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs

from mocklib import serve

MODE = os.environ.get("TC_MODE", "patched")
OS = os.environ.get("TC_OS", "linux")
DIR = os.environ.get("TC_DIR", "/TotalCalendar")
ROOT = "/var/www/html" + DIR
SQL_VULN = MODE in ("vuln", "vuln_noxpath", "vuln_blind")
SHOW_ERRORS = MODE in ("vuln", "vuln_noxpath")

PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/bin/sh\n"
    "www-data:x:33:33:www-data:/var/www:/bin/sh\n"
    "nobody:x:65534:65534:nobody:/nonexistent:/bin/sh\n"
)
WIN_INI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n[files]\r\n[Mail]\r\nMAPI=1\r\n"
if OS == "windows":
    FILES = {"c:/windows/win.ini": WIN_INI}
else:
    FILES = {"/etc/passwd": PASSWD}
BOXES = {"upcoming.htm": "<div class=\"box\"><b>Upcoming events</b><br>No events.</div>",
         "today.htm": "<div class=\"box\"><b>Today</b><br>No events.</div>"}
for name, body in BOXES.items():
    if OS == "windows":
        FILES[("c:" + ROOT + "/boxes/" + name).lower()] = body
    else:
        FILES[ROOT + "/boxes/" + name] = body

HEAD = "<html><head><title>{}</title></head><body>\n"
FOOTER = ("<div class=\"footer\"><a href=\"http://www.sweetphp.com\">Event calendar powered by "
          "TotalCalendar</a> 2.4</div>\n</body></html>\n")
CALENDARS = {"1": "Main calendar"}

XV_RE = re.compile(r"^\s*AND\s+extractvalue\(1,concat\(0x7e,(\d+)\*(\d+)\)\)\s+AND\s+'x'='x$", re.I)
SLEEP_RE = re.compile(r"^\s*OR\s+\(\s*SELECT\s+\*\s+FROM\s+\(\s*SELECT\s*\(\s*SLEEP\s*\(\s*(\d+)\s*\)\s*\)\s*\)\s*\w+\s*\)\s+AND\s+'x'='x$", re.I)


def run_query(cal):
    """(error or None, rows) for SELECT * FROM calendars WHERE cal_id='<cal>'."""
    if "'" not in cal:
        return None, [CALENDARS[cal]] if cal in CALENDARS else []
    rest = cal[cal.index("'") + 1:]
    m = XV_RE.match(rest)
    if m:
        if MODE == "vuln_noxpath":
            return "FUNCTION totalcal.extractvalue does not exist", []
        return f"XPATH syntax error: '~{int(m.group(1)) * int(m.group(2))}'", []
    s = SLEEP_RE.match(rest)
    if s:
        time.sleep(min(int(s.group(1)), 15))
        return None, []
    return ("You have an error in your SQL syntax; check the manual that corresponds to your "
            f"MariaDB server version for the right syntax to use near '{(rest + chr(39))[:80]}' "
            "at line 1"), []


def lookup(path):
    p = path.replace("\\", "/")
    if OS == "windows":
        key = "c:" + posixpath.normpath("/" + p.lower()[2:].lstrip("/"))
    else:
        key = posixpath.normpath("/" + p.lstrip("/"))
    return FILES.get(key)


def rss(body_items):
    return ("<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?>\n<rss version=\"2.0\"><channel>"
            "<title>TotalCalendar - Upcoming Events</title><link>http://localhost" + DIR + "/</link>"
            + body_items + "</channel></rss>\n")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=ISO-8859-1"):
        if isinstance(body, str):
            body = body.encode("latin-1", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        qs = parse_qs(url.query, keep_blank_values=True)
        d, _, page = url.path.rpartition("/")
        if d != DIR:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        if page in ("", "index.php"):
            self._send(200, HEAD.format("TotalCalendar") + "<table class=\"calendar\"><tr><td>December 2009</td></tr></table>\n" + FOOTER)
        elif page == "box_display.php":
            self._box(qs.get("box", [""])[0])
        elif page == "rss.php":
            self._rss(qs.get("selectedCal", [""])[0])
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()

    def _box(self, box):
        out = HEAD.format("TotalCalendar")
        if MODE == "blanket":
            self._send(200, out + (WIN_INI if OS == "windows" else PASSWD) + FOOTER)
            return
        if not box.endswith(".htm"):
            self._send(200, out + "Invalid box.\n" + FOOTER)
            return
        if MODE in ("patched", "tarpit"):
            name = posixpath.basename(box.replace("\\", "/"))
            content = BOXES.get(name) if "\0" not in name else None
            self._send(200, out + (content if content is not None else "Box not found.\n") + FOOTER)
            return
        filename = ROOT + "/boxes/" + box.split("\0")[0]   # PHP < 5.3.4 cuts at NUL
        content = lookup(filename)
        if content is None:
            fn = filename.replace("\0", "\\0")
            out += ("<br />\n<b>Warning</b>:  include(" + fn + ") [<a href='function.include'>function.include</a>]: "
                    "failed to open stream: No such file or directory in <b>" + ROOT + "/box_display.php</b> on line <b>12</b><br />\n")
        else:
            out += content
        self._send(200, out + FOOTER)

    def _rss(self, cal):
        if MODE == "tarpit" and "SLEEP" in cal.upper():
            time.sleep(8)
        if not SQL_VULN:
            cal = cal.replace("\\", "\\\\").replace("'", "\\'")
            rows = [CALENDARS[cal]] if cal in CALENDARS else []
            err = None
        else:
            err, rows = run_query(cal)
        if err:
            self._send(200, ("<b>Database error:</b> " + err + "\n") if SHOW_ERRORS else rss(""),
                       "text/html; charset=ISO-8859-1" if SHOW_ERRORS else "text/xml")
            return
        items = "".join(f"<item><title>{r}: no upcoming events</title></item>" for r in rows)
        self._send(200, rss(items), "text/xml")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
