#!/usr/bin/env python3
"""LM Starmail Paidmail 2.0 mock — paidbanner.php ID SQLi (CVE-2009-4992) and
home.php page file inclusion (CVE-2009-4993).

The script is commercial and its source is not public. The advisory
(exploit-db 9383) gives the two sinks:
    home.php?page=[evilscript]            -> include($page)
    paidbanner.php?ID=-1+union+select+... -> "... WHERE id=$ID" (10 columns),
                                             result passed to mysql_fetch_array()
The SQL is emulated just enough for the feed's probes: a numeric ID or a
"-1 AND 1 RLIKE IF(A+B=S,1,0x28)" expression is evaluated (wrong sum -> the
regex "(" fails to compile -> query error), anything else that is not valid
SQL breaks the query and PHP prints the mysql_fetch_array() warning.

LMS_MODE:
  vuln       PHP 5, display_errors On, allow_url_include On, numeric SQL
             context: data: URLs run, http:// URLs are fetched and included.
  nourl      allow_url_include Off (PHP >= 5.2 default) and a quoted SQL
             context (id='$ID'): URL includes refused with warnings; the quoted
             boolean form is the one that toggles.
  quoteonly  a layer that rejects RLIKE expressions (no SQL run, generic page),
             but a stray quote still breaks the query: only the quote check fires.
  silent     display_errors Off, allow_url_fopen On (PHP 4): nothing in band,
             only the fetch of an http:// page value shows the inclusion.
  errpage    another app printing a mysql_fetch_array() warning on every page
             and echoing its query string: never a toggle, never a clean control.
  patched    intval($ID) and a whitelist of page names: no SQL error, no include
             of the value.
LMS_DIR: install folder (default /lm_starmail_paidmail).
"""
import hashlib
import html
import os
import re
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("LMS_MODE", "patched")
LMS_DIR = os.environ.get("LMS_DIR", "/lm_starmail_paidmail").rstrip("/")
ROOT = "/var/www/html" + LMS_DIR

HEAD = "<html><head><title> LM Starmail Paidmail </title></head><body>\n"
TAIL = "\n</body></html>"

SNIPPET = re.compile(r"<\?php echo md5\((\d+)\*(\d+)\);exit;\?>")
NUM_BOOL = re.compile(r"-1 AND 1 RLIKE IF\((\d+)\+(\d+)=(\d+),1,0x28\)")
QUO_BOOL = re.compile(r"-1' AND 1 RLIKE IF\((\d+)\+(\d+)=(\d+),1,0x28\) AND '1'='1")

FETCH_WARN = (
    "<br />\n<b>Warning</b>:  mysql_fetch_array(): supplied argument is not a valid MySQL "
    "result resource in <b>%s/paidbanner.php</b> on line <b>12</b><br />\n" % ROOT
)


def query_ok(idv):
    """True when "SELECT ... WHERE id=<ID>" (or id='<ID>') is valid SQL."""
    if MODE == "nourl":  # quoted context
        m = QUO_BOOL.fullmatch(idv)
        if m:
            return int(m.group(1)) + int(m.group(2)) == int(m.group(3))
        return idv.count("'") % 2 == 0 and "\\" not in idv
    if re.fullmatch(r"-?\d+", idv):
        return True
    m = NUM_BOOL.fullmatch(idv)
    if m:
        return int(m.group(1)) + int(m.group(2)) == int(m.group(3))
    return False


def warn(target, reason, display=True):
    if not display:
        return ""
    esc = html.escape(target, quote=False)
    return (
        "<br />\n<b>Warning</b>:  include(%s) [<a href='function.include'>function.include</a>]: "
        "failed to open stream: %s in <b>%s/home.php</b> on line <b>9</b><br />\n"
        "<br />\n<b>Warning</b>:  include() [<a href='function.include'>function.include</a>]: "
        "Failed opening '%s' for inclusion (include_path='.:/usr/share/php') in <b>%s/home.php</b> "
        "on line <b>9</b><br />\n" % (esc, reason, ROOT, esc, ROOT)
    )


def fetch(url):
    try:
        with urllib.request.urlopen(url, timeout=5) as r:
            return r.read(4096).decode("latin-1", "replace")
    except Exception:
        return None


def run_included(text):
    m = SNIPPET.search(text)
    if m:
        return text[: m.start()] + hashlib.md5(str(int(m.group(1)) * int(m.group(2))).encode()).hexdigest(), True
    return text, False


def include(page):
    """Output of include($page); (text, exited)."""
    low = page.lower()
    display = MODE != "silent"
    if low.startswith("data:"):
        if MODE == "vuln":
            return run_included(page.split(",", 1)[1] if "," in page else "")
        if MODE == "nourl":
            return (
                "<br />\n<b>Warning</b>:  include() [<a href='function.include'>function.include</a>]: "
                "data:// wrapper is disabled in the server configuration by allow_url_include=0 in "
                "<b>%s/home.php</b> on line <b>9</b><br />\n" % ROOT
                + warn(page, "no suitable wrapper could be found"), False)
        return warn(page, "No such file or directory", display), False
    if low.startswith(("http://", "https://", "ftp://")):
        if MODE in ("vuln", "silent"):
            body = fetch(page)
            if body is None:
                return warn(page, "HTTP request failed!", display), False
            return run_included(body)
        return (
            "<br />\n<b>Warning</b>:  include() [<a href='function.include'>function.include</a>]: "
            "URL file-access is disabled in the server configuration in <b>%s/home.php</b> on line "
            "<b>9</b><br />\n" % ROOT + warn(page, "no suitable wrapper could be found"), False)
    return warn(page, "No such file or directory", display), False


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode("latin-1", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parsed = urllib.parse.urlsplit(self.path)
        q = urllib.parse.parse_qs(parsed.query, keep_blank_values=True)

        if MODE == "errpage":
            self._send(200, HEAD + FETCH_WARN + "Seite %s nicht gefunden" % html.escape(urllib.parse.unquote(parsed.query)) + TAIL)
            return

        path = parsed.path
        if path in (LMS_DIR + "/", LMS_DIR + "/index.php") or (LMS_DIR and path == LMS_DIR):
            self._send(200, HEAD + "<h1>Starmail 2.0 Paidmail</h1><a href='home.php?page=start'>Start</a>" + TAIL)
            return

        if path == LMS_DIR + "/paidbanner.php":
            idv = q.get("ID", [""])[0]
            if MODE == "patched":
                self._send(200, HEAD + "<p>Banner nicht gefunden</p>" + TAIL)
                return
            if MODE == "quoteonly":
                if "RLIKE" in idv.upper():
                    self._send(200, HEAD + "<p>Banner nicht gefunden</p>" + TAIL)
                    return
                ok = "'" not in idv
            else:
                ok = query_ok(idv)
            body = HEAD + ("<p>Banner nicht gefunden</p>" if ok else ("" if MODE == "silent" else FETCH_WARN)) + TAIL
            self._send(200, body)
            return

        if path == LMS_DIR + "/home.php":
            page = q.get("page", ["start.php"])[0]
            if MODE == "patched":
                self._send(200, HEAD + "<h1>Willkommen</h1>" + TAIL)
                return
            text, exited = include(page)
            self._send(200, HEAD + text + ("" if exited else "<h1>Willkommen</h1>" + TAIL))
            return

        self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
