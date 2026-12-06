#!/usr/bin/env python3
"""ProjectButler 1.5.0 mock — pda/pda_projects.php offset file inclusion (CVE-2009-2791).

Real code (ProjectButler/pda/pda_projects.php, register_globals, line 3):

    require_once($offset."class.project.inc");

PB_MODE:
  vuln        PHP >= 5.2, allow_url_include = On, display_errors = On: a data:
              URL runs its PHP code, an http:// URL is fetched and included,
              other values give the require_once() warning + fatal error.
  nourl       PHP >= 5.2 defaults (allow_url_include = Off): URL wrappers are
              refused with errors quoting the value; nothing runs or is fetched.
  php4        PHP 4.3: no data: wrapper, http:// fetched (allow_url_fopen),
              errors name the function "main(".
  php4silent  php4 with display_errors = Off: only the OOB fetch shows it.
  php8        PHP 8 (register_globals emulated): "Uncaught Error: Failed opening
              required" fatal, URL wrappers off.
  patched     register_globals Off: offset is ignored, the script requires
              "class.project.inc" and fails on that name only.
  reflect     another application echoing the raw parameter (and a fake
              require_once( text) on every page: never "<value>class.project.inc".
PB_DIR: install folder (default /ProjectButler).
"""
import hashlib
import html
import os
import re
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("PB_MODE", "patched")
PB_DIR = os.environ.get("PB_DIR", "/ProjectButler").rstrip("/")
SCRIPT = "/var/www" + (PB_DIR or "") + "/pda/pda_projects.php"
INC = "class.project.inc"

LOGIN = (
    "<html>\n   <head>\n     <title>ProjectButler</title>\n"
    "     <link rel=stylesheet type='text/css' href='includes/pm_style.css'>\n"
    "   </head>\n  <body text='#666666'>\n  <form method=\"post\" action=\"login.php\">\n"
    "<b>ProjectButler Projektmanagement</b></form></body></html>\n"
)

SNIPPET = re.compile(r"<\?php echo md5\((\d+)\*(\d+)\);exit;\?>")


def errors(target, reason, display=True, php=5):
    if not display:
        return ""
    esc = html.escape(target, quote=False)
    if php == 4:
        return (
            "<br />\n<b>Warning</b>:  main(%s): failed to open stream: %s in <b>%s</b> on line <b>3</b><br />\n"
            "<br />\n<b>Fatal error</b>:  main(): Failed opening required '%s' "
            "(include_path='.:/usr/share/pear') in <b>%s</b> on line <b>3</b><br />\n"
            % (esc, reason, SCRIPT, esc, SCRIPT)
        )
    if php == 8:
        return (
            "<br />\n<b>Warning</b>:  require_once(%s): Failed to open stream: %s in <b>%s</b> on line <b>3</b><br />\n"
            "<br />\n<b>Fatal error</b>:  Uncaught Error: Failed opening required '%s' "
            "(include_path='.:/usr/share/php') in %s:3\nStack trace:\n#0 {main}\n  thrown in <b>%s</b> on line <b>3</b><br />\n"
            % (esc, reason, SCRIPT, esc, SCRIPT, SCRIPT)
        )
    return (
        "<br />\n<b>Warning</b>:  require_once(%s) [<a href='function.require-once'>function.require-once</a>]: "
        "failed to open stream: %s in <b>%s</b> on line <b>3</b><br />\n"
        "<br />\n<b>Fatal error</b>:  require_once() [<a href='function.require'>function.require</a>]: "
        "Failed opening required '%s' (include_path='.:/usr/share/php') in <b>%s</b> on line <b>3</b><br />\n"
        % (esc, reason, SCRIPT, esc, SCRIPT)
    )


def fetch(url):
    try:
        with urllib.request.urlopen(url, timeout=5) as r:  # allow_url_fopen / allow_url_include
            return r.read(4096).decode("latin-1", "replace")
    except Exception:
        return None


def run_included(text):
    """What PHP prints when it requires `text` (only our probe snippet is run)."""
    m = SNIPPET.search(text)
    if m:
        return text[: m.start()] + hashlib.md5(str(int(m.group(1)) * int(m.group(2))).encode()).hexdigest()
    # Any other included text is printed as-is; the script then dies further
    # down (class Project missing).
    return text + "\n<br />\n<b>Fatal error</b>:  Class 'Project' not found in <b>%s</b> on line <b>61</b><br />\n" % SCRIPT


def require(offset):
    target = offset + INC
    low = target.lower()
    php = 4 if MODE.startswith("php4") else 8 if MODE == "php8" else 5
    display = MODE != "php4silent"
    if low.startswith("data:"):
        if MODE == "vuln":
            return run_included(target.split(",", 1)[1] if "," in target else "")
        if MODE in ("nourl", "php8"):
            return (
                "<br />\n<b>Warning</b>:  require_once(): data:// wrapper is disabled in the server "
                "configuration by allow_url_include=0 in <b>%s</b> on line <b>3</b><br />\n" % SCRIPT
                + errors(target, "no suitable wrapper could be found", php=php))
        return errors(target, "No such file or directory", display, php)
    if low.startswith(("http://", "https://", "ftp://")):
        if MODE in ("vuln", "php4", "php4silent"):
            body = fetch(target)
            if body is None:
                return errors(target, "HTTP request failed!", display, php)
            return run_included(body) if display else ""
        return (
            "<br />\n<b>Warning</b>:  require_once(): URL file-access is disabled in the server "
            "configuration in <b>%s</b> on line <b>3</b><br />\n" % SCRIPT
            + errors(target, "no suitable wrapper could be found", php=php))
    return errors(target, "No such file or directory", display, php)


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
        offset = q.get("offset", [""])[0]

        if MODE == "reflect":
            # Echoes the raw value, even with a fake require_once( prefix —
            # never with "class.project.inc" appended, and never runs it.
            self._send(200, "<html><body>Unknown page %s<br>require_once(%s) skipped</body></html>"
                       % (html.escape(self.path), html.escape(offset)))
            return

        if parsed.path == PB_DIR + "/login.php":
            self._send(200, LOGIN)
            return
        if parsed.path != PB_DIR + "/pda/pda_projects.php":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return

        if MODE == "patched":
            # register_globals Off: $offset is unset, only the bare name is required.
            self._send(200, errors("", "No such file or directory"))
            return
        self._send(200, require(offset))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
