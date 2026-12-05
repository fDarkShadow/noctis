#!/usr/bin/env python3
"""Outreach Project Tool (OPT) 1.2.7 mock — CRM_path file inclusion (CVE-2009-4082).

Real code (opt/forums/Forum_Include/index.php, OPT 1.2.7 MAX, line 10 — the
first statement of the file, nothing loaded before it):

    <?
    # Forum browsing
    ...
      include "$CRM_path/forums/Forum_Include/forum_admin.inc";

      if ($parent)
      { ...
      }
      else
      { ...
        $result=crm_run_query($sql);     // line 56, defined in OPT_lib.php

With register_globals On, ?CRM_path=<x> includes "<x>/forums/Forum_Include/
forum_admin.inc". OPT's own register_globals emulation lives in
include/general.php, which this page never loads: with register_globals Off
$CRM_path is empty and the include path is a fixed "/forums/...".

OPT_MODE:
  vuln        PHP >= 5.2, register_globals and allow_url_include On,
              display_errors On: a data: URL runs its PHP code, an http:// URL
              is fetched and included, other values give include() warnings.
  nourl       PHP >= 5.2 defaults (allow_url_include = Off): URL wrappers are
              refused with a warning quoting the value; nothing runs or is fetched.
  php4        PHP 4.3: no data: wrapper, http:// fetched (allow_url_fopen),
              warnings name the function "main(".
  php4silent  php4 with display_errors = Off: only the OOB fetch shows it.
  patched     register_globals Off (OPT itself runs fine so): CRM_path is
              ignored, the include of "/forums/Forum_Include/forum_admin.inc"
              fails with the same warnings, then a fatal error; nothing runs.
  reflect     another application echoing the raw parameter (and a fake
              include( text) on every page: never "<value>/forums/...".
OPT_DIR: install folder (default /opt).
"""
import hashlib
import html
import os
import re
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("OPT_MODE", "patched")
OPT_DIR = os.environ.get("OPT_DIR", "/opt").rstrip("/")
PAGE = OPT_DIR + "/forums/Forum_Include/index.php"
SCRIPT = "/var/www/html" + PAGE
SUFFIX = "/forums/Forum_Include/forum_admin.inc"

SNIPPET = re.compile(r"<\?php echo md5\((\d+)\*(\d+)\);exit;\?>")


def fatal(php4=False, display=True):
    if not display:
        return ""
    if php4:
        return ("<br />\n<b>Fatal error</b>:  Call to undefined function:  crm_run_query() "
                "in <b>%s</b> on line <b>56</b><br />\n" % SCRIPT)
    return ("<br />\n<b>Fatal error</b>:  Call to undefined function crm_run_query() "
            "in <b>%s</b> on line <b>56</b><br />\n" % SCRIPT)


def warn(target, reason, display=True, php4=False):
    if not display:
        return ""
    esc = html.escape(target, quote=False)
    if php4:
        return (
            "<br />\n<b>Warning</b>:  main(%s): failed to open stream: %s in <b>%s</b> on line <b>10</b><br />\n"
            "<br />\n<b>Warning</b>:  main(): Failed opening '%s' for inclusion "
            "(include_path='.:/usr/share/pear') in <b>%s</b> on line <b>10</b><br />\n"
            % (esc, reason, SCRIPT, esc, SCRIPT)
        )
    return (
        "<br />\n<b>Warning</b>:  include(%s) [<a href='function.include'>function.include</a>]: failed to open stream: %s in <b>%s</b> on line <b>10</b><br />\n"
        "<br />\n<b>Warning</b>:  include() [<a href='function.include'>function.include</a>]: Failed opening '%s' for inclusion "
        "(include_path='.:/usr/share/php') in <b>%s</b> on line <b>10</b><br />\n"
        % (esc, reason, SCRIPT, esc, SCRIPT)
    )


def fetch(url):
    try:
        with urllib.request.urlopen(url, timeout=5) as r:  # allow_url_fopen / allow_url_include
            return r.read(4096).decode("latin-1", "replace")
    except Exception:
        return None


def run_included(text):
    """What PHP prints when it includes `text` (only our probe snippet is run)."""
    m = SNIPPET.search(text)
    if m:
        out = text[: m.start()]
        return out + hashlib.md5(str(int(m.group(1)) * int(m.group(2))).encode()).hexdigest(), True
    return text, False


def include(crm_path):
    """Output of `include "$CRM_path/forums/Forum_Include/forum_admin.inc"`; (text, exited)."""
    target = crm_path + SUFFIX
    low = target.lower()
    php4 = MODE.startswith("php4")
    display = MODE != "php4silent"
    if low.startswith("data:"):
        if MODE == "vuln":
            payload = target.split(",", 1)[1] if "," in target else ""
            return run_included(payload)
        if MODE == "nourl":
            return (
                "<br />\n<b>Warning</b>:  include() [<a href='function.include'>function.include</a>]: "
                "data:// wrapper is disabled in the server configuration by allow_url_include=0 in <b>%s</b> on line <b>10</b><br />\n"
                % SCRIPT + warn(target, "no suitable wrapper could be found"), False)
        return warn(target, "No such file or directory", display, php4), False
    if low.startswith(("http://", "https://", "ftp://")):
        if MODE in ("vuln", "php4", "php4silent"):
            body = fetch(target)
            if body is None:
                return warn(target, "HTTP request failed!", display, php4), False
            return run_included(body)
        return (
            "<br />\n<b>Warning</b>:  include() [<a href='function.include'>function.include</a>]: "
            "URL file-access is disabled in the server configuration in <b>%s</b> on line <b>10</b><br />\n"
            % SCRIPT + warn(target, "no suitable wrapper could be found"), False)
    return warn(target, "No such file or directory", display, php4), False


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
        crm_path = q.get("CRM_path", [""])[0]

        if MODE == "reflect":
            # Echoes the raw value, even with a fake include( prefix — never
            # with the forum_admin.inc suffix appended, and never runs it.
            self._send(200, "<html><body>Unknown page %s<br>include(%s) skipped</body></html>"
                       % (html.escape(self.path), html.escape(crm_path)))
            return

        if parsed.path != PAGE:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return

        if MODE == "patched":
            # register_globals Off: $CRM_path is unset, the request value is ignored.
            self._send(200, warn(SUFFIX, "No such file or directory") + fatal())
            return

        text, exited = include(crm_path)
        if exited:
            self._send(200, text)
            return
        self._send(200, text + fatal(MODE.startswith("php4"), MODE != "php4silent"))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
