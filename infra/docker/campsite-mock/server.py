#!/usr/bin/env python3
"""Campsite 3.3.0 RC1 mock — g_campsiteDir file inclusion (CVE-2009-2182,
CVE-2009-2183) and list_dir.php listbasedir XSS (CVE-2009-2181).

Real code (campsite-3.3.0-rc1, implementation/site/, unchanged in 3.3.0),
reached directly, with register_globals On, before any login:

    conf/liveuser_configuration.php
        require_once($GLOBALS['g_campsiteDir'].'/include/campsite_constants.php');
    include/phorum_load.php
        require_once($GLOBALS['g_campsiteDir'].'/classes/SystemPref.php');
    admin-files/ad.php
        require_once($GLOBALS['g_campsiteDir']."/db_connect.php");
    admin-files/templates/list_dir.php
        $basedir = $Campsite['TEMPLATE_DIRECTORY'].urldecode($listbasedir);
        $handle = opendir($basedir);    // warning quotes $basedir

With register_globals, ?g_campsiteDir=X sets $GLOBALS['g_campsiteDir'] at
file scope (PHP >= 4.4.1 / 5.0.5 drop a GLOBALS[...] parameter; older ones
accept it), so the mock honours both forms.

CAMPSITE_MODE:
  vuln     PHP 5.2, register_globals On, magic_quotes_gpc Off,
           allow_url_include On, display_errors On: a data: URL runs its code,
           http:// is fetched and included, a NUL byte cuts the path
           (/etc/passwd%00 prints the file; with magic_quotes_gpc On, PHP
           turns the NUL into "\0" and only the warning remains). The
           list_dir.php opendir() warning is text-format (html_errors Off),
           so the value appears unescaped.
  nourl    as vuln with allow_url_include Off: URL wrappers refused (warning
           quoting the value); NUL byte and warnings still work.
  php53    PHP 5.3.4+ (register_globals On, allow_url_include Off): NUL bytes
           rejected, URL wrappers refused, only the include warnings remain;
           html_errors On, so the opendir() warning escapes the value.
  silent   vuln with display_errors Off: no warnings; data: still runs, the
           OOB fetch and /etc/passwd%00 still show.
  php51silent  PHP 5.1 (no data: wrapper, allow_url_fopen On) with
           display_errors Off: only the OOB fetch (and /etc/passwd%00) show it.
  patched  register_globals Off (the fix): the parameters are ignored,
           $g_campsiteDir is empty, warnings name only the fixed suffix.
  reflect  another application echoing the query string on every page, with
           a fake "require_once(" / "opendir(" text: never the suffix-joined
           value, never a real inclusion.
  honeypot answers every request with an /etc/passwd body.
CAMPSITE_DIR: install folder (default /campsite).
"""
import hashlib
import html
import os
import re
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("CAMPSITE_MODE", "patched")
DIR = os.environ.get("CAMPSITE_DIR", "/campsite").rstrip("/")
ROOT = "/var/www" + DIR

PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/bin/sh\n"
    "www-data:x:33:33:www-data:/var/www:/bin/sh\n"
)

SINKS = {
    # script: (first include suffix, its line, second include suffix)
    "/conf/liveuser_configuration.php": ("/include/campsite_constants.php", 3, "/conf/configuration.php"),
    "/include/phorum_load.php": ("/classes/SystemPref.php", 6, "/include/phorum/include/constants.php"),
    "/admin-files/ad.php": ("/db_connect.php", 2, "/classes/Input.php"),
}

SNIPPET = re.compile(r"<\?php echo md5\((\d+)\*(\d+)\);exit;\?>")


def esc(s):
    # PHP 4.4.9 / 5.1.6+ escape the "func(<arg>)" part of an HTML-format
    # (html_errors On) warning. The include warnings below quote harmless
    # values, so only php53 mode escapes them; list_dir.php models both
    # formats explicitly.
    return html.escape(s, quote=False) if MODE == "php53" else s


def warns(script, line, target, reason):
    if MODE in ("silent", "php51silent"):
        return ""
    f = ROOT + script
    t = esc(target)
    return (
        "<br />\n<b>Warning</b>:  require_once(%s) [<a href='function.require-once'>function.require-once</a>]: "
        "failed to open stream: %s in <b>%s</b> on line <b>%d</b><br />\n"
        "<br />\n<b>Fatal error</b>:  require_once() [<a href='function.require'>function.require</a>]: "
        "Failed opening required '%s' (include_path='.:/usr/share/php:/usr/share/pear') in <b>%s</b> on line <b>%d</b><br />\n"
        % (t, reason, f, line, t, f, line)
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
        return text[: m.start()] + hashlib.md5(str(int(m.group(1)) * int(m.group(2))).encode()).hexdigest()
    return text


def require(script, value):
    suffix, line, second = SINKS[script]
    target = value + suffix
    if "\x00" in target:
        if MODE == "php53":
            return warns(script, line, target.split("\x00")[0], "No such file or directory")
        target = target.split("\x00")[0]  # PHP < 5.3.4 stops at the NUL byte
        if target == "/etc/passwd":
            return PASSWD + warns(script, line, value.split("\x00")[0] + second, "No such file or directory")
        return warns(script, line, target, "No such file or directory")
    low = target.lower()
    if low.startswith("data:"):
        if MODE in ("vuln", "silent"):
            return run_included(target.split(",", 1)[1] if "," in target else "")
        if MODE == "php51silent":
            return ""  # no data: wrapper before PHP 5.2, errors hidden
        return ("<br />\n<b>Warning</b>:  require_once() [<a href='function.require-once'>function.require-once</a>]: "
                "URL file-access is disabled in the server configuration in <b>%s</b> on line <b>%d</b><br />\n"
                % (ROOT + script, line) + warns(script, line, target, "no suitable wrapper could be found"))
    if low.startswith(("http://", "https://", "ftp://")):
        if MODE in ("vuln", "silent", "php51silent"):
            body = fetch(target)
            if body is None:
                return warns(script, line, target, "HTTP request failed!")
            return run_included(body)
        return ("<br />\n<b>Warning</b>:  require_once() [<a href='function.require-once'>function.require-once</a>]: "
                "URL file-access is disabled in the server configuration in <b>%s</b> on line <b>%d</b><br />\n"
                % (ROOT + script, line) + warns(script, line, target, "no suitable wrapper could be found"))
    return warns(script, line, target, "No such file or directory")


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

        if MODE == "honeypot":
            self._send(200, PASSWD)
            return
        if MODE == "reflect":
            self._send(200, "<html><body>Page %s<br>require_once(%s) opendir(%s) skipped</body></html>"
                       % (urllib.parse.unquote(parsed.query), q.get("g_campsiteDir", [""])[0],
                          q.get("listbasedir", [""])[0]))
            return

        if not parsed.path.startswith(DIR + "/"):
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        script = parsed.path[len(DIR):]
        rg = MODE != "patched"  # register_globals

        if script in SINKS:
            value = ""
            if rg:
                value = q.get("g_campsiteDir", q.get("GLOBALS[g_campsiteDir]", [""]))[0]
            self._send(200, require(script, value))
            return

        if script == "/admin-files/templates/list_dir.php":
            f = ROOT + script
            out = ""
            if MODE not in ("silent", "php51silent"):
                out += ("<br />\n<b>Notice</b>:  Undefined variable: Campsite in <b>%s</b> on line <b>8</b><br />\n" % f)
                if rg and "listbasedir" in q:
                    base = urllib.parse.unquote(q["listbasedir"][0])
                    if MODE == "php53":
                        # html_errors On: PHP escapes the quoted argument.
                        out += ("<br />\n<b>Warning</b>:  opendir(%s) [<a href='function.opendir'>function.opendir</a>]: "
                                "failed to open dir: No such file or directory in <b>%s</b> on line <b>9</b><br />\n"
                                % (html.escape(base, quote=False), f))
                    else:
                        # html_errors Off: text-format warning, never escaped.
                        out += ("\nWarning: opendir(%s): failed to open dir: No such file or directory in %s on line 9\n"
                                % (base, f))
                else:
                    out += ("<br />\n<b>Notice</b>:  Undefined variable: listbasedir in <b>%s</b> on line <b>8</b><br />\n" % f)
                out += ("<br />\n<b>Warning</b>:  readdir(): supplied argument is not a valid Directory resource in <b>%s</b> on line <b>10</b><br />\n" % f)
            out += ('<script type="text/javascript" src="/javascript/campsite-checkbox.js"></script>\n'
                    '<FORM name="template_list" action="//templates/do_template_list_action.php" method="POST">\n')
            if MODE not in ("silent", "php51silent"):
                out += ("<br />\n<b>Fatal error</b>:  Call to a member function hasPermission() on a non-object in <b>%s</b> on line <b>146</b><br />\n" % f)
            self._send(200, out)
            return

        if script in ("/", "/index.php"):
            self._send(200, "<html><head><title>Campsite</title></head><body>Campsite</body></html>")
            return
        self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
