#!/usr/bin/env python3
"""openUrgence Vaccin 1.03 mock — register_globals file inclusions.

  CVE-2010-1467  gen/obj/<table>.class.php?path_om=<x>   (remote file inclusion)
  CVE-2010-1466  scr/soustab.php?dsn[phptype]=<x>        (directory traversal)

openUrgence Vaccin is an openMairie 2.x/3.x application. Its source is no
longer published; the include lines below are the openMairie 2.x/3.x shapes
the advisory (exploit-db 12193) and the openMairie sibling advisories point to:

    gen/obj/collectivite.class.php (and the 9 other generated classes):
        include ($path_om."dbformdyn.class.php");
    scr/soustab.php:
        include ("../sql/".$dsn['phptype']."/".$obj.".inc");

OU_MODE:
  vuln     PHP 5.2, register_globals On, allow_url_include On, display_errors
           On: a data: URL runs its PHP code, an http:// URL is fetched and
           run, a NUL byte cuts the path (< 5.3.4), include warnings are shown.
  nourl    PHP 5.2 defaults (allow_url_include Off): URL wrappers refused, the
           NUL byte still cuts the path (/etc/passwd%00 is read).
  php8     register_globals emulated on PHP 8: no URL wrappers, a path with a
           NUL byte is a fatal ValueError, plain paths give "Failed to open
           stream" warnings naming the path.
  silent   PHP 5.1 with display_errors Off and open_basedir set to the
           application folder: http:// URLs are fetched (allow_url_fopen), system
           files are refused and nothing else shows — only OOB sees it.
  patched  register_globals Off: path_om and dsn[] from the query are ignored.
  blanket  a tarpit printing /etc/passwd on every request of these scripts —
           the feeds' absent-file controls must keep it from being reported.
  reflect  another application echoing the raw query on every page (with a
           fake "include(" prefix) without including it.
OU_OS:  linux (default, /etc/passwd) | windows (c:/windows/win.ini only)
OU_DIR: install folder (default /openurgence_vaccin; "" = web root).
"""
import hashlib
import html
import os
import posixpath
import re
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("OU_MODE", "patched")
OS = os.environ.get("OU_OS", "linux")
DIR = os.environ.get("OU_DIR", "/openurgence_vaccin").rstrip("/")
WIN = OS == "windows"
APP = ("c:/inetpub/wwwroot" if WIN else "/var/www") + DIR
CLASSES = ["collectivite", "injection", "utilisateur", "droit", "laboratoire", "vaccin",
           "effetsecondaire", "medecin", "individu", "profil"]
OM_SUFFIX = "dbformdyn.class.php"

PASSWD = ("root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/bin/sh\n"
          "www-data:x:33:33:www-data:/var/www:/bin/sh\n")
WIN_INI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n[files]\r\n"
FILES = {"c:/windows/win.ini": WIN_INI} if WIN else {"/etc/passwd": PASSWD}

INDEX = ("<html><head><title>Open Urgence Vaccin</title></head><body>"
         "<div id=\"titre\">Open Urgence Vaccin</div>"
         "<div id=\"version\">Version&nbsp;1.03</div></body></html>\n")
SNIPPET = re.compile(r"<\?php echo md5\((\d+)\*(\d+)\);exit;\?>")


def resolve(path, cwd):
    """Key of the file PHP would open for `path` (relative to cwd)."""
    p = path.replace("\\", "/")
    if WIN:
        low = p.lower()
        if low.startswith("c:"):
            low = low[2:]
        elif not low.startswith("/"):
            low = cwd[2:].lower() + "/" + low
        return "c:" + posixpath.normpath("/" + low.lstrip("/"))
    if not p.startswith("/"):
        p = cwd + "/" + p
    return posixpath.normpath("/" + p.lstrip("/"))


def warn(fn, target, script, line, reason="No such file or directory"):
    esc = html.escape(target, quote=False)
    if MODE == "php8":
        return ("<br />\n<b>Warning</b>:  %s(%s): Failed to open stream: %s in <b>%s</b> on line <b>%d</b><br />\n"
                "<br />\n<b>Warning</b>:  %s(): Failed opening '%s' for inclusion (include_path='.:/usr/share/php') "
                "in <b>%s</b> on line <b>%d</b><br />\n" % (fn, esc, reason, script, line, fn, esc, script, line))
    return ("<br />\n<b>Warning</b>:  %s(%s) [<a href='function.%s'>function.%s</a>]: failed to open stream: %s "
            "in <b>%s</b> on line <b>%d</b><br />\n"
            "<br />\n<b>Warning</b>:  %s() [<a href='function.include'>function.include</a>]: Failed opening '%s' "
            "for inclusion (include_path='.:/usr/share/php') in <b>%s</b> on line <b>%d</b><br />\n"
            % (fn, esc, fn, fn, reason, script, line, fn, esc, script, line))


def run_php(text):
    m = SNIPPET.search(text)
    if m:
        return text[:m.start()] + hashlib.md5(str(int(m.group(1)) * int(m.group(2))).encode()).hexdigest(), True
    return text, False


def fetch(url):
    try:
        with urllib.request.urlopen(url, timeout=5) as r:
            return r.read(4096).decode("latin-1", "replace")
    except Exception:
        return None


def include(target, cwd, script, line):
    """Output of PHP's include(target); second value True when exit() ran."""
    show = MODE != "silent"
    low = target.lower()
    if low.startswith("data:"):
        if MODE == "vuln":
            return run_php(target.split(",", 1)[1] if "," in target else "")
        if MODE in ("nourl", "php8"):
            return ("<br />\n<b>Warning</b>:  include(): data:// wrapper is disabled in the server configuration "
                    "by allow_url_include=0 in <b>%s</b> on line <b>%d</b><br />\n" % (script, line)
                    + warn("include", target, script, line, "no suitable wrapper could be found")), False
        return "", False
    if low.startswith(("http://", "https://", "ftp://")):
        if MODE in ("vuln", "silent"):
            body = fetch(target)
            if body is None:
                return (warn("include", target, script, line, "HTTP request failed!") if show else ""), False
            out, done = run_php(body)
            return (out if show else ""), done
        return ("<br />\n<b>Warning</b>:  include(): URL file-access is disabled in the server configuration "
                "in <b>%s</b> on line <b>%d</b><br />\n" % (script, line)
                + warn("include", target, script, line, "no suitable wrapper could be found")), False
    if "\0" in target:
        if MODE == "php8":
            return ("<br />\n<b>Fatal error</b>:  Uncaught ValueError: include(): Argument #1 ($filename) must not "
                    "contain any null bytes in %s:%d\n" % (script, line)), True
        target = target.split("\0")[0]  # PHP < 5.3.4: the C string ends at the NUL byte
    key = resolve(target, cwd)
    if MODE == "silent" and not key.startswith(APP.lower() if WIN else APP):
        return "", False  # open_basedir refuses it; the warning is hidden
    content = FILES.get(key)
    if content is not None:
        return content, False
    return (warn("include", target, script, line) if show else ""), False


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
        parts = urllib.parse.urlsplit(self.path)
        q = dict(urllib.parse.parse_qsl(parts.query, keep_blank_values=True))
        path = parts.path
        if MODE == "reflect":
            raw = urllib.parse.unquote(parts.query)
            self._send(200, "<html><body>Unknown page %s<br>include(%s) skipped</body></html>"
                       % (html.escape(path), html.escape(raw)))
            return
        if path in (DIR + "/", DIR + "/index.php"):
            self._send(200, INDEX)
            return
        cls = None
        for c in CLASSES:
            if path == DIR + "/gen/obj/%s.class.php" % c:
                cls = c
        if cls is None and path != DIR + "/scr/soustab.php":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        if MODE == "blanket":
            self._send(200, "<html><body>" + PASSWD + "</body></html>")
            return
        if cls:
            script = APP + "/gen/obj/%s.class.php" % cls
            path_om = "" if MODE == "patched" else q.get("path_om", "")
            out, done = include(path_om + OM_SUFFIX, APP + "/gen/obj", script, 3)
            if not done and MODE != "silent":
                out += ("<br />\n<b>Fatal error</b>:  Class 'dbForm' not found in <b>%s</b> on line <b>5</b><br />\n"
                        % script)
            self._send(200, out)
            return
        # scr/soustab.php
        script = APP + "/scr/soustab.php"
        phptype = "pgsql" if MODE == "patched" else q.get("dsn[phptype]", "pgsql")
        obj = q.get("obj", "")
        out, _ = include("../sql/" + phptype + "/" + obj + ".inc", APP + "/scr", script, 41)
        self._send(200, "<html><head><title>Open Urgence Vaccin</title></head><body>" + out + "</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
