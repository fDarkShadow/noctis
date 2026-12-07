#!/usr/bin/env python3
"""openMairie openComInterne 1.01 mock — scr/soustab.php?dsn[phptype]=<x> (CVE-2010-1936).

openComInterne is an openMairie 2.x application; its source is no longer
published. The include line below is the openMairie 2.x shape the advisory points to:

    scr/soustab.php:  include ("../sql/".$dsn['phptype']."/".$obj.".inc");

OC_MODE:
  vuln     PHP 5.2, register_globals On, display_errors On: a NUL byte cuts the
           path (< 5.3.4), include warnings are shown.
  php8     register_globals emulated on PHP 8: a path with a NUL byte is a fatal
           ValueError, plain paths give "Failed to open stream" warnings.
  patched  register_globals Off: dsn[] from the query is ignored.
  blanket  a tarpit printing /etc/passwd on every request of the script.
  reflect  another application echoing the raw query (fake "include(" prefix).
OC_DIR: install folder (default /opencominterne; "" = web root).
"""
import html
import os
import posixpath
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("OC_MODE", "patched")
DIR = os.environ.get("OC_DIR", "/opencominterne").rstrip("/")
APP = "/var/www" + DIR
PASSWD = ("root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/bin/sh\n"
          "www-data:x:33:33:www-data:/var/www:/bin/sh\n")
INDEX = ("<html><head><title>Open ComInterne</title></head><body>"
         "<div id=\"titre\">Open ComInterne</div></body></html>\n")


def warn(target, script, line):
    esc = html.escape(target, quote=False)
    if MODE == "php8":
        return ("<br />\n<b>Warning</b>:  include(%s): Failed to open stream: No such file or directory in <b>%s</b> "
                "on line <b>%d</b><br />\n<br />\n<b>Warning</b>:  include(): Failed opening '%s' for inclusion "
                "(include_path='.:/usr/share/php') in <b>%s</b> on line <b>%d</b><br />\n"
                % (esc, script, line, esc, script, line))
    return ("<br />\n<b>Warning</b>:  include(%s) [<a href='function.include'>function.include</a>]: failed to open "
            "stream: No such file or directory in <b>%s</b> on line <b>%d</b><br />\n<br />\n<b>Warning</b>:  "
            "include() [<a href='function.include'>function.include</a>]: Failed opening '%s' for inclusion "
            "(include_path='.:/usr/share/php') in <b>%s</b> on line <b>%d</b><br />\n"
            % (esc, script, line, esc, script, line))


def include(target, cwd, script, line):
    if "\0" in target:
        if MODE == "php8":
            return ("<br />\n<b>Fatal error</b>:  Uncaught ValueError: include(): Argument #1 ($filename) must not "
                    "contain any null bytes in %s:%d\n" % (script, line))
        target = target.split("\0")[0]  # PHP < 5.3.4: the C string ends at the NUL byte
    p = target if target.startswith("/") else cwd + "/" + target
    if posixpath.normpath(p) == "/etc/passwd":
        return PASSWD
    return warn(target, script, line)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body):
        body = body.encode("latin-1", "replace")
        self.send_response(code)
        self.send_header("Content-Type", "text/html")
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
        if path != DIR + "/scr/soustab.php":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        if MODE == "blanket":
            self._send(200, "<html><body>" + PASSWD + "</body></html>")
            return
        phptype = "pgsql" if MODE == "patched" else q.get("dsn[phptype]", "pgsql")
        out = include("../sql/" + phptype + "/" + q.get("obj", "") + ".inc", APP + "/scr", APP + "/scr/soustab.php", 41)
        self._send(200, "<html><head><title>Open ComInterne</title></head><body>" + out + "</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
