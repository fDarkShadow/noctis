#!/usr/bin/env python3
"""ccTiddly 1.7.x mock — includes/include.php cct_base file inclusion (CVE-2008-5949).

Real code (includes/include.php, 1.7.4 / 1.7.6, register_globals):

    <?php
    include_once($cct_base."includes/ccAssignments.php");
    if (isset($_REQUEST["standalone"]) && $_REQUEST["standalone"]==1) {
           tiddler_outputOffline();
    } else {
        echo tiddler_outputFolder("lang/".$tiddlyCfg['pref']['language'], $cct_base);
    }

Requested directly, the page always ends in a fatal error (the functions live
in files only index.php loads): a 200 with the message when display_errors is
On, an empty 500 when it is Off (PHP >= 5.2.4).

CCT_MODE:
  vuln        register_globals On, PHP 5.2, allow_url_include On,
              magic_quotes_gpc Off, display_errors On: a data: URL runs its PHP
              code, an http:// URL is fetched and included, "../…%00" reads a
              file, other values give the include_once() warnings.
  nourl       PHP 5.2 defaults: allow_url_include Off (URL wrappers refused
              with a warning quoting the value), magic_quotes_gpc On (a NUL
              byte becomes "\\0", no file read); warnings shown.
  lfi         PHP 5.2, allow_url_include Off, magic_quotes_gpc Off,
              display_errors Off: only the "../…%00" file read shows anything.
  php4silent  PHP 4.4, allow_url_fopen On, magic_quotes_gpc On,
              display_errors Off: only the fetch of an http:// URL shows it.
  patched     register_globals Off: cct_base is ignored, the include of
              "includes/ccAssignments.php" fails the same way on every request.
  blanket     a tarpit printing a passwd file on every include.php request.
  honeypot    prints a passwd file when cct_base (cut at a NUL) ends in
              etc/passwd, whatever folders come before it.
  reflect     another application echoing the raw parameter (and a fake
              include_once( text) on every page.
CCT_OB:     on (default) or off — output_buffering for the display_errors Off
            modes: off flushes the included file before the fatal error, so
            the page keeps a 200; on (or no output) gives the 500.
CCT_OS:     linux (default, /etc/passwd) or windows (c:/windows/win.ini).
CCT_DIR:    install folder (default /cctiddly).
CCT_ASSIGN: included file name (default ccAssignments.php; later trunk code
            uses 006_ccAssignments.php).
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

MODE = os.environ.get("CCT_MODE", "patched")
OS = os.environ.get("CCT_OS", "linux")
OB = os.environ.get("CCT_OB", "on")
CCT_DIR = os.environ.get("CCT_DIR", "/cctiddly").rstrip("/")
ASSIGN = "includes/" + os.environ.get("CCT_ASSIGN", "ccAssignments.php")
if OS == "windows":
    ROOT = "c:/inetpub/wwwroot"
else:
    ROOT = "/var/www"
SCRIPT = ROOT + CCT_DIR + "/includes/include.php"
INC_DIR = ROOT + CCT_DIR + "/includes"

PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/bin/sh\n"
    "www-data:x:33:33:www-data:/var/www:/bin/sh\n"
)
WIN_INI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[files]\r\n"
FILES = {"c:/windows/win.ini": WIN_INI} if OS == "windows" else {"/etc/passwd": PASSWD}

SNIPPET = re.compile(r"<\?php echo md5\((\d+)\*(\d+)\);exit;\?>")
FATAL = ("<br />\n<b>Fatal error</b>:  Call to undefined function tiddler_outputFolder() "
         "in <b>%s</b> on line <b>16</b><br />\n" % SCRIPT)


def warn(target, reason, php4=False):
    esc = html.escape(target, quote=False)
    if php4:
        return (
            "<br />\n<b>Warning</b>:  main(%s): failed to open stream: %s in <b>%s</b> on line <b>2</b><br />\n"
            "<br />\n<b>Warning</b>:  main(): Failed opening '%s' for inclusion "
            "(include_path='.:/usr/share/pear') in <b>%s</b> on line <b>2</b><br />\n"
            % (esc, reason, SCRIPT, esc, SCRIPT))
    return (
        "<br />\n<b>Warning</b>:  include_once(%s) [<a href='function.include-once'>function.include-once</a>]: "
        "failed to open stream: %s in <b>%s</b> on line <b>2</b><br />\n"
        "<br />\n<b>Warning</b>:  include_once() [<a href='function.include'>function.include</a>]: "
        "Failed opening '%s' for inclusion (include_path='.:/usr/share/php') in <b>%s</b> on line <b>2</b><br />\n"
        % (esc, reason, SCRIPT, esc, SCRIPT))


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


def local_file(path):
    p = path.replace("\\", "/")
    if OS == "windows":
        low = p.lower()
        if low.startswith("c:"):
            low = low[2:]
        elif not low.startswith("/"):
            low = INC_DIR[2:].lower() + "/" + low
        key = "c:" + posixpath.normpath("/" + low.lstrip("/"))
    else:
        if not p.startswith("/"):
            p = INC_DIR + "/" + p
        key = posixpath.normpath("/" + p.lstrip("/"))
    return FILES.get(key)


def include(base):
    """Output of include_once($cct_base."includes/ccAssignments.php"); (text, exited)."""
    php4 = MODE == "php4silent"
    display = MODE in ("vuln", "nourl", "patched")
    magic = MODE in ("nourl", "php4silent")
    if magic:
        base = base.replace("\\", "\\\\").replace("'", "\\'").replace('"', '\\"').replace("\0", "\\0")
    target = base + ASSIGN
    low = target.lower()
    url_include = MODE == "vuln"
    url_fopen = MODE in ("vuln", "php4silent")
    if low.startswith("data:"):
        if url_include:
            return run_included(target.split(",", 1)[1] if "," in target else "")
        if not display:
            return "", False
        if php4:
            return warn(target, "No such file or directory", True), False
        return ("<br />\n<b>Warning</b>:  include_once() [<a href='function.include-once'>function.include-once</a>]: "
                "data:// wrapper is disabled in the server configuration by allow_url_include=0 in <b>%s</b> on line <b>2</b><br />\n"
                % SCRIPT + warn(target, "no suitable wrapper could be found")), False
    if low.startswith(("http://", "https://", "ftp://")):
        if url_include or (php4 and url_fopen):
            body = fetch(target)
            if body is None:
                return (warn(target, "HTTP request failed!", php4) if display else ""), False
            return run_included(body)
        if not display:
            return "", False
        return ("<br />\n<b>Warning</b>:  include_once() [<a href='function.include-once'>function.include-once</a>]: "
                "URL file-access is disabled in the server configuration in <b>%s</b> on line <b>2</b><br />\n"
                % SCRIPT + warn(target, "no suitable wrapper could be found")), False
    # PHP < 5.3.4: the C string ends at a NUL byte.
    path = target.split("\0")[0]
    content = local_file(path)
    if content is not None:
        return content, False
    return (warn(target.replace("\0", ""), "No such file or directory", php4) if display else ""), False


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
        base = q.get("cct_base", [""])[0]

        if MODE == "reflect":
            self._send(200, "<html><body>Unknown page %s<br>include_once(%s) skipped</body></html>"
                       % (html.escape(self.path), html.escape(base)))
            return

        if parsed.path == CCT_DIR + "/" or parsed.path == CCT_DIR + "/index.php":
            self._send(200, "<html><head><title>ccTiddly</title></head><body>"
                       "<div id=\"contentWrapper\"></div></body></html>")
            return
        if parsed.path != CCT_DIR + "/includes/include.php":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return

        if MODE == "blanket":
            self._send(200, PASSWD + FATAL)
            return
        if MODE == "honeypot":
            body = PASSWD if base.split("\0")[0].endswith("etc/passwd") else ""
            self._send(200, body + FATAL)
            return
        if MODE == "patched":
            # register_globals Off: $cct_base is undefined (empty).
            self._send(200, warn(ASSIGN, "No such file or directory") + FATAL)
            return

        text, exited = include(base)
        if exited:
            self._send(200, text)
            return
        if MODE in ("vuln", "nourl"):
            self._send(200, text + FATAL)
        else:
            # display_errors Off: a fatal error gives an empty 500 (PHP >= 5.2.4)
            # after any output already flushed — here the included file's text.
            self._send(200 if (OB == "off" and text) else 500, text)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
