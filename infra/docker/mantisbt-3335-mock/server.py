#!/usr/bin/env python3
# Mock for CVE-2005-3335 — MantisBT 0.19.2 / 1.0.0rc2
# bug_sponsorship_list_view_inc.php t_core_path file inclusion.
#
# The real 0.19.2 file (mantisbt git, before commit 9bd6eb7c "Fixed #6273:
# File Inclusion Vulnerability") starts with
#     require_once( $t_core_path . 'sponsorship_api.php' );
#     require_once( $t_core_path . 'collapse_api.php' );
#     if ( ( config_get( 'enable_sponsorship' ) == ON ) ...
# and is reachable directly. With register_globals on, ?t_core_path= sets the
# prefix. The fix adds `$t_core_path = config_get( 'core_path' );` first, so a
# direct request dies on the undefined config_get() before any include.
#
# MANTIS_MODE
#   vuln     : 0.19.2 on PHP 4/5.0 with register_globals on (display_errors on,
#              allow_url_fopen on): a NUL byte cuts the path, a file with no
#              PHP tags is printed as-is, an http:// prefix is fetched (RFI).
#   vuln_nonul: same file on PHP >= 5.3.4 (register_globals still on,
#              allow_url_include off): NUL paths and URLs fail, the include
#              warning quotes the injected path.
#   noglobals: 0.19.2 with register_globals off — t_core_path is ignored, the
#              include of the bare 'sponsorship_api.php' fails (not exploitable).
#   patched  : 0.19.3 / 1.0.0rc3 — fatal undefined config_get(), nothing included.
#   blanket  : a tarpit printing /etc/passwd and echoing the query on every
#              request to the page — the feed's controls must not report it.
# MANTIS_OS  : linux (default, /etc/passwd) or windows (c:/windows/win.ini).
# MANTIS_DIR : Mantis folder, default "/mantis"; every other path answers 404.
import os
import posixpath
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("MANTIS_MODE", "patched")
OS = os.environ.get("MANTIS_OS", "linux")
DIR = os.environ.get("MANTIS_DIR", "/mantis")
PAGE = DIR + "/bug_sponsorship_list_view_inc.php"
if OS == "windows":
    APP_DIR = "c:/inetpub/wwwroot" + DIR
else:
    APP_DIR = "/var/www/html" + DIR
SCRIPT_FILE = APP_DIR + "/bug_sponsorship_list_view_inc.php"

PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/bin/sh\n"
    "www-data:x:33:33:www-data:/var/www:/bin/sh\n"
)
WIN_INI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n[files]\r\n"
FILES = {"c:/windows/win.ini": WIN_INI} if OS == "windows" else {"/etc/passwd": PASSWD}


def resolve(p):
    p = p.replace("\\", "/")
    if OS == "windows":
        low = p.lower()
        if low.startswith("c:"):
            full = low[2:]
        elif low.startswith("/"):
            full = low
        else:
            full = APP_DIR[2:].lower() + "/" + low
        return FILES.get("c:" + posixpath.normpath("/" + full.lstrip("/")))
    if not p.startswith("/"):
        p = APP_DIR + "/" + p
    return FILES.get(posixpath.normpath("/" + p.lstrip("/")))


def failed(path, line=16):
    return (
        "<br />\n<b>Warning</b>:  main(%s): failed to open stream: No such file or directory"
        " in <b>%s</b> on line <b>%d</b><br />\n"
        "<br />\n<b>Fatal error</b>:  main(): Failed opening required '%s'"
        " (include_path='.:/usr/share/pear') in <b>%s</b> on line <b>%d</b><br />\n"
        % (path, SCRIPT_FILE, line, path, SCRIPT_FILE, line)
    )


def failed_new(path, why, line=16):
    return (
        "<br />\n<b>Warning</b>:  require_once(%s): failed to open stream: %s"
        " in <b>%s</b> on line <b>%d</b><br />\n"
        "<br />\n<b>Fatal error</b>:  require_once(): Failed opening required '%s'"
        " (include_path='.:/usr/share/php') in <b>%s</b> on line <b>%d</b><br />\n"
        % (path, why, SCRIPT_FILE, line, path, SCRIPT_FILE, line)
    )


UNDEF = (
    "<br />\n<b>Fatal error</b>:  Call to undefined function:  config_get() in <b>%s</b>"
    " on line <b>%d</b><br />\n"
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        if parts.path != PAGE:
            self._send(404, "<html><body><h1>404 Not Found</h1></body></html>")
            return
        prefix = None
        for k, v in parse_qsl(parts.query, keep_blank_values=True):
            if k == "t_core_path":
                prefix = v
        if MODE == "blanket":
            self._send(200, "\n" + PASSWD + WIN_INI + "<p>" + parts.query + "</p>")
            return
        if MODE == "patched":
            self._send(200, "\n" + UNDEF % (SCRIPT_FILE, 15))
            return
        if MODE == "noglobals" or prefix is None:
            self._send(200, "\n" + failed("sponsorship_api.php"))
            return
        target = prefix + "sponsorship_api.php"
        if target.lower().startswith(("http://", "https://")):
            if MODE == "vuln":
                try:
                    urllib.request.urlopen(target.split("\0")[0], timeout=5).read()
                except Exception:
                    pass
                self._send(200, "\n" + UNDEF % (SCRIPT_FILE, 23))
            else:
                self._send(200, "\n<br />\n<b>Warning</b>:  require_once(): http:// wrapper is"
                           " disabled in the server configuration by allow_url_include=0 in <b>%s</b>"
                           " on line <b>16</b><br />\n" % SCRIPT_FILE + failed_new(target, "no suitable wrapper could be found"))
            return
        if "\0" in target:
            if MODE == "vuln":
                path = target.split("\0")[0]
                content = resolve(path)
                if content is not None:
                    self._send(200, "\n" + content + UNDEF % (SCRIPT_FILE, 23))
                else:
                    self._send(200, "\n" + failed(path))
            else:
                # PHP >= 5.3.4: the path with a NUL byte is refused.
                self._send(200, "\n" + failed_new(target.split("\0")[0], "No such file or directory"))
            return
        content = resolve(target)
        if content is not None:
            self._send(200, "\n" + content + UNDEF % (SCRIPT_FILE, 23))
            return
        if MODE == "vuln":
            self._send(200, "\n" + failed(target))
        else:
            self._send(200, "\n" + failed_new(target, "No such file or directory"))

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0))
        self.rfile.read(length)
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
