#!/usr/bin/env python3
# Mock for CVE-2013-1469 — Piwigo <= 2.4.6 install.php "dl" directory traversal.
#
# Piwigo 2.4.6 install.php, on every request and before the "already installed" check:
#
#   if (!empty($_GET['dl']) && file_exists(PHPWG_ROOT_PATH.$conf['data_location'].'pwg_'.$_GET['dl']))
#   {
#     $filename = PHPWG_ROOT_PATH.$conf['data_location'].'pwg_'.$_GET['dl'];
#     header('Content-Disposition: attachment; filename="database.inc.php"');
#     header('Content-Length: '.filesize($filename));
#     echo file_get_contents($filename);
#     unlink($filename);
#     exit();
#   }
#   ...
#   if (defined("PHPWG_INSTALLED")) die('Piwigo is already installed');
#
# 2.4.7 first runs check_input_parameter('dl', $_GET, false, '/^[a-f0-9]{32}$/'), whose
# fatal_error() answers 500 "[Hacking attempt] the input parameter "dl" is not valid".
#
# PIWIGO_MODE
#   vuln       : no dl filter; "_data/pwg_/../../x" is resolved lexically, as Windows and
#                PHP's virtual-cwd builds do, so the traversal reaches local/config/.
#   vuln-linux : no dl filter, but file_exists() asks the OS, which needs a real
#                "_data/pwg_" directory: the traversal never resolves (only the missing
#                input filter is visible).
#   patched    : 2.4.7+ — the dl filter rejects anything but 32 hex digits (500).
#   blanket    : a tarpit answering every dl with the download headers.
# PIWIGO_DIR   : install base ("" = web root, e.g. "/piwigo").
import os
import posixpath
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("PIWIGO_MODE", "patched")
BASE = os.environ.get("PIWIGO_DIR", "").rstrip("/")

# Fake Piwigo tree, relative to the install root.
DIRS = {"", "_data", "_data/i", "_data/templates_c", "local", "local/config",
        "include", "admin", "plugins", "themes"}
FILES = {"local/config/database.inc.php":
         "<?php\n$conf['dblayer'] = 'mysql';\n$conf['db_base'] = 'piwigo';\n"
         "$conf['db_user'] = 'piwigo';\n$conf['db_password'] = 'mock';\n"
         "define('PHPWG_INSTALLED', true);\n?>"}

HACK = ("<meta http-equiv='Content-Type' content='text/html; charset=utf-8'>\n"
        "<h1>Piwigo encountered a non recoverable error</h1>\n"
        "<pre style='font-size:larger;background:white;color:red;padding:1em;margin:0;"
        "clear:both;display:block;width:auto;height:auto;overflow:auto'>\n"
        "<b>[Hacking attempt] the input parameter \"dl\" is not valid\n</b>\n"
        "#1\tcheck_input_parameter /var/www/piwigo/install.php(115)\n</pre>\n" + " " * 300)


def exists(rel):
    return rel in DIRS or rel in FILES


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", extra=None, length=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (extra or []):
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body) if length is None else length))
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True

    def _download(self, rel):
        # Directory: filesize() = 4096, file_get_contents() fails, unlink() fails.
        if rel in FILES:
            body, length = FILES[rel], None
        else:
            body = ("<br />\n<b>Warning</b>:  file_get_contents(): read of 8192 bytes failed "
                    "with errno=21 Is a directory in <b>install.php</b> on line <b>122</b><br />\n"
                    "<br />\n<b>Warning</b>:  unlink(./_data/pwg_..): Is a directory in "
                    "<b>install.php</b> on line <b>123</b><br />\n")
            length = 4096
        self._send(200, body, "text/html", [
            ("Cache-Control", "no-cache, must-revalidate"),
            ("Pragma", "no-cache"),
            ("Content-Disposition", 'attachment; filename="database.inc.php"'),
            ("Content-Transfer-Encoding", "binary"),
        ], length)

    def do_GET(self):
        parts = urlsplit(self.path)
        path = parts.path
        if path in ("/", BASE + "/", BASE + "/index.php"):
            self._send(200, "<html><head><title>Piwigo</title></head><body>"
                            "<div id=\"theHeader\">Piwigo gallery</div></body></html>")
            return
        if path != BASE + "/install.php":
            self._send(404, "Not found", "text/plain")
            return
        dl = parse_qs(parts.query).get("dl", [""])[0]
        if dl:
            if MODE == "blanket":
                self._download("local/config")
                return
            if MODE == "patched" and not re.fullmatch(r"[a-f0-9]{32}", dl):
                self._send(500, HACK)
                return
            target = "_data/pwg_" + dl
            if MODE == "vuln":
                rel = posixpath.normpath(target).strip("/")
                if not rel.startswith("..") and exists(rel):
                    self._download(rel)
                    return
            elif MODE in ("vuln-linux", "patched"):
                # The OS resolves every component: only a real "pwg_<dl>" entry exists.
                if exists(target.rstrip("/")):
                    self._download(target.rstrip("/"))
                    return
        self._send(200, "Piwigo is already installed")

    def do_HEAD(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
