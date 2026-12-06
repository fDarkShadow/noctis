#!/usr/bin/env python3
"""IceWarp WebMail mock — CVE-2015-1503 directory traversal.

ICEWARP_MODE:
  vuln           css.php under the /-.._._.--.._<n>/ cache prefix reads the
                 `file=` path without confining it (< 11.2 behaviour)
  vuln_noprefix  /webmail/ carries no cache prefix; the legacy calendar
                 minimizer strips `../` only once, so `.../.` -> `../`
  patched        same pages, but every `..` is rejected (11.2 fix): css.php
                 answers an empty stylesheet, the minimizer a 403
"""
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("ICEWARP_MODE", "patched")
VULN = MODE.startswith("vuln")
PREFIX = "/-.._._.--.._1443747782"

PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
    "icewarp:x:1000:1000:IceWarp:/opt/icewarp:/bin/sh\n"
)
SKIN_DIR = "/opt/icewarp/html/webmail/client/skins/default/css"
SKIN_CSS = "/* IceWarp default skin */\nbody{font-family:Arial}\n"


def query_param(qs, name):
    for part in qs.split("&"):
        k, _, v = part.partition("=")
        if k == name:
            return unquote(v)
    return None


def resolve(path):
    """Very small fake filesystem: only /etc/passwd exists outside the skin."""
    p = path.replace("\\", "/")
    # Resolved against the skin directory, so a traversal into a missing
    # directory finds nothing.
    if "../" in p and posixpath.normpath(posixpath.join(SKIN_DIR, p)) == "/etc/passwd":
        return PASSWD
    return None


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        route, _, qs = self.path.partition("?")

        if route in ("/webmail", "/webmail/"):
            if MODE == "vuln_noprefix":
                html = ('<html><head><title>IceWarp WebMail</title>'
                        '<link rel="stylesheet" href="/webmail/client/skins/default/css/css.php">'
                        '</head><body>IceWarp WebMail</body></html>')
            else:
                html = ('<html><head><title>IceWarp WebMail</title>'
                        f'<link rel="stylesheet" href="{PREFIX}/webmail/client/skins/default/css/css.php'
                        '?palette=default&amp;skin=default"></head><body>IceWarp WebMail</body></html>')
            self._send(200, html, "text/html")
            return

        if route == PREFIX + "/webmail/client/skins/default/css/css.php" and MODE != "vuln_noprefix":
            f = query_param(qs, "file") or ""
            content = resolve(f) if VULN else None
            self._send(200, content if content is not None else SKIN_CSS, "text/css")
            return

        if route == "/webmail/old/calendar/minimizer/index.php":
            v = query_param(qs, "script") or query_param(qs, "style") or ""
            if MODE == "vuln_noprefix":
                # single-pass strip: "..././" -> "../"
                content = resolve(v.replace("../", ""))
                if content is not None:
                    self._send(200, content, "text/plain")
                    return
                self._send(200, "", "text/javascript")
            elif ".." in v:
                self._send(403, "Forbidden")
            else:
                self._send(200, "", "text/javascript")
            return

        self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
