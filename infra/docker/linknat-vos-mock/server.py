#!/usr/bin/env python3
# Mock for CVE-2025-34118 — Linknat VOS3000 / VOS2009 web manager directory
# traversal through overlong UTF-8 encoded dots.
#
# VOS Manager before 2.1.9.07 checks the request path for "../" while it is
# still percent-encoded, then decodes the overlong sequence "%c0%ae" into ".",
# so GET /%c0%ae%c0%ae/%c0%ae%c0%ae/.../etc/passwd climbs out of the web root.
#
# VOS_MODE
#   vuln    : "%c0%ae" decodes to "." after the traversal check; any existing
#             file is returned with 200.
#   patched : overlong sequences are rejected (400), paths stay in the web root.
#   blanket : a tarpit that returns /etc/passwd for every non-page request —
#             the feed's absent-file control must keep it from being reported.
# VOS_FP (which product marker the web manager exposes)
#   vos3000 : home page links images/vos3000.ico (default)
#   vos2009 : home page carries the VOS2009 meta keywords
#   langjs  : home page has no marker; /eng/js/lang_en_us.js is the VOS
#             English language table
#   langcht : home page has no marker; only the traditional Chinese table
#             /cht/js/lang_zh_tw.js exists (no /eng/ UI)
#   none    : not a VOS web manager (generic page, no language table) — the
#             feed must not test it even though the traversal works.
# VOS_CONTEXT
#   root    : the manager answers on every path (default)
#   lang    : only the language subpaths (/eng/, /chs/, /cht/) are served;
#             any other path but the home page is a 404, so the traversal must
#             start under one of them.
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("VOS_MODE", "patched")
FP = os.environ.get("VOS_FP", "vos3000")
CONTEXT = os.environ.get("VOS_CONTEXT", "root")
WEBROOT = "/home/kunshi/vos3000/webapps/ROOT"

PASSWD = (
    "root:$6$Zq1rT8yB$3pYJdM0xkqE7nV1cW9aLh2:0:0:root:/root:/bin/bash\n"
    "bin:x:1:1:bin:/bin:/sbin/nologin\n"
    "daemon:x:2:2:daemon:/sbin:/sbin/nologin\n"
    "kunshi:x:500:500::/home/kunshi:/bin/bash\n"
)

HEAD = {
    "vos3000": '<link rel="shortcut icon" href="images/vos3000.ico" />\r\n<title>VOS3000</title>',
    "vos2009": '<meta name="keywords" content="vos2009, voip, voip运营支撑系统, 软交换" />\r\n<title>VOS2009</title>',
    "langjs": "<title>Web Manager</title>",
    "langcht": "<title>Web Manager</title>",
    "none": "<title>Welcome</title>",
}.get(FP, "<title>Welcome</title>")
INDEX = (
    "<html><head>\r\n" + HEAD + "\r\n</head><body>\r\n"
    '<a href="/chs/">简体中文</a> <a href="/cht/">繁體中文</a> '
    '<a href="/eng/">English</a>\r\n</body></html>\r\n'
)
LANG_JS = (
    "var s = new Array();\r\n"
    's[0] = "OK";\r\n'
    's[8] = "VOS3000";\r\n'
    's[169] = "Version: 2.1.1.5";\r\n'
)

FILES = {
    "/etc/passwd": PASSWD,
    WEBROOT + "/index.jsp": INDEX,
}
if FP == "langcht":
    FILES[WEBROOT + "/cht/js/lang_zh_tw.js"] = LANG_JS
elif FP != "none":
    for lang, name in (("eng", "lang_en_us"), ("chs", "lang_zh_cn"), ("cht", "lang_zh_tw")):
        FILES[WEBROOT + "/" + lang + "/js/" + name + ".js"] = LANG_JS
NOT_FOUND = "<html><body><h1>404 Not Found</h1></body></html>"


class Handler(BaseHTTPRequestHandler):
    sys_version = ""

    def version_string(self):
        return "Apache-Coyote/1.1"

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        raw = urlsplit(self.path).path
        if raw in ("/", "/index.jsp"):
            self._send(200, INDEX)
            return
        if MODE == "blanket":
            self._send(200, PASSWD, "text/plain")
            return
        if CONTEXT == "lang" and not raw.startswith(("/eng/", "/chs/", "/cht/")):
            self._send(404, NOT_FOUND)
            return
        # Every build refuses a plain "../" that leaves the web root.
        if not posixpath.normpath(WEBROOT + "/" + unquote(raw)).startswith(WEBROOT + "/"):
            self._send(400, "<html><body><h1>400 Bad Request</h1></body></html>")
            return
        if MODE == "vuln":
            # Fault: the overlong "%c0%ae" decodes to "." after the check.
            path = unquote(raw.replace("%c0%ae", ".").replace("%C0%AE", "."))
            target = posixpath.normpath(WEBROOT + "/" + path)
        else:
            # Fix: overlong UTF-8 sequences are invalid and rejected.
            if "%c0" in raw.lower():
                self._send(400, "<html><body><h1>400 Bad Request</h1></body></html>")
                return
            target = WEBROOT + posixpath.normpath("/" + unquote(raw))
        content = FILES.get(target)
        if content is None:
            self._send(404, NOT_FOUND)
        elif target.endswith(".js"):
            self._send(200, content, "application/javascript")
        else:
            self._send(200, content, "application/octet-stream")

    def do_HEAD(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
