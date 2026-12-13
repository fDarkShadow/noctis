#!/usr/bin/env python3
"""Mock for CVE-2011-4804 — Joomla! com_kp / com_obsuggest `controller` file inclusion.

Ported detection: OpenVAS NASL 2012/gb_joomla_51623.nasl (GPL-2.0-only).

Emulates the component doing
    include(JPATH_COMPONENT . "/controllers/" . $controller . ".php");
on PHP < 5.3.4: the path is URL-decoded, a %00 truncates it (dropping ".php"),
`../` segments are resolved, and the file is "included" (echoed) if it exists
in the fake filesystem below; otherwise PHP's include warning is printed.

Modes (KP_MODE):
  vuln    — the unsanitised include above.
  patched — `controller` is filtered like JRequest::getCmd() ([A-Za-z0-9._-], no
            "/" and no NUL), so no traversal is possible.
  vuln_win_subdir — the same vulnerable include, but on a Windows host with
            Joomla installed under /joomla (exercises the win.ini signature
            and the second install directory of the feed).
  vuln_obsuggest — same flaw in com_obsuggest only (com_kp absent).
  decoy   — not the component at all: every page quotes passwd-like text
            (tutorial / honeypot). Must stay clean thanks to the feed's
            differential control request.
"""
import os
import posixpath
import re
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("KP_MODE", "patched")
# vuln_obsuggest: only com_obsuggest is installed (the component NVD names).
COMPONENTS = ("com_obsuggest",) if MODE == "vuln_obsuggest" else ("com_kp",)

COMPONENT_DIR = "/var/www/html/components/com_kp/controllers"
FAKE_FS = {
    "/etc/passwd": (
        "root:x:0:0:root:/root:/bin/bash\n"
        "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
        "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"
    ),
    COMPONENT_DIR + "/default.php": "<div id=\"kp\">KP default view</div>\n",
}
FAKE_FS_WINDOWS = {
    "/windows/win.ini": (
        "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n"
    ),
    COMPONENT_DIR + "/default.php": FAKE_FS[COMPONENT_DIR + "/default.php"],
}
FS = FAKE_FS_WINDOWS if MODE == "vuln_win_subdir" else FAKE_FS
BASE = "/joomla" if MODE == "vuln_win_subdir" else ""

PAGE = "<html><head><title>Joomla! - KP</title></head><body>{}</body></html>"
DECOY = PAGE.format(
    "<h1>Securing Linux: what /etc/passwd looks like</h1>"
    "<pre>root:x:0:0:root:/root:/bin/bash</pre>"
)


def php_include(task, sanitize):
    if sanitize:
        task = re.sub(r"[^A-Za-z0-9._-]", "", task).lstrip(".")
    path = COMPONENT_DIR + "/" + task + ".php"
    path = path.split("\x00", 1)[0]          # PHP < 5.3.4 null-byte truncation
    resolved = posixpath.normpath(path)
    if resolved in FS:
        return FS[resolved]
    return (
        "<br />\n<b>Warning</b>:  include(" + path + ") "
        "[<a href='function.include'>function.include</a>]: failed to open stream: "
        "No such file or directory in <b>/var/www/html/components/com_kp/kp.php</b> "
        "on line <b>14</b><br />\n"
    )


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "decoy":
            return self._send(200, DECOY)
        path, _, query = self.path.partition("?")
        if path not in (BASE + "/index.php", BASE + "/"):
            return self._send(404, "Not found", "text/plain")
        params = urllib.parse.parse_qs(query, keep_blank_values=True)
        if params.get("option", [""])[0] not in COMPONENTS:
            return self._send(200, PAGE.format("Joomla! home"))
        task = params.get("controller", ["default"])[0] or "default"
        out = php_include(task, sanitize=(MODE not in ("vuln", "vuln_win_subdir", "vuln_obsuggest")))
        return self._send(200, PAGE.format(out))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
