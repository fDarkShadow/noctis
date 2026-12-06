#!/usr/bin/env python3
# Mock for CVE-2002-0661 — Apache HTTP Server 2.0 <= 2.0.39 on Windows / OS/2 /
# NetWare: "\.." directory traversal.
#
# Apache 2.0 before 2.0.40 only stripped "/../" path segments; on non-Unix
# platforms the OS also treats "\" as a separator, so an encoded
# "\..\..\" sequence (%5c%2e%2e%5c) after an Alias such as the default
# /error/ (C:/Program Files/Apache Group/Apache2/error/) climbs out of it and
# Apache serves any file of the drive. The mock emulates that resolution on a
# fake C: drive.
#
# APACHE_MODE
#   vuln       : Apache/2.0.39 (Win32); "\" is a separator, ".." climbs
#                (clamped at the drive root), existing files are served (200).
#   patched    : Apache/2.0.40 (Win32); the traversal answers 404.
#   workaround : Apache/2.0.39 (Win32) with the advisory's
#                `RedirectMatch 400 "\\\.\."` — any "\.." gives 400. The feed
#                must fall back on the version (QoD 70).
#   unix       : Apache/2.0.39 (Unix); "\" is a plain character → 404, clean.
#   blanket    : a tarpit (Apache/2.0.52 (Win32)) returning win.ini for every
#                path — the absent-file control must suppress it.
#   other      : a non-Apache server (Microsoft-IIS/5.0) with the same
#                traversal — not attributed to the Apache CVE.
# APACHE_OS      windows (default) | winnt | bootini — which file exists.
# APACHE_DEPTH   directories between C:\ and the error\ alias dir (default 4:
#                Program Files\Apache Group\Apache2\error).
# APACHE_SERVER  overrides the Server header (e.g. "Apache" for ServerTokens Prod).
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import unquote

from mocklib import serve

MODE = os.environ.get("APACHE_MODE", "patched")
OS = os.environ.get("APACHE_OS", "windows")
DEPTH = int(os.environ.get("APACHE_DEPTH", "4"))

SERVERS = {
    "vuln": "Apache/2.0.39 (Win32)",
    "patched": "Apache/2.0.40 (Win32)",
    "workaround": "Apache/2.0.39 (Win32)",
    "unix": "Apache/2.0.39 (Unix)",
    "blanket": "Apache/2.0.52 (Win32)",
    "other": "Microsoft-IIS/5.0",
}
SERVER = os.environ.get("APACHE_SERVER", SERVERS.get(MODE, SERVERS["patched"]))

WIN_INI = (
    "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n"
    "[files]\r\n[Mail]\r\nMAPI=1\r\n"
)
BOOT_INI = (
    "[boot loader]\r\ntimeout=30\r\n"
    "default=multi(0)disk(0)rdisk(0)partition(1)\\WINNT\r\n[operating systems]\r\n"
    "multi(0)disk(0)rdisk(0)partition(1)\\WINNT=\"Microsoft Windows 2000 Server\" /fastdetect\r\n"
)
FILES = {"winnt": {"winnt/win.ini": WIN_INI}, "bootini": {"boot.ini": BOOT_INI}}.get(
    OS, {"windows/win.ini": WIN_INI}
)
ERROR_DIR = ["program files", "apache group", "apache2"] + ["sub"] * (DEPTH - 4) + ["error"]
ERROR_DIR = ERROR_DIR[-DEPTH:] if DEPTH > 0 else []

INDEX = "<html><head><title>Test Page for Apache Installation</title></head><body>It works</body></html>\r\n"
NOT_FOUND = "<html><head><title>404 Not Found</title></head><body><h1>Not Found</h1></body></html>\r\n"
BAD_REQ = "<html><head><title>400 Bad Request</title></head><body><h1>Bad Request</h1></body></html>\r\n"


def resolve(rest, backslash_sep):
    """Resolve the part after /error/ against the error dir; None = escaped badly."""
    seps = rest.replace("\\", "/") if backslash_sep else rest
    stack = list(ERROR_DIR)
    for seg in seps.split("/"):
        if seg in ("", "."):
            continue
        if seg == "..":
            if stack:
                stack.pop()
        else:
            stack.append(seg.lower())
    return "/".join(stack)


class Handler(BaseHTTPRequestHandler):
    sys_version = ""
    server_version = SERVER

    def log_message(self, *args):
        pass

    def version_string(self):
        return SERVER

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = unquote(self.path.split("?", 1)[0])
        if MODE == "blanket":
            return self._send(200, WIN_INI, "text/plain")
        if path in ("/", "/index.html"):
            return self._send(200, INDEX)
        if MODE == "workaround" and "\\.." in path:
            return self._send(400, BAD_REQ)
        if path.startswith("/error/"):
            rest = path[len("/error/"):]
            if MODE in ("vuln", "other"):
                target = resolve(rest, True)
                if target in FILES:
                    return self._send(200, FILES[target], "text/plain")
            # patched / unix / workaround (no "\..") : "\" is not a way out
        return self._send(404, NOT_FOUND)

    def do_HEAD(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
