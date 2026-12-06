#!/usr/bin/env python3
"""Mock for Acidcat CMS 3.5 (classic ASP + Access) — CVE-2010-0976 / CVE-2010-0984.

After the installation finishes, Acidcat CMS 3.5.x still serves install.asp (and the
other install_*.asp steps), so anyone can restart the installation (CVE-2010-0976).
Its Access database databases/acidcat_3.mdb sits under the web root with no access
control and can be downloaded (CVE-2010-0984). The admin login page main_login.asp
carries the product name.

ACIDCAT_MODE:
  vuln      — install.asp left in place AND acidcat_3.mdb downloadable (Range supported)
  install   — only install.asp left in place (database protected: 403)
  database  — only the database downloadable (install files deleted: 404)
  patched   — install files deleted, databases/ denied (403)
  catchall  — TN: like patched, but every unknown path answers 200 with the home page
              (custom error page that ignores Range)
ACIDCAT_DIR — install directory (default /acidcat; "" = web root). Paths are
              case-insensitive, like IIS.
"""
import os
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("ACIDCAT_MODE", "patched")
BASE = os.environ.get("ACIDCAT_DIR", "/acidcat").rstrip("/")

# Jet 4.0 file header: 4 bytes, "Standard Jet DB\0", then page data.
MDB = b"\x00\x01\x00\x00Standard Jet DB\x00\x01\x00\x00\x00" + bytes(range(256)) * 8

HOME = (
    "<html><head><title>Acidcat CMS</title></head><body>\n"
    "<h1>Welcome</h1><p>Latest news</p>\n"
    "<small>Powered by Acidcat CMS v 3.5.1.f</small></body></html>\n"
)
LOGIN = (
    "<html><head><title>Acidcat CMS - Login</title></head><body>\n"
    "<table><tr><td class=\"title\">Acidcat ASP CMS</td></tr>\n"
    "<tr><td><font size=\"4\">Acidcat ASP CMS</font> administration</td></tr></table>\n"
    "<form method=\"post\" action=\"main_login.asp\">Username <input name=\"username\">"
    " Password <input type=\"password\" name=\"password\"><input type=\"submit\" value=\"Login\"></form>\n"
    "</body></html>\n"
)
INSTALL = (
    "<html><head><title>Acidcat CMS Installation</title></head><body>\n"
    "<h2>Welcome to the Acidcat CMS installation guide</h2>\n"
    "<p>This guide will set up your database connection and administrator account.</p>\n"
    "<a href=\"install_1.asp\">Start the installation</a></body></html>\n"
)
NOT_FOUND = "<html><body><h1>The page cannot be found</h1></body></html>\n"
DENIED = "<html><body><h1>You are not authorized to view this page</h1></body></html>\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Server", "Microsoft-IIS/6.0")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _missing(self):
        if MODE == "catchall":
            return self._send(200, HOME)
        return self._send(404, NOT_FOUND)

    def do_GET(self):
        path = urllib.parse.unquote(urllib.parse.urlsplit(self.path).path).lower()
        base = BASE.lower()
        if path in (base + "/", base + "/default.asp") or (base == "" and path == "/"):
            return self._send(200, HOME)
        if path == base + "/main_login.asp":
            return self._send(200, LOGIN)
        if path == base + "/install.asp" or (path.startswith(base + "/install_") and path.endswith(".asp")):
            if MODE in ("vuln", "install"):
                return self._send(200, INSTALL)
            return self._missing()
        if path.startswith(base + "/databases/"):
            if path == base + "/databases/acidcat_3.mdb" and MODE in ("vuln", "database"):
                rng = self.headers.get("Range", "")
                if rng.startswith("bytes="):
                    a, _, b = rng[6:].partition("-")
                    a = int(a or 0)
                    b = min(int(b) if b else len(MDB) - 1, len(MDB) - 1)
                    return self._send(206, MDB[a:b + 1], "application/msaccess",
                                      {"Content-Range": "bytes %d-%d/%d" % (a, b, len(MDB))})
                return self._send(200, MDB, "application/msaccess")
            if MODE == "catchall":
                return self._send(200, HOME)
            return self._send(403, DENIED)
        return self._missing()

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
