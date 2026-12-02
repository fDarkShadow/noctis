#!/usr/bin/env python3
"""Argus Surveillance DVR mock — CVE-2018-15745 (WEBACCOUNT.CGI RESULTPAGE traversal).

vuln:    RESULTPAGE is URL-decoded and resolved against the web root with no
         sanitisation, so ..%2F sequences escape it and any file of the
         (simulated) Windows file system is returned with HTTP 200.
vuln_nowinini: same as vuln but without windows/win.ini, so the feed's
         Windows/system.ini fallback branch is exercised.
patched: any RESULTPAGE that is not a plain page name inside the web root is
         refused — the account page is returned instead, with no file content.
"""
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("ARGUS_DVR_MODE", "patched")
VULN_MODE = MODE in ("vuln", "vuln_nowinini")

WEB_ROOT = "/program files/argus surveillance dvr/webroot"

# Simulated Windows file system (paths lower-cased: NTFS is case-insensitive).
# No boot.ini: modern Windows has none, as on a real DVR host.
FILES = {
    "/windows/win.ini": "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n"
                        "[mci extensions]\r\n[files]\r\n[Mail]\r\nMAPI=1\r\n",
    "/windows/system.ini": "; for 16-bit app support\r\n[386Enh]\r\nwoafont=dosapp.fon\r\n"
                           "EGA80WOA.FON=EGA80WOA.FON\r\n[drivers]\r\nwave=mmdrv.dll\r\n"
                           "timer=timer.drv\r\n\r\n[mci]\r\n",
    WEB_ROOT + "/result.html": "<html><body>Account settings saved.</body></html>",
}

if MODE == "vuln_nowinini":
    del FILES["/windows/win.ini"]

ACCOUNT_PAGE = (
    "<html><head><title>Argus Surveillance DVR</title></head><body>"
    "<form action=\"WEBACCOUNT.CGI\">User: <input name=\"WEBACCOUNTID\"> "
    "Password: <input name=\"WEBACCOUNTPASSWORD\" type=\"password\"> "
    "<input name=\"OkBtn\" type=\"submit\" value=\"  Ok  \"></form></body></html>"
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

    def _webaccount(self, query):
        # parse_qs URL-decodes the value (..%2F -> ../), as the real CGI does.
        page = parse_qs(query, keep_blank_values=True).get("RESULTPAGE", [""])[0]
        if not page:
            return self._send(200, ACCOUNT_PAGE)
        if not VULN_MODE and (".." in page or "/" in page or "\\" in page or ":" in page):
            # Fixed behaviour: only a bare page name inside the web root.
            return self._send(200, ACCOUNT_PAGE)
        target = posixpath.normpath(posixpath.join(WEB_ROOT, page.replace("\\", "/"))).lower()
        if target in FILES:
            return self._send(200, FILES[target], "text/plain")
        return self._send(404, "<html><body>File not found</body></html>")

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path.upper() == "/WEBACCOUNT.CGI":
            return self._webaccount(url.query)
        if url.path in ("/", "/index.html"):
            return self._send(200, ACCOUNT_PAGE)
        self._send(404, "<html><body>File not found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
