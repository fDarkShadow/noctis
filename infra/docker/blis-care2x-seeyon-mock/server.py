#!/usr/bin/env python3
"""Mock for lot 685: C4G BLIS, Kados, Care2x, All in One Video Downloader, Seeyon OA (PRODUCT + MODE)."""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

VULN = os.environ.get("LOT685_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("LOT685_PRODUCT", "other")
# "slow": every probe is delayed 4 s; "echo": the request (URL and cookie) is reflected
BEHAVIOUR = os.environ.get("LOT685_BEHAVIOUR", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, headers=()):
        body = body.encode("utf-8", "replace")
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _sleep(self, value):
        if BEHAVIOUR == "slow":
            return time.sleep(4)
        m = re.search(r"sleep\((\d)\)", value, re.I)
        if VULN and m:
            time.sleep(int(m.group(1)))

    def do_GET(self):
        url = urlsplit(self.path)
        query = {k: v[0] for k, v in parse_qs(url.query, keep_blank_values=True).items()}
        cookie = self.headers.get("Cookie") or ""
        if BEHAVIOUR == "echo":
            return self._send(200, "<title>KADOS</title> optionValue: optionDisplay: %s %s" % (unquote(self.path), unquote(cookie)))
        path = url.path
        if PRODUCT == "blis" and path == "/ajax/users_select.php":
            if not VULN:
                return self._send(302, "", [("Location", "/login.php")])
            self._sleep(query.get("site", ""))
            return self._send(200, "[{optionValue: , optionDisplay: ''}]")
        if PRODUCT == "kados":
            if path == "/kados/index.php":
                return self._send(200, "<title>KADOS</title>")
            if path == "/kados/administration/users.php" and query.get("action") == "reset_password":
                self._sleep(query.get("user2reset", ""))
                return self._send(302, "<title>KADOS</title>", [("Location", "/kados/index.php")])
        if PRODUCT == "care2x" and path == "/main/indexframe.php":
            colour = "#99CCFF"
            m = re.search(r"ck_config=([^;]*)", cookie)
            sel = re.search(r"UNION SELECT 0x([0-9a-f]+)", unquote(m.group(1))) if m else None
            if VULN and sel:
                got = re.search(r'"idx_bgcolor";s:\d+:"([^"]*)"', bytes.fromhex(sel.group(1)).decode("latin-1"))
                colour = got.group(1) if got else colour
            return self._send(200, "<title>Menu - Care2x</title><body bgcolor=%s>" % colour)
        if PRODUCT == "aiovd" and path == "/admin/" and query.get("view") == "page-edit":
            if not VULN:
                return self._send(302, "", [("Location", "/admin/?view=login")])
            sel = re.search(r"CHAR\(([0-9,]+)\)", query.get("id", ""))
            title = "".join(chr(int(c)) for c in sel.group(1).split(",")) if sel else "About"
            return self._send(200, '<title>Edit page</title><input name="title" value="%s">' % title)
        if PRODUCT == "seeyon" and path == "/seeyon/htmlofficeservlet":
            if VULN:
                return self._send(200, "DBSTEP V3.0     0               21              0               htmoffice operate err")
            return self._send(403, "Forbidden")
        if PRODUCT == "other":
            return self._send(200, "<title>Welcome</title>")
        self._send(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
