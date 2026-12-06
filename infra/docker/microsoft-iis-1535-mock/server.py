#!/usr/bin/env python3
"""Mock for CVE-2009-1535 — IIS 5.1/6.0 WebDAV Unicode authentication bypass.

Simulates an IIS 6.0 server with WebDAV enabled (OPTIONS advertises
MS-Author-Via: DAV, PROPFIND / -> 207) and one password-protected WebDAV
folder, /secret/, holding secret.txt. Other folders do not exist (404).

IIS_MODE:
  vuln         the WebDAV extension strips the overlong UTF-8 "/" (%c0%af)
               from the URL AFTER the access check: PROPFIND /s%c0%afecret/
               lists the protected folder without credentials (207).
  patched      MS09-020: the encoded name is still mapped to /secret/ before
               the access check -> 401, as for the plain request.
  fingerprint  IIS 6.0 + WebDAV but no password-protected folder at all, so
               only the version-based finding can fire.

No file I/O or exec: every reply is a fixed string.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("IIS_MODE", "patched")
PROTECTED = {"secret"} if MODE in ("vuln", "patched") else set()


def listing(host, folder):
    base = "http://%s/%s" % (host, folder)
    return (
        '<?xml version="1.0"?><a:multistatus xmlns:b="urn:uuid:c2f41010-65b3-11d1-a29f-00aa00c14882/" '
        'xmlns:a="DAV:"><a:response><a:href>%s</a:href><a:propstat><a:status>HTTP/1.1 200 OK</a:status>'
        '<a:prop><a:resourcetype><a:collection/></a:resourcetype></a:prop></a:propstat></a:response>'
        '<a:response><a:href>%ssecret.txt</a:href><a:propstat><a:status>HTTP/1.1 200 OK</a:status>'
        '<a:prop><a:getcontentlength b:dt="int">42</a:getcontentlength><a:resourcetype/></a:prop>'
        '</a:propstat></a:response></a:multistatus>' % (base, base)
    )


class Handler(BaseHTTPRequestHandler):
    def version_string(self):
        return "Microsoft-IIS/6.0"

    def log_message(self, *args):
        pass

    def _send(self, code, phrase, body="", ct="text/html", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code, phrase)
        self.send_header("X-Powered-By", "ASP.NET")
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(body)

    def _raw_path(self):
        # The raw request-target, before any normalisation by http.server.
        parts = self.requestline.split(" ")
        return parts[1] if len(parts) >= 2 else self.path

    def _drain(self):
        length = int(self.headers.get("Content-Length", 0) or 0)
        if length:
            self.rfile.read(length)

    def _unauthorized(self):
        self._send(401, "Unauthorized", "<html><body>401 - Unauthorized</body></html>",
                   extra={"WWW-Authenticate": 'Basic realm="secret"'})

    def do_OPTIONS(self):
        self._drain()
        self._send(200, "OK", "", extra={
            "MS-Author-Via": "DAV",
            "DAV": "1, 2",
            "Allow": "OPTIONS, TRACE, GET, HEAD, DELETE, PUT, POST, COPY, MOVE, MKCOL, PROPFIND, PROPPATCH, LOCK, UNLOCK, SEARCH",
            "Public": "OPTIONS, TRACE, GET, HEAD, DELETE, PUT, POST, COPY, MOVE, MKCOL, PROPFIND, PROPPATCH, LOCK, UNLOCK, SEARCH",
        })

    def do_PROPFIND(self):
        self._drain()
        raw = self._raw_path().split("?", 1)[0]
        host = self.headers.get("Host", "localhost")
        if raw == "/":
            body = listing(host, "").replace("secret.txt", "iisstart.htm")
            self._send(207, "Multi-Status", body, ct="text/xml")
            return
        encoded = "%c0%af" in raw.lower()
        # What the access check sees: the URL as sent (vuln) or already
        # decoded (patched). The WebDAV handler always strips the token.
        stripped = raw.lower().replace("%c0%af", "").strip("/")
        checked = raw.lower().strip("/") if MODE == "vuln" else stripped
        if checked in PROTECTED:
            self._unauthorized()
        elif stripped in PROTECTED and encoded:
            # vuln: the check missed the folder, WebDAV lists it anyway.
            self._send(207, "Multi-Status", listing(host, stripped + "/"), ct="text/xml")
        else:
            self._send(404, "Not Found", "<html><body>404 - Not Found</body></html>")

    def do_GET(self):
        raw = self._raw_path().lower().strip("/")
        if raw in PROTECTED or raw.split("/")[0] in PROTECTED:
            self._unauthorized()
        else:
            self._send(200, "OK", "<html><body>Under Construction</body></html>")

    def do_HEAD(self):
        self.do_GET()

    def do_POST(self):
        self._drain()
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
