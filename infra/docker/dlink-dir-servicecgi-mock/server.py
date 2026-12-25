#!/usr/bin/env python3
"""D-Link DIR service.cgi (CVE-2018-25115). Modes: vuln, patched (reflects the request), other (not a D-Link page, but runs commands)."""
import os, re, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote
from mocklib import serve

MODE = os.environ.get("DIR_SERVICECGI_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    server_version = "Mathopd/1.5p6"
    sys_version = ""

    def log_message(self, *a):
        pass

    def _send(self, code, body, ct="text/html", headers=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")

    def do_GET(self):
        name = "Acme RT-1" if MODE == "other" else "DIR-600"
        self._send(200, f'<html><head><title>{name}</title></head><body><div class="pp">Product Page : '
                   + ('' if MODE == "other" else '<a href="http://support.dlink.com">')
                   + f'{name}</a></div><form action="session.cgi"></form></body></html>')

    def do_POST(self):
        body = self._body()
        if self.path != "/service.cgi":
            return self._send(404, "Not found")
        if MODE == "patched":
            return self._send(200, "<report><result>FAILED</result><message>Not authorized: " + body + "</message></report>", "text/xml")
        out = []
        for part in unquote(body).split("&")[1:]:
            if part.startswith("echo "):
                out.append(part[5:].replace('""', ""))
        self._send(200, "<?xml version=\"1.0\"?><report>\n" + "\n".join(out) + "\n</report>", "text/xml")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
