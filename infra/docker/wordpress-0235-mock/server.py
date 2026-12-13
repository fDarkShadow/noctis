#!/usr/bin/env python3
"""WordPress XML-RPC pingback.ping mock for CVE-2013-0235 (WordPress < 3.5.1).

WP_MODE=vuln:    pingback.ping fetches any source URL, loopback included, with
                 wp_remote_get(). A source that answers gets the usual
                 "does not contain a link" fault; one that cannot be reached
                 gets "The source URL does not exist."
WP_MODE=patched: 3.5.1 uses wp_safe_remote_get(), which refuses loopback and
                 private hosts: every such source is "does not exist".
"""
import os
import re
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("WP_MODE", "patched") == "vuln"
CLOSED_PORTS = {"1", "22", "25"}


def fault(code, msg):
    return (
        '<?xml version="1.0" encoding="UTF-8"?>\n<methodResponse>\n  <fault>\n    <value>\n      <struct>\n'
        f"        <member><name>faultCode</name><value><int>{code}</int></value></member>\n"
        f"        <member><name>faultString</name><value><string>{msg}</string></value></member>\n"
        "      </struct>\n    </value>\n  </fault>\n</methodResponse>\n"
    )


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/xml; charset=UTF-8"):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True

    def do_GET(self):
        if self.path.split("?")[0] == "/xmlrpc.php":
            self._send(405, "XML-RPC server accepts POST requests only.", "text/plain")
        else:
            self._send(404, "Not found", "text/html")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode("latin-1")
        if self.path.split("?")[0] != "/xmlrpc.php":
            self._send(404, "Not found", "text/html")
            return
        strings = re.findall(r"<string>(.*?)</string>", body, re.S)
        if "pingback.ping" not in body or len(strings) < 2:
            self._send(200, fault(-32700, "parse error. not well formed"))
            return
        src = strings[0]
        m = re.match(r"^https?://([^/:#?]+)(?::(\d+))?", src)
        if not m:
            self._send(200, fault(16, "The source URL does not exist."))
            return
        host, port = m.group(1), m.group(2) or "80"
        loopback = host in ("localhost", "127.0.0.1", "::1")
        if loopback:
            if VULN and port not in CLOSED_PORTS:
                try:
                    urllib.request.urlopen(src, timeout=5).read(64)
                except Exception:
                    pass
                self._send(200, fault(17, "The source URL does not contain a link to this URL."))
            else:
                self._send(200, fault(16, "The source URL does not exist."))
            return
        if host == "i-dont-exist":
            self._send(200, fault(16, "The source URL does not exist."))
            return
        if VULN:
            try:
                urllib.request.urlopen(src, timeout=5).read(64)
            except Exception:
                pass
            self._send(200, fault(17, "The source URL does not contain a link to this URL."))
        else:
            self._send(200, fault(16, "The source URL does not exist."))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
