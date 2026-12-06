#!/usr/bin/env python3
"""WordPress XML-RPC pingback.ping mock for the glibc GHOST feed (CVE-2015-0235).

WordPress resolves the pingback *source* host with PHP gethostbyname() (from
wp_http_validate_url) before any other check. On a vulnerable glibc a host name
of ~2500 digits overflows the heap and kills the PHP worker.

GHOST_MODE:
  vuln      — mod_php shape: the worker dies, the connection closes with no reply
  vuln_fpm  — Apache + FastCGI shape: the front-end answers 500
  vuln_nginx — nginx + PHP-FPM shape: the front-end answers 502 Bad Gateway
  patched   — fixed glibc: the lookup just fails, WordPress returns a fault
  long_500  — not vulnerable, but a length limit / WAF answers 500 to any
              host name over 255 bytes (must NOT be reported)
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn
from mocklib import serve

MODE = os.environ.get("GHOST_MODE", "patched")
IPV4 = re.compile(r"^(([1-9]?\d|1\d\d|25[0-5]|2[0-4]\d)\.){3}([1-9]?\d|1\d\d|25[0-5]|2[0-4]\d)$")
DIGITS_DOTS = re.compile(r"^[0-9.]+$")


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
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)
        self.close_connection = True

    def do_GET(self):
        if self.path == "/xmlrpc.php":
            self._send(405, "XML-RPC server accepts POST requests only.", "text/plain")
        else:
            self._send(404, "Not found", "text/html")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length).decode("latin-1")
        if self.path != "/xmlrpc.php":
            self._send(404, "Not found", "text/html")
            return
        strings = re.findall(r"<string>(.*?)</string>", body, re.S)
        if "pingback.ping" not in body or len(strings) < 2:
            self._send(200, fault(-32700, "parse error. not well formed"))
            return
        m = re.match(r"^https?://([^/:#?]+)", strings[0])
        host = m.group(1).strip(".") if m else ""
        if MODE == "long_500" and len(host) > 255:
            self._send(500, "<html><head><title>500 Internal Server Error</title></head></html>", "text/html")
            return
        if not host:
            self._send(200, fault(0, "A valid URL was not provided."))
            return
        if IPV4.match(host):
            parts = [int(x) for x in host.split(".")]
            private = parts[0] in (127, 10) or (parts[0] == 172 and 16 <= parts[1] <= 31) \
                or (parts[0] == 192 and parts[1] == 168)
            if private:
                self._send(200, fault(0, "A valid URL was not provided."))
                return
        elif MODE in ("vuln", "vuln_fpm", "vuln_nginx") and len(host) > 1000 and DIGITS_DOTS.match(host):
            # gethostbyname() overflows the heap: the PHP worker segfaults.
            if MODE == "vuln_nginx":
                self._send(502, "<html><head><title>502 Bad Gateway</title></head></html>", "text/html")
            elif MODE == "vuln_fpm":
                self._send(500, "<html><head><title>500 Internal Server Error</title></head></html>", "text/html")
            else:
                self.close_connection = True
                self.connection.close()
            return
        self._send(200, fault(0, "Is there no link to us?"))


class Server(ThreadingMixIn, HTTPServer):
    daemon_threads = True


if __name__ == "__main__":
    serve(Handler, Server)
