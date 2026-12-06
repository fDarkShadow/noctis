#!/usr/bin/env python3
"""Apache httpd mod_proxy mock for CVE-2021-40438 (unix: URI SSRF).

Answers like a real httpd with `ProxyPass "/" "http://127.0.0.1:9/"`:

- vuln (2.4.48): a request whose query is `unix:<long path>|http://host[:port]/path`
  makes the proxy fall back to the URL after "|". The mock really fetches it:
  a host that does not resolve gets the real 502 page "DNS lookup failure for:
  <host>", a reachable one (the OOB server) is called and its reply returned.
- patched (2.4.49+): the URL after "|" is ignored and the configured backend
  (closed port) answers 503 Service Unavailable, as the real fixed release does.
- any other request: a plain page.
"""
import os
import re
import socket
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from socketserver import ThreadingMixIn

from mocklib import serve

VULN_MODE = os.environ.get("APACHE_PROXY_MODE", "patched") == "vuln"

PAGE_502 = (
    '<!DOCTYPE HTML PUBLIC "-//IETF//DTD HTML 2.0//EN">\n<html><head>\n'
    "<title>502 Proxy Error</title>\n</head><body>\n<h1>Proxy Error</h1>\n"
    "<p>The proxy server received an invalid\nresponse from an upstream server.<br />\n"
    "The proxy server could not handle the request<p>Reason: <strong>{reason}</strong></p></p>\n"
    "</body></html>\n"
)
PAGE_503 = (
    '<!DOCTYPE HTML PUBLIC "-//IETF//DTD HTML 2.0//EN">\n<html><head>\n'
    "<title>503 Service Unavailable</title>\n</head><body>\n<h1>Service Unavailable</h1>\n"
    "<p>The server is temporarily unable to service your\nrequest due to maintenance downtime or capacity\n"
    "problems. Please try again later.</p>\n</body></html>\n"
)

# ?unix:<path>|http://host[:port]/rest — the socket path must be overlong for the bug.
UNIX_RE = re.compile(r"[?&]unix:([^|]*)\|(https?://([^/:?#]+)(?::\d+)?[^ ]*)", re.I)


class Handler(BaseHTTPRequestHandler):
    server_version = "Apache/2.4.48" if VULN_MODE else "Apache/2.4.51"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=iso-8859-1"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        m = UNIX_RE.search(self.path)
        if not m:
            self._send(200, "<html><body><h1>It works!</h1></body></html>\n")
            return
        if not VULN_MODE or len(m.group(1)) < 108:
            # Fixed release / short socket path: the configured backend is used.
            self._send(503, PAGE_503)
            return
        url, host = m.group(2), m.group(3)
        try:
            socket.getaddrinfo(host, None)
        except socket.gaierror:
            self._send(502, PAGE_502.format(reason="DNS lookup failure for: " + host))
            return
        try:
            with urllib.request.urlopen(url, timeout=5) as r:
                self._send(r.status, r.read(), r.headers.get("Content-Type", "text/plain"))
        except Exception:
            self._send(502, PAGE_502.format(reason="Error reading from remote server"))

    def do_POST(self):
        self.do_GET()


class ThreadingHTTPServer(ThreadingMixIn, HTTPServer):
    daemon_threads = True


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
