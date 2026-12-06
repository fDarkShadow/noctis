#!/usr/bin/env python3
"""Greenbone Security Assistant web server (gsad) mock — CVE-2018-25016.

Reproduces the "/" handling of gsad src/gsad.c (greenbone/gsa):

  vuln    (GSA 7.0.2): send_redirect_to_urn() builds the 303 Location and body
          from the client's Host header, unchecked.
  patched (GSA 7.0.3): validate_host_header() first — only the names gsad
          listens on (here: localhost, 127.0.0.1, ::1 and the container's own
          addresses) are accepted; anything else gets 400 HOST_HEADER_ERROR_PAGE.
"""
import os
import socket
import ssl
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN_MODE = os.environ.get("GSAD_MODE", "patched") == "vuln"

DEFAULT_FILE = "/login/login.html"

# send_redirect_to_uri() body, verbatim format string.
REDIRECT_BODY = ("<html><body>Code 303 - Redirecting to"
                 " <a href=\"%s\">%s<a/></body></html>\n")

# GSA 7.0.3 HOST_HEADER_ERROR_PAGE.
HOST_HEADER_ERROR_PAGE = (
    "<html>"
    "<head><title>Invalid request</title></head>"
    "<body>The request contained an unknown or invalid Host header."
    " If you are trying to access GSA via its hostname or a proxy,"
    " make sure GSA is set up to allow it."
    "</body>"
    "</html>")

LOGIN_PAGE = ("<html><head><title>Greenbone Security Assistant</title></head>"
              "<body><form action=\"/omp\" method=\"post\">"
              "<input name=\"login\"/><input name=\"password\" type=\"password\"/>"
              "</form></body></html>")


def _local_names():
    names = {"localhost", "127.0.0.1", "::1"}
    try:
        names.add(socket.gethostname())
        for info in socket.getaddrinfo(socket.gethostname(), None):
            names.add(info[4][0])
    except OSError:
        pass
    return names


ALLOWED_HOSTS = _local_names()


def _host_name(header):
    """validate_host_header(): strip the port / IPv6 brackets."""
    if header.startswith("[") and "]" in header:
        return header[1:header.index("]")]
    if header.count(":") == 1:
        return header.split(":", 1)[0]
    return header


class Handler(BaseHTTPRequestHandler):
    server_version = ""
    sys_version = ""

    def log_message(self, *args):
        pass

    def version_string(self):
        return ""

    def _send(self, code, body, ct="text/html", extra=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.send_header("X-Frame-Options", "SAMEORIGIN")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        self.wfile.write(body)

    def _redirect_to_urn(self, urn):
        host = self.headers.get("Host")
        if host is None:
            self._send(400, "<html><body>Bad request.</body></html>")
            return
        if not VULN_MODE and (host == "" or _host_name(host) not in ALLOWED_HOSTS):
            self._send(400, HOST_HEADER_ERROR_PAGE)
            return
        protocol = "https" if isinstance(self.connection, ssl.SSLSocket) else "http"
        uri = "%s://%s%s" % (protocol, host, urn)
        self._send(303, REDIRECT_BODY % (uri, uri),
                   extra={"Location": uri, "Expires": "-1",
                          "Cache-Control": "no-cache"})

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        if path in ("/", "/login/"):
            self._redirect_to_urn(DEFAULT_FILE)
        elif path == DEFAULT_FILE:
            self._send(200, LOGIN_PAGE)
        else:
            self._send(404, "<html><body>Not found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
