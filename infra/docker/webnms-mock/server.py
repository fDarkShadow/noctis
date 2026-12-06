#!/usr/bin/env python3
"""Mock for CVE-2016-6601 (WebNMS Framework 5.2 / 5.2 SP1 FetchFile path traversal).

Every mode identifies as a WebNMS Framework web client and exposes /servlets/FetchFile (and a
FileUploadServlet answering GET with 405, as the OpenVAS NASL expects), so the TN is non-trivial:
  vuln          — FetchFile resolves fileName against the install dir without sanitising ../ ;
                  a climb that resolves to /etc/passwd returns the Linux passwd file (200).
  vuln_windows  — same bug on a Windows install: a climb that resolves to /windows/win.ini returns win.ini;
                  etc/passwd does not exist there (404).
  patched       — any fileName containing .. is refused (403); the banner is unchanged.
"""
import os
import posixpath
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("WEBNMS_MODE", "patched")

PASSWD = (
    "root:x:0:0:root:/root:/bin/bash\n"
    "bin:x:1:1:bin:/bin:/sbin/nologin\n"
    "webnms:x:500:500:WebNMS:/opt/WebNMS:/bin/bash\n"
)
WIN_INI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n[files]\r\n[Mail]\r\nMAPI=1\r\n"
# Directory FetchFile resolves fileName against (an excess ../ stops at /).
BASE_DIR = "/opt/WebNMS/apache/tomcat/webapps/ROOT"
INDEX = "<html><head><title>WebNMS Framework</title></head><body>WebNMS Framework 5.2 SP1 Web Client</body></html>\n"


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

    def _fetch_file(self, query):
        name = parse_qs(query).get("fileName", [""])[0].replace("\\", "/")
        if ".." in name and MODE == "patched":
            return self._send(403, "<html><body>Invalid file name</body></html>\n")
        resolved = posixpath.normpath(posixpath.join(BASE_DIR, name))
        if MODE == "vuln" and resolved == "/etc/passwd":
            return self._send(200, PASSWD, ct="application/octet-stream")
        if MODE == "vuln_windows" and resolved.lower() == "/windows/win.ini":
            return self._send(200, WIN_INI, ct="application/octet-stream")
        return self._send(404, "<html><body>File not found</body></html>\n")

    def do_GET(self):
        url = urlsplit(self.path)  # raw request-target: http.server does not normalise ../
        if url.path == "/":
            self._send(200, INDEX)
        elif url.path == "/servlets/FileUploadServlet":
            self._send(405, "<html><body>HTTP method GET is not supported by this URL</body></html>\n")
        elif url.path == "/servlets/FetchFile":
            self._fetch_file(url.query)
        else:
            self._send(404, "<html><body>404 Not Found</body></html>\n")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
