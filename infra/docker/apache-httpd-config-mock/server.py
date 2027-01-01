#!/usr/bin/env python3
"""Apache httpd mock for the configuration-dependent flaws (one path per feed).

APACHE_MODE=vuln replays what a vulnerable, suitably configured httpd answers;
APACHE_MODE=patched replays the fixed release with the same configuration.
"""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mocklib import serve

VULN = os.environ.get("APACHE_MODE", "patched") == "vuln"
VERSION = os.environ.get("APACHE_VERSION", "2.4.39" if VULN else "2.4.64")

INDEX = b"<html><body><h1>It works!</h1></body></html>\n"
SOURCE = b"<?php\n// NOCTIS mock front controller\nrequire 'app.php';\n"
PASSWD = b"root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    timeout = 60

    def log_message(self, *args):
        pass

    def version_string(self):
        return f"Apache/{VERSION} ({os.environ.get('APACHE_OS', 'Unix')})"

    def _send(self, code, body=b"", ct="text/html", headers=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for name, value in headers:
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(body)))
        if self.close_connection:
            self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self):
        if VULN and self.path == "*" and "TLS/" in self.headers.get("Upgrade", ""):
            self.close_connection = True
            self.wfile.write(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: TLS/1.0, HTTP/1.1\r\n"
                             b"Connection: Upgrade\r\n\r\n")
            return
        self._send(200)

    def do_POST(self):
        # CVE-2022-22720: the body is never sent by the probe. Wait as
        # mod_reqtimeout does; a vulnerable httpd then sends its 403 and keeps
        # the connection, so the bytes sent next are read as a new request.
        if self.path == "/.htaccess" and self.headers.get("Content-Length"):
            time.sleep(10)
            if VULN:
                self.close_connection = False
                self._send(403, "Forbidden")
            else:
                self.close_connection = True
                self._send(408, "Request Timeout")
            return
        self.close_connection = True
        self._send(404, "Not Found")

    def do_GET(self):
        path = self.path
        if path.startswith("http://"):  # forward proxy, unresolvable host
            host = path[7:].split("/")[0]
            self._send(502, f"<h1>Proxy Error</h1><p>Reason: <strong>DNS lookup failure for: {host}</strong></p>")
            return
        if path == "/":
            self._send(200, SOURCE if VULN else INDEX)
        elif re.fullmatch(r"/noctis[0-9a-f]{10}", path):  # FallbackResource
            self._send(200, SOURCE if VULN else INDEX)
        elif path == "/index.php":
            self._send(200, INDEX)
        elif path == "/index.html":
            self._send(200, INDEX)
        elif re.fullmatch(r"/index\.html%3fnoctis[0-9a-f]{10}\.1\.css", path):
            self._send(200, INDEX) if VULN else self._send(403, "Forbidden")
        elif path == "/etc/passwd%3f.1.css":
            self._send(200, PASSWD, "text/css") if VULN else self._send(403, "Forbidden")
        elif re.fullmatch(r"/noctisa[0-9a-f]{8}(%0a)?/noctisb[0-9a-f]{8}/?", path):
            host = self.headers.get("Host", "localhost")
            target = path.split("%0a")[0] if VULN else path
            self._send(302, headers=[("Location", f"https://{host}{target}")])
        elif re.fullmatch(r"/%5cnoctis[0-9a-f]{10}\.invalid/x\.html", path):
            link = '<em><a href="/%5c">GET&nbsp;/\\</a></em>.' if VULN else ""
            self._send(502, "<h1>Proxy Error</h1><p>The proxy server received an invalid\r\n"
                            "response from an upstream server.<br />\r\n"
                            f"The proxy server could not handle the request {link}<p>"
                            "Reason: <strong>Error reading from remote server</strong></p></p>")
        elif path == "/cgi-bin/printenv":
            env = "SERVER_SOFTWARE=Apache\nREQUEST_METHOD=GET\n"
            if VULN and self.headers.get("Proxy"):
                env += f"HTTP_PROXY={self.headers['Proxy']}\n"
            self._send(200, env, "text/plain")
        else:
            self._send(404, "Not Found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
