#!/usr/bin/env python3
import os
from urllib.parse import unquote
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("OSHMI_MODE", "patched")

PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
WININI = "; for 16-bit app support\r\n[fonts]\r\n[extensions]\r\n[mci extensions]\r\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path, _, query = self.path.partition("?")
        if MODE == "catchall":
            return self._send(200, "OSHMI\n" + PASSWD + WININI)
        if path == "/htdocs/about.html":
            product = "OSHMI" if MODE != "other" else "Open HMI"
            return self._send(200, "<html><head><title>About %s</title></head></html>" % product)
        if path != "/htdocs/proxy.php" or not query.startswith("URL="):
            return self._send(404, "Not found")
        # PHP decodes the parameter once, proxy.php a second time before the check
        url = unquote(unquote(query[4:]))
        if url.lower().startswith("file:"):
            return self._send(200, "")
        if MODE != "patched":
            url = unquote(url)  # third decoding, just before curl
        if url == "file:///etc/passwd" and MODE in ("vuln", "other"):
            return self._send(200, PASSWD)
        if url == "file:///C:/Windows/win.ini" and MODE == "vuln_windows":
            return self._send(200, WININI)
        self._send(200, "")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
