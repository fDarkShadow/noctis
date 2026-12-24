#!/usr/bin/env python3
"""Sonatype Nexus Repository 2 (CVE-2025-9868): status, repository list and remote browser.

NEXUS_MODE: vuln (2.15.2-03), patched (a Nexus Repository 3 server, which has no 2.x REST API),
other (another application serving a status document)."""
import os
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mocklib import serve

MODE = os.environ.get("NEXUS_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/xml"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "other" and self.path.endswith("/service/local/status"):
            return self._send(200, "<status><data><appName>Build Server</appName><version>2.4.1</version></data></status>")
        if MODE != "vuln":
            return self._send(404, "<html><title>404 - Not Found</title></html>", "text/html")
        if self.path == "/nexus/service/local/status":
            return self._send(200, "<status><data><appName>Nexus Repository Manager</appName>"
                              "<version>2.15.2-03</version></data></status>")
        if self.path == "/nexus/service/local/repositories":
            item = "<repositories-item><repoType>{}</repoType><id>{}</id></repositories-item>"
            return self._send(200, "<repositories><data>" + item.format("hosted", "releases")
                              + item.format("proxy", "maven-proxy") + "</data></repositories>")
        prefix = "/nexus/service/local/repositories/maven-proxy/remotebrowser/"
        if self.path.startswith(prefix):
            url = self.path[len(prefix):]
            if url.startswith(("http://", "https://")):
                try:
                    urllib.request.urlopen(url + "?delimiter=/", timeout=5).read(1024)
                except Exception:
                    pass
            return self._send(200, '{"data":[]}', "application/json")
        self._send(400 if "/remotebrowser/" in self.path else 404, "<html><title>Error</title></html>", "text/html")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
