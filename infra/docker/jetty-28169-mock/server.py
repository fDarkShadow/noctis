#!/usr/bin/env python3
"""Eclipse Jetty ConcatServlet '/%2557EB-INF/' disclosure mock (CVE-2021-28169).

Modelled on real Jetty 9.4.40 / 9.4.41 with ConcatServlet mapped at /concat (checked
against the official jetty:9.4.40-jre11 / 9.4.41-jre11 images):
vuln    — 9.4.40: /concat?/%2557EB-INF/web.xml returns the deployment descriptor
          (application/xml, 200); every other WEB-INF request is refused with 404.
patched — 9.4.41: the same request is rejected (500), plain WEB-INF stays 404.
plain_exposure (container_env) — WEB-INF/web.xml served on every path → must stay clean.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("JETTY_MODE", "patched")
VULN_MODE = MODE == "vuln"
# plain_exposure: WEB-INF served on every path (plain and encoded) — a plain exposure
# the feed must NOT attribute to CVE-2021-28169 (exercises the NASL exclusion).
PLAIN_MODE = MODE == "plain_exposure"

WEBXML_BODY = (
    '<?xml version="1.0" encoding="UTF-8"?>\n'
    '<web-app xmlns="http://xmlns.jcp.org/xml/ns/javaee" version="3.1">\n'
    '  <display-name>noctis-demo</display-name>\n'
    '  <servlet>\n'
    '    <servlet-name>concat</servlet-name>\n'
    '    <servlet-class>org.eclipse.jetty.servlets.ConcatServlet</servlet-class>\n'
    '  </servlet>\n'
    '  <servlet-mapping>\n'
    '    <servlet-name>concat</servlet-name>\n'
    '    <url-pattern>/concat</url-pattern>\n'
    '  </servlet-mapping>\n'
    '</web-app>\n'
)

NOT_FOUND = "<html><body><h2>HTTP ERROR 404 Not Found</h2></body></html>"
SERVER_ERROR = "<html><body><h2>HTTP ERROR 500 java.lang.IllegalArgumentException</h2></body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        # self.path is the raw request target — nothing is percent-decoded.
        if PLAIN_MODE and "EB-INF/web.xml" in self.path:
            self._send(200, WEBXML_BODY, "application/xml")
        elif self.path == "/concat?/%2557EB-INF/web.xml":
            if VULN_MODE:
                self._send(200, WEBXML_BODY, "application/xml")
            else:
                self._send(500, SERVER_ERROR, "text/html")
        elif self.path == "/":
            self._send(200, "<html><body>Powered by Jetty:// 9.4.40.v20210413</body></html>",
                       "text/html")
        else:
            self._send(404, NOT_FOUND, "text/html")

    def do_POST(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
