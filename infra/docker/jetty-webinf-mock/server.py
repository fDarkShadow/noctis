#!/usr/bin/env python3
"""Eclipse Jetty WEB-INF encoded-dot disclosure mock (CVE-2021-28164 / CVE-2021-34429).

vuln    — behaves like Jetty 9.4.39-9.4.42: the `%2e` bypass (CVE-2021-28164) is fixed,
          but `%u002e` and `.%00` (CVE-2021-34429) still resolve to /WEB-INF/web.xml.
patched — every WEB-INF request (plain or encoded) is refused with 404.
Plain /WEB-INF/web.xml is never served, as on a real servlet container.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("JETTY_MODE", "patched") == "vuln"

WEBXML_BODY = (
    '<?xml version="1.0" encoding="UTF-8"?>\n'
    '<web-app xmlns="http://xmlns.jcp.org/xml/ns/javaee" version="3.1">\n'
    '  <display-name>noctis-demo</display-name>\n'
    '  <servlet>\n'
    '    <servlet-name>default</servlet-name>\n'
    '    <servlet-class>org.eclipse.jetty.servlet.DefaultServlet</servlet-class>\n'
    '  </servlet>\n'
    '  <servlet-mapping>\n'
    '    <servlet-name>default</servlet-name>\n'
    '    <url-pattern>/</url-pattern>\n'
    '  </servlet-mapping>\n'
    '</web-app>\n'
)

# Encoded dot segments CVE-2021-34429 still lets through on the root context.
LEAKY_PATHS = ("/%u002e/WEB-INF/web.xml", "/.%00/WEB-INF/web.xml")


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
        if VULN_MODE and self.path in LEAKY_PATHS:
            self._send(200, WEBXML_BODY, "application/xml")
        elif self.path == "/":
            self._send(200, "<html><body>Powered by Jetty:// 9.4.40.v20210413</body></html>",
                       "text/html")
        else:
            self._send(404, "<html><body><h2>HTTP ERROR 404 Not Found</h2></body></html>",
                       "text/html")

    def do_POST(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
