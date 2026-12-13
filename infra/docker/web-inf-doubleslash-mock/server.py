#!/usr/bin/env python3
"""'//WEB-INF/' deployment-descriptor disclosure mock (Jetty 6.1.5/6.1.6, Tomcat < 3.2.1, JRun 3.0).

WEBINF_DBL_MODE:
  vuln         //WEB-INF/web.xml serves the descriptor (double slash defeats the WEB-INF check)
  vuln_lower   only //web-inf/web.xml serves it (case-insensitive file system)
  plain        /WEB-INF/web.xml is served as well (plain exposure, not this bypass)
  ctrl_reset   like vuln, but the absent-file control gets its connection closed
  blanket      every URL except the plain /WEB-INF/web.xml containing "WEB-INF/web.xml" (any case) gets the descriptor
  patched      WEB-INF protected: 404 whose error page quotes a web.xml example
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("WEBINF_DBL_MODE", "patched")

WEB_XML = """<?xml version="1.0" encoding="UTF-8"?>
<web-app xmlns="http://xmlns.jcp.org/xml/ns/javaee" version="3.1">
  <context-param>
    <param-name>db.password</param-name>
    <param-value>NOCTIS_SECRET_MUST_NOT_LEAK</param-value>
  </context-param>
  <servlet>
    <servlet-name>main</servlet-name>
    <servlet-class>com.example.MainServlet</servlet-class>
  </servlet>
  <servlet-mapping>
    <servlet-name>main</servlet-name>
    <url-pattern>/app/*</url-pattern>
  </servlet-mapping>
</web-app>
"""

NOT_FOUND = """<html><head><title>404 Not Found</title></head><body>
<h1>Not Found</h1><p>The requested resource is protected.</p>
<pre>
<web-app>
  <servlet>example</servlet>
</web-app>
</pre>
</body></html>
"""

SERVED = {
    "vuln": ["//WEB-INF/web.xml"],
    "ctrl_reset": ["//WEB-INF/web.xml"],
    "vuln_lower": ["//web-inf/web.xml"],
    "plain": ["//WEB-INF/web.xml", "/WEB-INF/web.xml"],
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        # http.server collapses a leading "//" in self.path: route on the raw request line.
        raw = self.requestline.split(" ")[1].split("?", 1)[0]
        if MODE == "ctrl_reset" and "noctis-absent" in raw:
            self.close_connection = True
            return
        if raw in SERVED.get(MODE, []):
            self._send(200, WEB_XML, "application/xml")
        elif MODE == "blanket" and raw != "/WEB-INF/web.xml" and "web-inf/web.xml" in raw.lower():
            self._send(200, WEB_XML, "application/xml")
        elif raw == "/":
            self._send(200, "<html><body>It works</body></html>", "text/html")
        else:
            self._send(404, NOT_FOUND, "text/html")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
