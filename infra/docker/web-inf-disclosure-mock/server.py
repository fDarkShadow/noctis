#!/usr/bin/env python3
"""/WEB-INF/web.xml deployment-descriptor disclosure mock.

WEBINF_MODE:
  vuln           GET /WEB-INF/web.xml serves the descriptor (plain web server
                 publishing an exploded webapp)
  vuln_webadmin  only /WebAdmin/WEB-INF/web.xml is served (NetWare Web Manager)
  vuln_static    only /static/WEB-INF/web.xml is served (Grails Resources plugin)
  blanket        any URL containing "WEB-INF/web.xml" gets the descriptor
                 (honeypot-style responder: the absent-file control must
                 suppress the finding)
  patched        WEB-INF is protected: 404 whose error page quotes a web.xml
                 example (an error page carrying XML must not match)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("WEBINF_MODE", "patched")

WEB_XML = """<?xml version="1.0" encoding="UTF-8"?>
<web-app xmlns="http://xmlns.jcp.org/xml/ns/javaee" version="3.1">
  <display-name>noctis-demo</display-name>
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
    "vuln": "/WEB-INF/web.xml",
    "vuln_webadmin": "/WebAdmin/WEB-INF/web.xml",
    "vuln_static": "/static/WEB-INF/web.xml",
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
        path = self.path.split("?", 1)[0]
        if MODE in SERVED and path == SERVED[MODE]:
            self._send(200, WEB_XML, "application/xml")
        elif MODE == "blanket" and "WEB-INF/web.xml" in path:
            self._send(200, WEB_XML, "application/xml")
        elif path == "/":
            self._send(200, "<html><body>It works</body></html>", "text/html")
        else:
            self._send(404, NOT_FOUND, "text/html")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
