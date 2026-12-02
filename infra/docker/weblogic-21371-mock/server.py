#!/usr/bin/env python3
# Inert mock for CVE-2022-21371 (Oracle WebLogic Server `.//WEB-INF/`
# deployment-descriptor disclosure). Pure string simulation — NO subprocess,
# exec, eval or file I/O: the "descriptors" are static strings below.
#
# The flaw: WebLogic enforces the servlet-spec /WEB-INF/ protection on the
# origin-form request path only. A request-target that is NOT origin-form
# (`GET .//WEB-INF/web.xml`, no leading slash) slips past that check, is then
# normalised to /WEB-INF/web.xml by the resource loader and the protected
# descriptor is served. The patched mode applies the protection after
# normalisation, so every spelling is refused.
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

VULN_MODE = os.environ.get("WEBLOGIC_MODE", "patched") == "vuln"

# The fake context-param secret lets the test prove the feed never copies the
# descriptor body into a finding.
WEB_XML = """<?xml version="1.0" encoding="UTF-8"?>
<web-app xmlns="http://xmlns.jcp.org/xml/ns/javaee" version="3.1">
  <display-name>noctis-weblogic-app</display-name>
  <context-param>
    <param-name>db.password</param-name>
    <param-value>NOCTIS_MOCK_SECRET_7f3a</param-value>
  </context-param>
  <servlet>
    <servlet-name>AppServlet</servlet-name>
    <servlet-class>com.example.AppServlet</servlet-class>
  </servlet>
  <servlet-mapping>
    <servlet-name>AppServlet</servlet-name>
    <url-pattern>/app/*</url-pattern>
  </servlet-mapping>
</web-app>
"""

WEBLOGIC_XML = """<?xml version="1.0" encoding="UTF-8"?>
<weblogic-web-app xmlns="http://xmlns.oracle.com/weblogic/weblogic-web-app">
  <context-root>/app</context-root>
</weblogic-web-app>
"""

INDEX = "<html><head><title>Oracle WebLogic Server</title></head><body>OK</body></html>"

ERROR_404 = (
    "<html><head><title>Error 404--Not Found</title></head><body>"
    "<h2>Error 404--Not Found</h2></body></html>"
)

DESCRIPTORS = {"/web-inf/web.xml": WEB_XML, "/web-inf/weblogic.xml": WEBLOGIC_XML}


def _normalise(target):
    """Resource-loader view of the request-target: drop a leading './', collapse
    repeated slashes, lowercase (case-insensitive file system)."""
    path = target.split("?", 1)[0]
    if path.startswith("./"):
        path = path[1:]
    path = re.sub(r"/{2,}", "/", path)
    return path.lower()


class Handler(BaseHTTPRequestHandler):
    server_version = "WebLogic Server 12.1.3.0.0"
    sys_version = ""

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

    def do_GET(self):
        target = self.path
        norm = _normalise(target)
        origin_form = target.startswith("/")

        if norm.startswith("/web-inf/") or norm.startswith("/meta-inf/"):
            # The protection check only sees origin-form targets in vuln mode.
            if VULN_MODE and not origin_form and norm in DESCRIPTORS:
                self._send(200, DESCRIPTORS[norm], "text/xml")
            else:
                self._send(404, ERROR_404)
        elif norm in ("/", "/index.html"):
            self._send(200, INDEX)
        else:
            self._send(404, ERROR_404)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
