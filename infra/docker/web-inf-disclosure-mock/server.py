#!/usr/bin/env python3
"""/WEB-INF/web.xml deployment-descriptor disclosure mock.

WEBINF_MODE:
  vuln           only /static/WEB-INF/web.xml is served (Grails Resources
                 plugin, CVE-2014-0053 / -2857 / -2858)
  vuln_webadmin  only /WebAdmin/WEB-INF/web.xml is served (NetWare Web Manager,
                 CVE-2004-2734)
  vuln_root      GET /WEB-INF/web.xml serves the descriptor (plain web server
                 publishing an exploded webapp — no CVE); the descriptor uses a
                 multi-line opening tag, CRLF line ends and trailing blanks
  ctrl_reset     like vuln_root, but the absent-file control request gets its
                 connection closed without a reply: fail-closed → no finding
  blanket        any URL containing "WEB-INF/web.xml" gets the descriptor
                 (honeypot-style responder: the absent-file control must
                 suppress the finding)
  vuln_dotslash  only /./WEB-INF/web.xml is served (CVE-2001-0179, JRun 3.0)
  vuln_lower     only /web-inf/web.xml is served (case-insensitive file system)
  blanket_dot    any URL under /./WEB-INF/ gets the descriptor (honeypot-style
                 responder: the absent-file control must suppress the finding)
  vuln_slashdotdot        only //../WEB-INF/web.xml is served (CVE-2022-31268);
                          routed on the raw request line (http.server collapses "//")
  vuln_slashdotdot_res    only /resources//../WEB-INF/web.xml is served (Gitblit 1.9.3)
  vuln_slashdotdot_lower  only //../web-inf/web.xml is served
  blanket_dd              any raw URL containing "/../WEB-INF/" or "/../web-inf/" gets
                          the descriptor (honeypot-style responder: the control must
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

# Real-world layout variant: attributes on the lines after "<web-app", CRLF,
# trailing blanks, compact one-line <servlet> elements.
WEB_XML_ROOT = (
    '<?xml version="1.0" encoding="UTF-8"?>\r\n'
    "<web-app\r\n"
    '    xmlns="http://java.sun.com/xml/ns/javaee"\r\n'
    '    version="2.5">\r\n'
    "  <context-param><param-name>secret</param-name>"
    "<param-value>NOCTIS_SECRET_MUST_NOT_LEAK</param-value></context-param>\r\n"
    "  <servlet><servlet-name>a</servlet-name><servlet-class>A</servlet-class></servlet>\r\n"
    "</web-app>  \r\n"
)

SERVED = {
    "vuln": ("/static/WEB-INF/web.xml", WEB_XML),
    "vuln_webadmin": ("/WebAdmin/WEB-INF/web.xml", WEB_XML),
    "vuln_root": ("/WEB-INF/web.xml", WEB_XML_ROOT),
    "ctrl_reset": ("/WEB-INF/web.xml", WEB_XML_ROOT),
    "vuln_dotslash": ("/./WEB-INF/web.xml", WEB_XML),
    "vuln_lower": ("/web-inf/web.xml", WEB_XML),
}

# Modes routed on the raw request target (leading "//" and "/../" intact).
RAW_SERVED = {
    "vuln_slashdotdot": "//../WEB-INF/web.xml",
    "vuln_slashdotdot_res": "/resources//../WEB-INF/web.xml",
    "vuln_slashdotdot_lower": "//../web-inf/web.xml",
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
        parts = self.requestline.split(" ")
        raw = (parts[1] if len(parts) > 1 else self.path).split("?", 1)[0]
        if MODE in RAW_SERVED:
            if raw == RAW_SERVED[MODE]:
                self._send(200, WEB_XML, "application/xml")
            else:
                self._send(404, NOT_FOUND, "text/html")
            return
        if MODE == "blanket_dd":
            if "/../WEB-INF/" in raw or "/../web-inf/" in raw:
                self._send(200, WEB_XML, "application/xml")
            else:
                self._send(404, NOT_FOUND, "text/html")
            return
        if MODE == "ctrl_reset" and "noctis-absent" in path:
            self.close_connection = True
            return
        if MODE in SERVED and path == SERVED[MODE][0]:
            self._send(200, SERVED[MODE][1], "application/xml")
        elif MODE == "blanket" and "WEB-INF/web.xml" in path:
            self._send(200, WEB_XML, "application/xml")
        elif MODE == "blanket_dot" and path.startswith("/./WEB-INF/"):
            self._send(200, WEB_XML, "application/xml")
        elif path == "/":
            self._send(200, "<html><body>It works</body></html>", "text/html")
        else:
            self._send(404, NOT_FOUND, "text/html")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
