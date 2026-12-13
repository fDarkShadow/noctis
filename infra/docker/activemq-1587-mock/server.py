#!/usr/bin/env python3
"""Mock of the Apache ActiveMQ <= 5.3.1 web console (CVE-2010-1587).

Vuln mode: a request path starting with a double slash makes the embedded Jetty serve the
JSP file as text (raw source with the EL fragment); the normal path renders the page.
Patched mode: the double-slash path is treated like the single-slash one.
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("ACTIVEMQ_MODE", "patched") == "vuln"
SOURCE = '<%@ page session="true" %>\n<c:out value="${sessionScope[\"secret\"]}"/>\n<html><title>Queues</title></html>'
RENDERED = "<html><title>Queues</title><table></table></html>"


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

    def do_GET(self):
        # http.server collapses a leading "//" in self.path: route on the raw request line
        raw = self.requestline.split(" ")[1].split("?")[0]
        if raw == "//admin/queues.jsp" and VULN_MODE:
            self._send(200, SOURCE, "text/plain")
        elif raw in ("/admin/queues.jsp", "//admin/queues.jsp"):
            self._send(200, RENDERED)
        else:
            self._send(404, "Not found", "text/plain")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
