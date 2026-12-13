#!/usr/bin/env python3
"""Apache Axis2 mock for the xsd parameter traversal. AXXSD_MODE: vuln (?xsd=../conf/axis2.xml returns axis2.xml),
patched (the xsd parameter is checked), echo (every xsd request returns axis2.xml -> the missing-path control suppresses).
Services are listed under /axis2/services/listServices."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("AXXSD_MODE", "patched")
LIST = (b"<html><body><h2>Available services</h2>"
        b"<a href=\"http://localhost:8080/axis2/services/Version?wsdl\">Version</a>"
        b"<a href=\"http://localhost:8080/axis2/services/Echo?wsdl\">Echo</a></body></html>")
CONF = b"<?xml version=\"1.0\"?><axisconfig name=\"AxisJava2.0\"><parameter name=\"hotdeployment\">true</parameter></axisconfig>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        u = urlsplit(self.path)
        if u.path == "/axis2/services/listServices":
            return self._send(200, LIST)
        if u.path.startswith("/axis2/services/") and u.path.split("/")[-1] in ("Version", "Echo"):
            xsd = (parse_qs(u.query).get("xsd") or [""])[0]
            if xsd:
                if MODE == "echo" or (MODE == "vuln" and xsd == "../conf/axis2.xml"):
                    return self._send(200, CONF, "text/xml")
                return self._send(404, b"xsd not found")
            return self._send(200, b"<html>service</html>")
        self._send(404, b"Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
