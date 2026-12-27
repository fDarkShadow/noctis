#!/usr/bin/env python3
"""WSO2 authentication endpoint organisation picker (CVE-2024-5962).

WSO2_MODE: vuln (tag printed as sent), patched (encoded), blocked (page refused, affected version),
is (Identity Server: tag printed, no API Manager version), echo (every parameter echoed on an unrelated page).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("WSO2_MODE", "patched")

PAGE = ("<html><head><title>WSO2 API Manager</title></head><body><h2>Select Your Organization</h2>"
        '<form id="pin_form" action="/commonauth" method="GET">'
        '<input id="orgId" type="radio" name="orgId" value="a" required>\n<label>{org} : </label> <label>b</label><br>'
        '<input id="sessionDataKey" name="sessionDataKey" type="hidden" value="c"/></form></body></html>')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html;charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if MODE == "echo":
            self._send(200, "<html><body>" + unquote(url.query) + "</body></html>")
        elif url.path == "/authenticationendpoint/select_org.jsp" and MODE != "blocked":
            org = parse_qs(url.query).get("org_1", [""])[0]
            self._send(200, PAGE.format(org=org if MODE in ("vuln", "is") else html.escape(org)))
        elif url.path == "/services/Version" and MODE != "is":
            self._send(200, '<ns:getVersionResponse xmlns:ns="http://version.services.core.carbon.wso2.org">'
                            "<return>WSO2 API Manager-4.3.0</return></ns:getVersionResponse>", "text/xml")
        else:
            self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
