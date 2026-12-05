#!/usr/bin/env python3
# Mock for CVE-2017-14085 — Trend Micro OfficeScan 11.0 / XG unauthenticated
# NT domain disclosure through the web console CGI
# /officescan/console/RemoteInstallCGI/cgiGetNTDomain.exe.
#
# The unfixed CGI answers anyone with the NT domains / workgroups the server
# sees on its network, as the JSON document shown in the original advisory:
#   { "ERROR" : { "ERROR_CODE" : 0 }, "RESPONSE" : { "NODES" : [ {"NAME":...} ] } }
#
# OFFICESCAN_MODE
#   vuln      : console under /officescan (default install), CGI answers the
#               domain list without a session.
#   vuln_root : same, but the console is published at the web root
#               (/console/...) — exercises the feed's second path.
#   patched   : the CGI requires an authenticated console session and answers
#               an error document without any NODES list.
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit

from mocklib import serve

MODE = os.environ.get("OFFICESCAN_MODE", "patched")
CGI = "/console/RemoteInstallCGI/cgiGetNTDomain.exe"
PREFIX = "" if MODE == "vuln_root" else "/officescan"

DOMAINS_JSON = (
    "{\r\n"
    "   \"ERROR\" : {\r\n"
    "      \"ERROR_CODE\" : 0\r\n"
    "   },\r\n"
    "   \"RESPONSE\" : {\r\n"
    "      \"NODES\" : [\r\n"
    "         {\r\n"
    "            \"NAME\" : \"Corpnet\"\r\n"
    "         },\r\n"
    "         {\r\n"
    "            \"NAME\" : \"Printserver\"\r\n"
    "         },\r\n"
    "         {\r\n"
    "            \"NAME\" : \"Workgroup\"\r\n"
    "         }\r\n"
    "      ]\r\n"
    "   }\r\n"
    "}\r\n"
)

DENIED_JSON = (
    "{\r\n"
    "   \"ERROR\" : {\r\n"
    "      \"ERROR_CODE\" : 3\r\n"
    "   },\r\n"
    "   \"RESPONSE\" : {\r\n"
    "   }\r\n"
    "}\r\n"
)

LOGIN_PAGE = (
    "<html><head><title>OfficeScan Web Console</title></head>"
    "<body>Log on to OfficeScan</body></html>"
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain;charset=utf-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Pragma", "no-cache")
        self.send_header("Content-Type", ct)
        self.send_header("Server", "Microsoft-IIS/7.5")
        self.send_header("X-Powered-By", "ASP.NET")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == PREFIX + CGI:
            if MODE in ("vuln", "vuln_root"):
                self._send(200, DOMAINS_JSON)
            else:
                self._send(200, DENIED_JSON)
        elif path in ("/officescan/", "/officescan/console/default.htm", "/"):
            self._send(200, LOGIN_PAGE, "text/html")
        else:
            self._send(404, "<html><body>404 - File or directory not found.</body></html>", "text/html")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
