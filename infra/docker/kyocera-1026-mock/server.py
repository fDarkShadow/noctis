#!/usr/bin/env python3
# Mock for CVE-2022-1026 — Kyocera MFP unauthenticated address book SOAP export.
# KYOCERA_MODE: vuln (SOAP address_book service answers without login), patched (401),
# honeypot (SOAP SUCCESS reply for every POST path).
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("KYOCERA_MODE", "patched")
PATH = "/ws/km-wsdl/setting/address_book"
ENUM = "7"


def envelope(body):
    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<SOAP-ENV:Envelope xmlns:SOAP-ENV="http://www.w3.org/2003/05/soap-envelope" '
        'xmlns:kmaddrbook="http://www.kyoceramita.com/ws/km-wsdl/setting/address_book">'
        "<SOAP-ENV:Body>" + body + "</SOAP-ENV:Body></SOAP-ENV:Envelope>"
    ).encode()


class Handler(BaseHTTPRequestHandler):
    server_version = "gSOAP/2.8"

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(404, b"Not found")

    def do_POST(self):
        n = int(self.headers.get("Content-Length") or 0)
        data = self.rfile.read(n).decode("utf-8", "replace")
        served = MODE == "honeypot" or (MODE == "vuln" and self.path == PATH)
        if not served:
            self._send(401, b"Unauthorized")
            return
        ct = "application/soap+xml"
        if "create_personal_address_enumeration" in data:
            self._send(200, envelope(
                "<kmaddrbook:create_personal_address_enumerationResponse>"
                "<kmaddrbook:result>SUCCESS</kmaddrbook:result>"
                "<kmaddrbook:enumeration>%s</kmaddrbook:enumeration>"
                "</kmaddrbook:create_personal_address_enumerationResponse>" % ENUM), ct)
        elif "get_personal_address_list" in data:
            m = re.search(r"<ns1:enumeration>([0-9]+)<", data)
            if m and m.group(1) == ENUM:
                self._send(200, envelope(
                    "<kmaddrbook:get_personal_address_listResponse>"
                    "<kmaddrbook:result>SUCCESS</kmaddrbook:result>"
                    "<kmaddrbook:personal_address><kmaddrbook:name>scan</kmaddrbook:name>"
                    "<kmaddrbook:login_name>svc-scan</kmaddrbook:login_name>"
                    "<kmaddrbook:login_password>NOCTIS-MOCK-SECRET</kmaddrbook:login_password>"
                    "</kmaddrbook:personal_address>"
                    "</kmaddrbook:get_personal_address_listResponse>"), ct)
                return
            self._send(200, envelope("<kmaddrbook:result>INVALID_ENUMERATION</kmaddrbook:result>"), ct)
        else:
            self._send(400, b"Bad request")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
