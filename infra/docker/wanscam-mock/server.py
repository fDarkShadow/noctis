#!/usr/bin/env python3
"""Mock for Wanscam HW0021 ONVIF media service — admin credentials disclosed in
the GetSnapshotUri answer (CVE-2017-11510).
Ported from OpenVAS NASL 2018/wanscam/gb_wanscam_admin_credentials_disclosure.nasl
(GPL-2.0-only).

vuln    : GetProfiles lists a profile token; GetSnapshotUri returns a snapshot
          URL with -usr=/-pwd= query parameters.
patched : same GetProfiles answer, but GetSnapshotUri returns a credential-free
          URL (the camera still looks like an ONVIF device, so a feed keying on
          the profile list or on any tt:Uri alone would false-positive).
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN_MODE = os.environ.get("WANSCAM_MODE", "patched") == "vuln"

HOME = ('<html><head><title>IPCAM</title></head><body>'
        '<!-- http://www.onvif.org/ver10/media/wsdl --></body></html>')

PROFILES = ("<?xml version='1.0' encoding='UTF-8'?>"
            "<env:Envelope xmlns:env='http://www.w3.org/2003/05/soap-envelope' "
            "xmlns:trt='http://www.onvif.org/ver10/media/wsdl' "
            "xmlns:tt='http://www.onvif.org/ver10/schema'><env:Body>"
            "<trt:GetProfilesResponse>"
            "<trt:Profiles fixed='true' token='IPCProfilesToken0'><tt:Name>mainStream</tt:Name></trt:Profiles>"
            "</trt:GetProfilesResponse></env:Body></env:Envelope>")


def snapshot(url):
    return ("<?xml version='1.0' encoding='UTF-8'?>"
            "<env:Envelope xmlns:env='http://www.w3.org/2003/05/soap-envelope' "
            "xmlns:trt='http://www.onvif.org/ver10/media/wsdl' "
            "xmlns:tt='http://www.onvif.org/ver10/schema'><env:Body>"
            "<trt:GetSnapshotUriResponse><trt:MediaUri><tt:Uri>%s</tt:Uri>"
            "</trt:MediaUri></trt:GetSnapshotUriResponse></env:Body></env:Envelope>" % url)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self._send(200, HOME)

    def do_POST(self):
        n = int(self.headers.get("Content-Length", 0) or 0)
        data = self.rfile.read(n).decode("utf-8", "replace")
        soap = "application/soap+xml"
        if "GetProfiles" in data:
            self._send(200, PROFILES, soap)
        elif "GetSnapshotUri" in data and re.search(r"<tds:ProfileToken>IPCProfilesToken0</tds:ProfileToken>", data):
            if VULN_MODE:
                u = "http://192.168.1.10:80/web/auto.jpg?-usr=admin&amp;-pwd=NoctisPw4711&amp;-chn=0"
            else:
                u = "http://192.168.1.10:80/web/auto.jpg?-chn=0"
            self._send(200, snapshot(u), soap)
        else:
            self._send(400, "bad request")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
