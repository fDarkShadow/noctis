#!/usr/bin/env python3
"""NETGEAR CBK40 /currentsetting.htm (CVE-2024-28340). Modes: vuln (2.5.0.28), patched (page requires authentication),
otherfw (another firmware), othermodel (same firmware number on another model)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

MODE = os.environ.get("CBK40_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", ctype="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path != "/currentsetting.htm" or MODE == "patched":
            self._send(401, "Unauthorized")
            return
        model = "R7000" if MODE == "othermodel" else "CBR40"
        firmware = "V2.5.0.14_1.0.8" if MODE == "otherfw" else "V2.5.0.28_1.0.9"
        self._send(200, "\r\n".join(["Firmware=" + firmware, "RegionTag=%s_NA" % model, "Region=us", "Model=" + model,
                                      "InternetConnectionStatus=Up", "SOAPVersion=3.46", ""]))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
