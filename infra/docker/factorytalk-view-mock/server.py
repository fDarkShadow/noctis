#!/usr/bin/env python3
"""FactoryTalk View SE HMI ISAPI project list: vuln = 14.00, patched = 15.00."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("FTVIEW_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "other" or self.path != "/rsviewse/hmi_isapi.dll?GetHMIProjects":
            self._send(404, "Not Found", "text/html")
            return
        version = "14.00.00.123" if MODE == "vuln" else "15.00.00.100"
        self._send(200, '<?xml version="1.0"?>\r\n<!--Generated (Sat Jan 18 04:49:31 2025) by RSView ISAPI Server, Version '
                   + version + ', on Computer: EWS-->\r\n<HMIProjects>\r\n    <HMIProject Name="Demo_HMI" IsWatcom="0" IsWow64="1" />\r\n</HMIProjects>\r\n', "text/xml")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
