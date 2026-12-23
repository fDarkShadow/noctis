#!/usr/bin/env python3
"""CMSSW ECAL CondDB web application (run selection page)."""
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

VULN = os.environ.get("CMSSW_MODE", "patched") == "vuln"
OTHER = os.environ.get("CMSSW_OTHER") == "1"
PAGE = """<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Strict//EN" "x.dtd">
<html><head><title>ECAL CondDB Run Selection</title></head><body>
<h1>ECAL CondDB Run Selection</h1>
<form name='runselect' action='list_runs.php'><table class='runselect'></table></form>
</body></html>
"""

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, (dict, list)):
            body, ct = json.dumps(body, separators=(",", ":")), "application/json"
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        path = self.path.split("?")[0]
        if OTHER:
            self._send(200, "<html><head><title>ECAL CondDB Run Selection</title></head><body>Documentation</body></html>")
        elif VULN and path == "/ecalconddb/index.php":
            self._send(200, PAGE)
        else:
            self._send(404, "Not Found")

if __name__ == "__main__":
    serve(Handler, HTTPServer)
