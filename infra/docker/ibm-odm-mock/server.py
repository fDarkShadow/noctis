#!/usr/bin/env python3
# Mock of the IBM ODM Hosted Transparent Decision Service page.
# ODM_MODE: vuln (version ODM_VERSION, interim fix ODM_IF, "" for none) | patched | other
import json, os, re, urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("ODM_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="application/json"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")

    def do_GET(self):
        if self.path != "/DecisionService/":
            return self._send(404, "Not found", "text/plain")
        if MODE == "other":
            return self._send(200, "<html><title>Portal</title><span>Decision Server 9.5.0.1</span> Build #IF001</html>", "text/html")
        version = os.environ.get("ODM_VERSION", "9.5.0.1")
        fix = os.environ.get("ODM_IF", "IF023" if MODE == "patched" else "IF012")
        build = f"Build #{fix}" if fix else "Build #22"
        page = f"""<html><head><title>Hosted Transparent Decision Service</title></head><body>
<td class="panelMessage1">
<span
class="nowrapColumn">Decision Server {version}</span>
</td>
<td class="panelMessage1">{build} on 2026-12-13 18:45:08 Release status: COMMERCIAL</td>
</body></html>"""
        self._send(200, page, "text/html")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
