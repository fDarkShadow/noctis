#!/usr/bin/env python3
"""WhatsUp Gold console release mock (CVE-2024-5012).

WHATSUPGOLD_APPJSON_MODE:
  vuln     app.json names the 23.1.2 bundle
  patched  app.json names the 23.1.3 bundle
  other    another product serving an app.json with an app-<version>.js bundle
"""
import json, os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("WHATSUPGOLD_APPJSON_MODE", "patched")
VERSION = "23.1.2" if MODE == "vuln" else "23.1.3"

def version():
    return os.environ.get("WHATSUPGOLD_VERSION", VERSION)


def console(handler):
    """Console page and app.json; returns True when the path was served."""
    path = handler.path.split("?")[0]
    if path == "/NmConsole/":
        handler._send(200, "<!DOCTYPE HTML><html><head><title>WhatsUp Gold</title>"
                      "<script id=\"microloader\" src=\"bootstrap.js\"></script></head></html>", "text/html")
    elif path == "/NmConsole/app.json":
        handler._send(200, json.dumps({"js": [{"path": "ext-all.js"}, {"path": "app-%s.js" % version()}]}))
    else:
        return False
    return True


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "other":
            if self.path == "/NmConsole/":
                self._send(200, "<html><head><title>Inventory</title></head></html>", "text/html")
            elif self.path == "/NmConsole/app.json":
                self._send(200, json.dumps({"js": [{"path": "app-1.0.0.js"}]}))
            else:
                self._send(404, "Not found", "text/plain")
        elif not console(self):
            self._send(404, "Not found", "text/plain")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
