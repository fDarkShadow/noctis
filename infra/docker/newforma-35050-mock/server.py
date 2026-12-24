#!/usr/bin/env python3
"""Newforma Info Exchange mock: sign-in page and the .NET Remoting handler (CVE-2025-35050)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer

from mocklib import serve

# vuln (handler error) | wsdl (metadata) | unpublished (*.rem handled, remote.rem not published) | patched (rewrite rule blocks the endpoint) | other | catchall
MODE = os.environ.get("NIX_MODE", "patched")
ERROR = "Server encountered an internal error. For more information, turn off customErrors in the server's .config file. "


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = self.path.split("?")[0]
        if MODE == "catchall":
            return self._send(500, "<title>Newforma Info Exchange</title> " + ERROR, "text/plain")
        if path == "/UserWeb/Login/Login.aspx":
            title = "Project Portal" if MODE == "other" else "Newforma Info Exchange - Sign In"
            return self._send(200, "<html><head><title>%s</title></head><body></body></html>" % title)
        unknown = "System.Runtime.Remoting.RemotingException: Requested Service not found"
        if path == "/remoteweb/remote.rem" and MODE == "unpublished":
            return self._send(500, unknown, "text/plain")
        if path == "/remoteweb/remote.rem":
            if MODE == "patched":
                return self._send(403, "Forbidden")
            if MODE == "wsdl":
                return self._send(200, '<definitions xmlns="http://schemas.xmlsoap.org/wsdl/"/>', "text/xml")
            return self._send(500, ERROR, "text/plain")
        if path.endswith(".rem") and MODE != "patched":
            return self._send(500, unknown, "text/plain")
        return self._send(404, "Not Found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
