#!/usr/bin/env python3
"""Easy PayPal Events & Tickets QR page: vuln accepts the hash 'test', patched refuses it, other ignores the query."""
import os
from urllib.parse import parse_qs, urlsplit
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("EPPET_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        q = parse_qs(url.query)
        if url.path == "/" and q.get("action") == ["add_wpeevent_button_qr"] and MODE != "other":
            parts = q.get("order", [""])[0].split("|")
            if MODE == "vuln" and len(parts) == 3 and parts[2] == "test":
                return self._send(200, "<h1>This test is working correctly!</h1><table><tr><td>PayPal Txn ID: </td>"
                                       "<td></td></tr><tr><td>eTicket Already Scanned: </td><td>No</td></tr></table>")
            return self._send(400, "Invalid Request")
        return self._send(200, "<html><body>Welcome to our events</body></html>")

if __name__ == "__main__":
    serve(Handler, HTTPServer)
