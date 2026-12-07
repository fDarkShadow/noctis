#!/usr/bin/env python3
"""ManageEngine Applications Manager 9.x/10.x mock (CVE-2012-1062).

Reflected XSS points: jsp/PopUp_Graph.jsp (attName), showHistoryData.do (period),
showresource.do (selectedNetwork, network, group).
  APPMGR_MODE  vuln (parameter echoed raw) | patched (HTML-escaped)
               | honeypot (every path answers 200 HTML echoing the decoded request line)
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs, unquote_plus
from mocklib import serve

VULN_MODE = os.environ.get("APPMGR_MODE", "patched") == "vuln"
HONEYPOT = os.environ.get("APPMGR_MODE") == "honeypot"
PARAMS = {
    "/jsp/PopUp_Graph.jsp": ["attName"],
    "/showHistoryData.do": ["period"],
    "/showresource.do": ["selectedNetwork", "network", "group"],
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html;charset=UTF-8"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if HONEYPOT:
            return self._send(200, "<html><body><pre>GET " + unquote_plus(self.path) + " HTTP/1.0</pre></body></html>")
        u = urlsplit(self.path)
        q = parse_qs(u.query)
        names = PARAMS.get(u.path)
        if names is None:
            return self._send(404, "Not found", "text/plain")
        val = next((q[n][0] for n in names if n in q), "")
        shown = val if VULN_MODE else html.escape(val)
        self._send(200, f'<html><head><title>Applications Manager</title></head>'
                        f'<body><input type="hidden" name="{names[0]}" value="{shown}"></body></html>')

    def do_POST(self): self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
