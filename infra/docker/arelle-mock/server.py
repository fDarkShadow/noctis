#!/usr/bin/env python3
"""Arelle web server: vuln fetches a remote plug-in URL, patched rejects it, other is another site."""
import os
import urllib.request
from urllib.parse import parse_qs, urlsplit
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("ARELLE_MODE", "patched")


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
        if MODE == "other":
            return self._send(200, "<html><body>XBRL platform portal</body></html>")
        if url.path == "/about":
            return self._send(200, "<table><tr><th colspan=\"2\">About arelle</th></tr><tr><td>arelle&reg; "
                                   "2.39.9 (64bit). An open source XBRL platform</td></tr></table>")
        if url.path != "/rest/configure":
            return self._send(404, "Not found")
        plugin = parse_qs(url.query).get("plugins", [""])[0]
        if MODE == "patched" and "://" in plugin:
            return self._send(400, "Remote URL plug-in references are not permitted via the webserver: " + plugin)
        row = ""
        if plugin.startswith("http://"):
            try:
                urllib.request.urlopen(plugin, timeout=5).read()
            except OSError:
                pass
            row = ("<tr><td>2026-01-01 [arelle:pluginParameterError] Unable to load \"%s\" as a plug-in or "
                   "\"%s\" is not recognized as a plugin command. - </td></tr>" % (plugin, plugin))
        return self._send(200, "<table><tr><th>Configuration Request</th></tr>" + row + "</table>")

if __name__ == "__main__":
    serve(Handler, HTTPServer)
