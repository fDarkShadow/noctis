#!/usr/bin/env python3
"""WordPress with WP Steam Auth (CVE-2026-133427). WPSA_MODE: vuln (the callback contacts the
named provider), nokey (no Steam API key: the callback is a plain page), patched (another plugin
release) or absent (no plugin, a site that echoes the query string)."""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

from mocklib import serve

MODE = os.environ.get("WPSA_MODE", "patched")
HOME = "<!DOCTYPE html><html><head><title>Blog</title></head><body>Hello</body></html>"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlparse(self.path)
        query = parse_qs(url.query)
        site = f"http://{self.headers.get('Host', 'localhost')}"
        if url.path == "/wp-content/plugins/wp-steam-auth/readme.txt" and MODE != "absent":
            version = "0.7.0" if MODE == "patched" else "0.6.4"
            return self._send(200, f"=== WP Steam Auth ===\nContributors: hwk-fr\nStable tag: {version}\n", "text/plain")
        if url.path != "/":
            return self._send(404, "Not found")
        if query.get("rest_route") == ["/"]:
            return self._send(200, '{"name":"Blog","url":"' + site.replace("/", "\\/") + '"}', "application/json")
        if MODE == "absent":
            return self._send(200, HOME + url.query)
        if MODE == "vuln" and query.get("wpsap_action") == ["login"] and query.get("openid.mode") == ["id_res"]:
            # LightOpenID compares return_to with the current URL stripped of openid.* parameters.
            current = site + re.sub(r"((?<=\?)|&)openid\.[^&]+", "", self.path).rstrip("?")
            if query.get("openid.return_to", [""])[0] == current:
                host = urlparse(query.get("openid.claimed_id", [""])[0]).hostname or ""
                if host.endswith(".invalid"):
                    return self._send(200, f"Could not resolve host: {host}" + HOME)
            return self._send(200, "User is not logged in.\n" + HOME)
        self._send(200, HOME)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
