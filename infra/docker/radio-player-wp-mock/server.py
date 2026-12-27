#!/usr/bin/env python3
"""WordPress with the Radio Player plugin (CVE-2024-54385).

RP_MODE: vuln, patched (hypothetical 2.0.92 that only opens saved streams), absent (plugin not installed) or echo
(catch-all server). RP_VERSION overrides the readme version; RP_NO_PLAYER=1 publishes no player page;
RP_NO_PAGE=1 shows the player only in the player view (?radio-player=N, or ?radio_player=N with RP_API=single);
RP_API=single serves the older one-address request (releases before the list request).
"""
import os
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlparse

from mocklib import serve

MODE = os.environ.get("RP_MODE", "patched")
NONCE = "1a2b3c4d5e"
PATCHED_NONCE = "f0e1d2c3b4"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _form(self):
        length = int(self.headers.get("Content-Length") or 0)
        return {k: v[0] for k, v in parse_qs(self.rfile.read(length).decode("utf-8", "replace")).items()}

    def _fetch(self, url):
        if url.startswith(("http://", "https://")):
            try:
                urllib.request.urlopen(url, timeout=5).read()
            except Exception:
                pass

    def do_GET(self):
        if MODE == "echo":
            return self._send(200, "<pre>" + self.requestline + "</pre>")
        path = urlparse(self.path).path
        # RP_BASE: a second WordPress in a sub-directory holds the plugin, the one at the root does not
        base = os.environ.get("RP_BASE", "")
        if base:
            if path == "/wp-admin/admin-ajax.php":
                return self._send(400, "0")
            path = path[len(base):] if path.startswith(base + "/") else ""
        if path == "/wp-content/plugins/radio-player/readme.txt" and MODE != "absent":
            version = os.environ.get("RP_VERSION", "2.0.91" if MODE == "vuln" else "2.0.92")
            return self._send(200, "=== Radio Player - Live Shoutcast, Icecast and Any Audio Stream Player ===\nStable tag: " + version + "\n", "text/plain")
        query = parse_qs(urlparse(self.path).query)
        if path == "/wp-admin/admin-ajax.php" and MODE != "absent":
            # CVE-2024-2906: RP_LIST is open (releases up to 2.0.73), denied, blocked or any (answers every action)
            listing = os.environ.get("RP_LIST", "denied")
            if listing == "any" or (listing == "open" and query.get("action") == ["rp_get_players"]):
                return self._send(200, '{"success":true,"data":{"players":[],"total":0}}', "application/json")
            return self._send(403, "Forbidden") if listing == "blocked" else self._send(400, "0")
        if path == "/" and not ({"radio_player", "radio-player"} & set(query)):
            return self._send(200, '<html><body><a href="/radio/">radio</a></body></html>')
        route = "radio_player" if os.environ.get("RP_API") == "single" else "radio-player"
        popup = path == "/" and query.get(route) == ["2"]
        if ((path == "/radio/" and not os.environ.get("RP_NO_PAGE")) or popup) and MODE != "absent" and not os.environ.get("RP_NO_PLAYER"):
            nonce = NONCE if MODE == "vuln" else PATCHED_NONCE
            return self._send(200, '<html><head><style>' + ' ' * 40000 + '</style></head><body><script>var radioPlayer = '
                              '{"plugin_url":"\\/wp-content\\/plugins\\/radio-player","nonce":"' + nonce + '","isPro":""};'
                              '</script><div class="radio_player"></div></body></html>')
        self._send(404, "Not found")

    def do_POST(self):
        form = self._form()
        if MODE == "echo":
            return self._send(200, "<pre>" + self.requestline + "</pre>")
        single = os.environ.get("RP_API") == "single"
        action = "radio_player_get_stream_data" if single else "radio_player_get_streams_data"
        if urlparse(self.path).path != "/wp-admin/admin-ajax.php" or MODE == "absent" or form.get("action") != action:
            return self._send(400, "0")
        if form.get("nonce") != (NONCE if MODE == "vuln" else PATCHED_NONCE):
            return self._send(403, "-1")
        if MODE == "vuln":
            self._fetch(form.get("url" if single else "streams[]", ""))
        self._send(200, '{"success":true,"data":[]}', "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
