#!/usr/bin/env python3
"""WordPress with WPGuppy lite: 1.1.6 (vuln) puts the guest cookie in SQL, 1.1.7 strips it."""
import json, os, re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit
from mocklib import serve

VULN = os.environ.get("MOCK_VERSION_MODE", "patched") == "vuln"
MODE = os.environ.get("MOCK_MODE", "")
PREFIX = os.environ.get("WP_PREFIX", "")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        if not isinstance(body, str):
            body = json.dumps(body, separators=(",", ":"))
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        route = query.get("rest_route", [""])[0]
        if MODE == "catchall":
            return self._send(200, '{"muteNotification":true,"authToken":"a"}')
        if not url.path.startswith(PREFIX + "/"):
            return self._send(404, "Not found", "text/plain")
        path = url.path[len(PREFIX):]
        if path == "/wp-content/plugins/wpguppy-lite/readme.txt":
            name = "Another plugin" if MODE == "other_product" else "One to one user Chat by WPGuppy"
            return self._send(200, "=== %s ===\nStable tag: %s\n" % (name, "1.1.6" if VULN else "1.1.7"), "text/plain")
        if path == "/" and not route:
            guest = ""
            for part in self.headers.get("Cookie", "").split(";"):
                key, _, value = part.strip().partition("=")
                if key == "guppy_guest_account":
                    guest = unquote(value).partition("|")[2]
            if not VULN:
                guest = re.sub(r"[^A-Za-z0-9]", "", guest)
            if MODE == "no_proof" or not guest:
                return self._send(200, "<html><body>Home</body></html>", "text/html")
            token = "mock." + guest.encode().hex() + ".sig"
            data = json.dumps({"userId": guest, "authToken": token}, separators=(",", ":"))
            return self._send(200, "<html><script>var wpguppy_scripts_vars = %s;</script></html>" % data, "text/html")
        if route == "/guppylite/v2/load-profile-info":
            user = query.get("userId", [""])[0]
            if self.headers.get("Authorization") != "Bearer mock." + user.encode().hex() + ".sig" or not VULN:
                return self._send(401, {"code": "invalid_token"})
            m = re.match(r"^4294967295 UNION SELECT 1 FROM DUAL WHERE ([0-9]+)\*([0-9]+)=([0-9]+) #$", user)
            truth = bool(m) and int(m.group(1)) * int(m.group(2)) == int(m.group(3))
            return self._send(200, {"status": 200, "muteNotification": truth})
        return self._send(404, {"code": "rest_no_route"})


if __name__ == "__main__":
    serve(Handler, HTTPServer)
