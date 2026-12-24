#!/usr/bin/env python3
"""Mock of Joomla! sites running SIMGenealogy, JoomRecipe, Payage and MyPortfolio.

Modes: vuln (old manifests, SLEEP() in the injectable parameter is executed), patched (fixed
manifests, parameter cast), noproof (old manifests, parameter filtered), slow (every
component page answers late whatever it is sent), other (not Joomla)."""
import os, re, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("JOOMLA2017_MODE", "patched")
OLD = MODE in ("vuln", "noproof", "slow")

COMPONENTS = {
    # component: (manifest file, name, vulnerable version, fixed version, injectable parameter)
    "com_simgenealogy": ("simgenealogy", "com_simgenealogy", "2.1.5", "2.1.8", "type"),
    "com_joomrecipe": ("joomrecipe", "JoomRecipe", "1.0.3", "1.0.4", None),
    "com_payage": ("payage", "Payage", "2.05", "2.06", "aid"),
    "com_myportfolio": ("myportfolio", "MyPortfolio", "3.0.2", "3.0.3", "pid"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if MODE == "other":
            return self._send(200, "<html><body>Welcome to our shop</body></html>")
        url = urlsplit(self.path)
        for com, (stem, name, old, new, param) in COMPONENTS.items():
            if url.path == f"/administrator/components/{com}/{stem}.xml":
                version = old if OLD else new
                return self._send(200, '<?xml version="1.0" encoding="utf-8"?>\n'
                                  f'<extension type="component" version="3.0" method="upgrade">\n'
                                  f"  <name>{name}</name>\n  <version>{version}</version>\n</extension>\n",
                                  "application/xml")
        query = parse_qs(url.query)
        option = query.get("option", [""])[0]
        if url.path == "/index.php" and option in COMPONENTS and COMPONENTS[option][4]:
            value = query.get(COMPONENTS[option][4], [""])[0]
            if MODE == "slow":
                time.sleep(5)
            elif MODE == "vuln":
                m = re.search(r"SLEEP\((\d+)\)", value, re.I)
                if m:
                    time.sleep(min(int(m.group(1)), 10))
            return self._send(200, "<html><body><div class=\"item-page\"></div></body></html>")
        self._send(404, "<html><body>404 - Component not found</body></html>")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
