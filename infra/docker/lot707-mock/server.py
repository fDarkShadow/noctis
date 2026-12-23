#!/usr/bin/env python3
"""Mock for the MOGG, Yot CMS, Paroiciel, JE Photo Gallery and WP AutoSuggest checks.

MOCK_PRODUCT picks the application; MOCK_VARIANT: "" | echo | always | other (negative controls).
"""
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote_plus, urlsplit

from mocklib import serve

VULN = os.environ.get("LOT707_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("MOCK_PRODUCT", "mogg")
VARIANT = os.environ.get("MOCK_VARIANT", "")
COMPUTED = re.compile(r"CONCAT\(0x7e,(\d+)\*(\d+),0x7e\)")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        query = {k: v[0] for k, v in parse_qs(url.query).items()}
        if VARIANT == "echo":
            self._send(200, unquote_plus(self.path))
        else:
            getattr(self, PRODUCT)(url.path, query)

    def computed(self, value):
        m = COMPUTED.search(value)
        return f"~{int(m[1]) * int(m[2])}~" if VULN and m else None

    def mogg(self, path, query):
        if path != "/play.php" or "id" not in query:
            return self._send(404, "Not found")
        value = self.computed(query["id"])
        if value and "' AND EXTRACTVALUE(" in query["id"]:
            return self._send(200, f"Erreur de requete : XPATH syntax error: '{value}'")
        self._send(200, "<title>MTGAS : Game</title>")

    def yot(self, path, query):
        if path != "/index.php" or query.get("page") != "articles":
            return self._send(404, "Not found")
        value = self.computed(query.get("aid", ""))
        self._send(200, f"<h3>{value or ''}</h3><div id=\"footer\">Powered by <b>Yot 3</b></div>")

    def jephotogallery(self, path, query):
        if path != "/index.php" or query.get("option") != "com_jephotogallery":
            return self._send(404, "Not found")
        value = self.computed(query.get("categoryid", ""))
        self._send(200, f'[{{"id":"{value}"}}]' if value else "[]", "application/json")

    def autosuggest(self, path, query):
        if path != "/wp-content/plugins/wp-autosuggest/autosuggest.php":
            return self._send(404, "Not found")
        m = re.search(r"(\d+)\*(\d+)=(\d+)\)/\*\*/LIMIT/\*\*/1#$", query.get("wpas_keys", ""))
        listed = VARIANT == "always" or (VULN and m and int(m[1]) * int(m[2]) == int(m[3]))
        rows = '<rs id="http://mock/?p=1" info="Welcome">Hello world!</rs>' if listed else ""
        self._send(200, f"<results>{rows}</results>", "text/xml")

    def paroiciel(self, path, query):
        if path != "/paroiciel/html/login.php":
            return self._send(404, "Not found")
        title = "Another application" if VARIANT == "other" else "Paroiciel"
        version = "11.20-00" if VULN else "11.30-00"
        self._send(200, f'<title>{title}</title><a id="site-version" href="#">Version {version} - Saint Isidore</a>')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
