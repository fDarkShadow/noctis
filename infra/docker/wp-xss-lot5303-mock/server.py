#!/usr/bin/env python3
# Mock for the cross-site scripting tests of the Ashe (CVE-2024-9777) and Bard (CVE-2024-9830) themes and of the
# BBP Core (CVE-2024-9896) and Wp-ImageZoom (CVE-2024-9934) plugins.
# MOCK_PRODUCT is the slug; MOCK_MODE: vuln, patched or other (a catch-all application).
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

PRODUCT = os.environ.get("MOCK_PRODUCT", "wp-imagezoom")
MODE = os.environ.get("MOCK_MODE", "patched")
PREFIX = os.environ.get("MOCK_PREFIX", "")

# slug: (theme name, vulnerable version, patched version)
THEMES = {"ashe": ("Ashe", "2.243", "2.244"), "bard": ("Bard", "2.216", "2.217")}


def zoom(query, host):
    """The viewer page of Wp-ImageZoom: raw values when vulnerable, escaped in the patched stand-in (no fix exists)."""
    values = {}
    for name in ("src", "dl", "mz", "cl", "zs"):
        value = query.get(name, "").replace("\\", "\\\\").replace('"', '\\"').replace("'", "\\'")  # WordPress magic quotes
        values[name] = value if MODE == "vuln" else html.escape(value)
    return ('<html><head><title></title>\n<script type="text/javascript">var prmid="";var src="{src}";'
            'var downloadable_flg="{dl}";var zoomstep="{zs}";var zoomstep_wheel="30";\n'
            'var max_zoomrate="{mz}";var compression_level="{cl}";var host_root_url="{host}";</script></head>'
            '<body></body></html>').format(host=host, **values)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        query = {k: v[0] for k, v in parse_qs(url.query, keep_blank_values=True).items()}
        if MODE == "other":
            # Every path answers, nothing from the request comes back as markup.
            return self._send(200, "<html><title>Welcome</title><body>" + html.escape(self.path) + "</body></html>")
        if not url.path.startswith(PREFIX):
            return self._send(404, "Not found")
        path = url.path[len(PREFIX):]
        if PRODUCT in THEMES and path == f"/wp-content/themes/{PRODUCT}/style.css":
            name, vulnerable, fixed = THEMES[PRODUCT]
            version = vulnerable if MODE == "vuln" else fixed
            return self._send(200, f"/*\r\nTheme Name: {name}\r\nAuthor: WP Royal\r\nVersion: {version}\r\n"
                                   f"Text Domain: {PRODUCT}\r\n*/\r\n", "text/css")
        if PRODUCT == "bbp-core" and path == "/wp-content/plugins/bbp-core/readme.txt":
            version = "1.2.5" if MODE == "vuln" else "1.2.6"
            return self._send(200, "=== BBP Core - Expand bbPress powered forums with useful features ===\r\n"
                                   f"Stable tag: {version}\r\n", "text/plain")
        if PRODUCT == "wp-imagezoom" and path == "/wp-content/plugins/wp-imagezoom/zoom.php":
            return self._send(200, zoom(query, self.headers.get("Host", "")))
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
