#!/usr/bin/env python3
"""WordPress mock for the CVE-2025-53248/53334/53335/53429/53430 theme tests.
LOT_MODE: vuln, patched (fixed versions, template name ignored), other (no such theme),
catchall (answers the OPML document to any request naming it)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("LOT_MODE", "patched")
NONCE = "0123456789"
# slug: (theme name, author, vulnerable version, fixed version)
THEMES = {
    "eximious-magazine": ("Eximious Magazine", "Unfoldwp", "1.2.2", "1.2.3"),
    "jannah": ("Jannah", "TieLabs", "7.5.0", "7.5.1"),
    "berger": ("Berger", "ThemeREX", "1.1.1", "1.1.2"),
    "exit-game": ("Exit Game", "AncoraThemes", "1.4.3", "1.4.4"),
    "etta": ("Etta", "AncoraThemes", "1.14.0", "1.14.1"),
}
OPML = ('<?xml version="1.0"?>\n<opml version="1.0">\n\t<head>\n\t\t<title>Links for Blog</title>\n'
        '\t\t<dateCreated>Thu, 24 Dec 2026 00:00:00 GMT</dateCreated>\n\t</head>\n\t<body>\n\t</body>\n</opml>\n')
HOME = ('<html><head><script>var EximiousMagazineVars = {"load_post_nonce":"' + NONCE
        + '","ajaxurl":"/wp-admin/admin-ajax.php"};</script></head><body>Blog</body></html>')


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
        path = urlsplit(self.path).path
        if MODE == "other":
            return self._send(200, "<html><body>Another site</body></html>")
        if path == "/":
            return self._send(200, HOME)
        parts = path.split("/")
        if len(parts) == 5 and parts[1:3] == ["wp-content", "themes"] and parts[4] == "style.css" and parts[3] in THEMES:
            name, author, vuln, fixed = THEMES[parts[3]]
            version = vuln if MODE == "vuln" else fixed
            return self._send(200, f"/*\nTheme Name: {name}\nAuthor: {author}\nVersion: {version}\n"
                                   f"Text Domain: {parts[3]}\n*/\n", "text/css")
        self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("latin-1"))
        field = lambda k: form.get(k, [""])[0]
        template = field("template")
        if MODE == "catchall" and "wp-links-opml" in template:
            return self._send(200, '{"success":true,"data":{"content":["' + _json(OPML) + '"]}}', "application/json")
        if (MODE == "other" or urlsplit(self.path).path != "/wp-admin/admin-ajax.php"
                or field("action") != "eximious_magazine_load_posts"):
            return self._send(400, "0")
        if field("load_post_nonce") != NONCE:
            return self._send(403, "-1")
        loads = MODE == "vuln" and template == "../../../../../../wp-links-opml"
        content = _json(OPML) if loads else ""
        self._send(200, '{"success":true,"data":{"content":["' + content + '"]}}', "application/json")


def _json(text):
    """PHP json_encode escaping of quotes, slashes and newlines."""
    return text.replace("\\", "\\\\").replace('"', '\\"').replace("/", "\\/").replace("\n", "\\n").replace("\t", "\\t")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
