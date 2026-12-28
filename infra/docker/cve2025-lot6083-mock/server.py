#!/usr/bin/env python3
# Mock of five WordPress plugins (lot 6083): their readme files and, for three of them, the script
# or page that reflects a request parameter (MOCK_PRODUCT selects one plugin).
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

# slug: (title, affected release, later hypothetical release, version line)
PRODUCTS = {
    "ycyclista": ("yCyclista", "1.2.3", "1.2.4", "Stable Tag"),
    "lime-developer-login": ("Lime Developer Login", "1.4.0", "1.4.1", "Stable tag"),
    "your-lightbox": ("Your Lightbox", "1.0", "1.1", "Stable tag"),
    "zielke-design-project-gallery": ("Zielke Design Project Gallery", "2.5.0", "2.5.1", "Stable tag"),
    "jet-skinner-for-buddypress": ("Jet Skinner for BuddyPress", "1.2.5", "1.2.6", "Stable tag"),
}
MODE = os.environ.get("MOCK_MODE", os.environ.get("MOCK_DEFAULT", "patched"))
SLUG = os.environ.get("MOCK_PRODUCT", "ycyclista")
VARIANT = os.environ.get("MOCK_VARIANT", "")
TITLE, AFFECTED, LATER, LINE = PRODUCTS[SLUG]
PLUGIN = f"/wp-content/plugins/{SLUG}"
SCRIPTS = {
    "lime-developer-login": "/wp-login.php",
    "your-lightbox": f"{PLUGIN}/settings/lbsettings.php",
    "zielke-design-project-gallery": f"{PLUGIN}/ajax/ajax-functions/lightbox.php",
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _script(self, query):
        def param(name):
            value = parse_qs(query).get(name, [""])[0]
            return value if MODE == "vuln" and VARIANT != "handpatched" else html.escape(value)

        ct = "text/html; charset=UTF-8"
        if SLUG == "lime-developer-login":
            return self._send(
                200,
                "<html><body><form id='loginform'>\n<h4>Automatically login as:</h4>\n"
                "<h6>Powered by the Lime Developer Login plugin.</h6>\n<script>\n"
                f"window.location.href = '{param('redirect_to')}';\n</script>\n</form></body></html>",
                ct,
            )
        if SLUG == "your-lightbox":
            # the real script stops on update_option() when requested directly: 500, output kept
            return self._send(
                500,
                '<form method="post" action="?page=yl">\n    <input type="hidden" name="checkform" value="yes" />\n'
                f"Lightbox is on.<br />title: <h4>{param('title')}</h4><br />content: <br />",
                ct,
            )
        # WordPress adds a backslash before quotes in request values
        value = param("galleryID").replace('"', '\\"')
        return self._send(
            200,
            f'<div id="zpg_gallery" class="lightbox {value}"><div id="zpg_gallery_controls" class=" ">'
            '<div id="zpg_unslider"><ul></ul></div></div></div>',
            ct,
        )

    def do_GET(self):
        url = urlsplit(self.path)
        if VARIANT == "catchall":
            return self._send(200, f"<html><body>Welcome {unquote(self.path)}</body></html>", "text/html")
        if VARIANT == "echo":
            # echoes every parameter raw, but is not the plugin
            return self._send(200, f"<html><body>{unquote(url.query)}</body></html>", "text/html")
        if url.path == SCRIPTS.get(SLUG) and VARIANT != "other":
            if VARIANT == "blocked":
                return self._send(403, "Forbidden")
            return self._script(url.query)
        if url.path != f"{PLUGIN}/readme.txt":
            return self._send(404, "Not found")
        if VARIANT == "other":
            return self._send(200, "=== Another Plugin ===\nStable tag: 1.0.0\n")
        version = AFFECTED if MODE == "vuln" else LATER
        self._send(200, f"=== {TITLE} ===\nContributors: mock\n{LINE}: {version}\n\n== Description ==\n")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
