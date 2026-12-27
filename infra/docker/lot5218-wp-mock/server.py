#!/usr/bin/env python3
# Mock for the Travel Tour, Simple Pay, Quran multilanguage, Media Library Assistant and Reactflow tests
# (CVE-2024-11846, -11943, -11973, -11974, -11975). LOT_PRODUCT picks the product, LOT_MODE the build.
# LOT_VARIANT: "other" answers another product, "noreader" has no Quran reader page, "noprobe" has no tour
# search page, "homeonly" hides the Reactflow readme and keeps the home page comment.
import html
import os
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

VULN = os.environ.get("LOT_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("LOT_PRODUCT", "travel")
VARIANT = os.environ.get("LOT_VARIANT", "")

# product -> (slug, readme title, affected release, fixed release)
PLUGINS = {
    "simplepay": ("pgall-for-woocommerce", "워드프레스 결제 심플페이 - 우커머스 결제 플러그인", "5.2.2", "5.2.3"),
    "quran": ("quran-text-multilanguage", "Quran multilanguage Text & Audio", "2.3.21", "2.3.23"),
    "mla": ("media-library-assistant", "Media Library Assistant", "3.23", "3.24"),
    "reactflow": ("reactflow-session-replay-heatmap", "Reactflow Visitor Recording and Heatmaps", "1.0.10", "1.0.11"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, code, body, content_type="text/html; charset=utf-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def readme(self, title, version):
        if PRODUCT == "quran":
            # As on the real plugin, the Stable tag does not follow releases and a UTF-8 BOM opens the file.
            older = ["1.0", "2.3.8", "2.3.20", "2.3.21"] + ([] if VULN else ["2.3.22", "2.3.23"])
            log = "".join(f"= {v} =\n* change\n\n" for v in older)
            return f"\ufeff=== {title} ===\nStable tag: 6\n\n== Changelog ==\n\n{log}"
        return f"=== {title} ===\nStable tag: {version}\n"

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query, keep_blank_values=True)
        if PRODUCT == "travel":
            return self.travel(url.path, query)
        slug, title, affected, fixed = PLUGINS[PRODUCT]
        version = affected if VULN else fixed
        if VARIANT == "other":
            title = "Another Plugin"
        if url.path == f"/wp-content/plugins/{slug}/readme.txt" and VARIANT != "homeonly":
            return self.reply(200, self.readme(title, version), "text/plain; charset=utf-8")
        if PRODUCT == "reactflow" and url.path == "/" and VARIANT != "other":
            return self.reply(200, f"<head><!-- Reactflow WP v{version} --><script></script></head>")
        if PRODUCT == "quran" and url.path == "/":
            if "page_id" not in query:
                return self.reply(200, '<a href="/?page_id=7">Quran</a>')
            if VARIANT != "noreader":
                return self.reader(query)
        self.reply(404, "Not found")

    def reader(self, query):
        body = '<div id="template_quran">'
        if "sourate" in query and "lang" in query:
            sourate = query["sourate"][0]
            if not VULN:
                found = re.search(r"[0-9]{1,3}$", sourate)
                sourate = found.group(0) if found else ""
            elif VARIANT == "other":
                sourate = html.escape(sourate)
            body += f'<script>var sourate = "{sourate}";</script>'
        self.reply(200, body + "</div>")

    def travel(self, path, query):
        theme = "othertheme" if VARIANT == "other" else "traveltour"
        if path == f"/wp-content/themes/traveltour/style.css":
            name = "Other Theme" if VARIANT == "other" else "Traveltour"
            version = "5.2.3" if VULN else "5.2.4"
            return self.reply(200, f"/*\nTheme Name: {name}\nVersion: {version}\n*/\n", "text/css")
        if path == "/search-tours/" and VARIANT != "noprobe":
            term = query.get("tour-search", [""])[0]
            if not VULN:
                term = html.escape(term)
            link = f'<link href="/wp-content/themes/{theme}/style-custom.css">'
            return self.reply(200, f'{link}<input name="tour-search" value="{term}">')
        self.reply(404, "Not found")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
