#!/usr/bin/env python3
"""WordPress mock for CVE-2024-0187, -0233, -0239, -0251 and -0509 (LOT_PRODUCT picks the plugin)."""
import html
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("WP_LOT5193_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("LOT_PRODUCT", "")
# "other": another plugin's readme and pages; "version_only": the reflection is not reachable;
# "assets": no readme, only the plugin's own assets; "libs": only bundled library assets;
# "echo": every page repeats the request, outside the vulnerable place
VARIANT = os.environ.get("LOT_VARIANT", "")

PLUGINS = {
    # product: (slug, readme title, vulnerable, fixed)
    "redirect404": ("wp-404-auto-redirect-to-similar-post", "WP 404 Auto Redirect to Similar Post", "1.0.3", "1.0.4"),
    "cf7connector": ("ari-cf7-connector", "Contact Form 7 Connector", "1.2.2", "1.2.3"),
    "aws": ("advanced-woo-search", "Advanced Woo Search", "2.96", "2.97"),
    "eventon": ("eventon-lite", "EventON", "2.2.7", "2.2.8"),
    "peepso": ("peepso-core", "Community by PeepSo", "6.3.1.1", "6.3.1.2"),
}


def slashed(value):
    """WordPress adds slashes to request values before plugins print them."""
    return value.replace("\\", "\\\\").replace("'", "\\'").replace('"', '\\"')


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

    def _asset(self, version):
        if VARIANT == "libs":
            slug = "eventON" if PRODUCT == "eventon" else PLUGINS[PRODUCT][0]
            return f'<script src="/wp-content/plugins/{slug}/assets/lib/swiper/swiper.min.js?ver=1.0.1"></script>'
        if PRODUCT == "peepso":
            return f'<link rel="stylesheet" href="/wp-content/plugins/peepso-core/templates/css/template.css?ver={version}" />'
        if VARIANT == "lite_assets":
            return f'<script src="/wp-content/plugins/eventon-lite/assets/js/eventon_script.js?ver={version}"></script>'
        return (f'<script src="/wp-includes/js/jquery/jquery.min.js?ver=3.7.1"></script>'
                f'<script src="/wp-content/plugins/eventON/assets/js/eventon_script.js?ver={version}"></script>')

    def do_GET(self):
        if PRODUCT not in PLUGINS:
            return self._send(404, "Not found")
        slug, title, vuln, fixed = PLUGINS[PRODUCT]
        version = vuln if VULN else fixed
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if VARIANT == "echo":
            return self._send(200, f"<html><body><p>{''.join(v[0] for v in query.values())}</p></body></html>")
        if url.path == f"/wp-content/plugins/{slug}/readme.txt" and VARIANT not in ("assets", "lite_assets", "libs") and PRODUCT != "peepso":
            if VARIANT == "other":
                title, version = "Some Other Plugin", "1.0"
            return self._send(200, f"=== {title} ===\nStable tag: {version}\n\nDescription.\n", "text/plain")
        if PRODUCT == "eventon" and url.path == "/" and VARIANT in ("assets", "lite_assets", "libs"):
            shown = version if VARIANT == "lite_assets" else ("4.5.4" if VULN else "4.5.5")
            return self._send(200, f"<html><head>{self._asset(shown)}</head></html>")
        if PRODUCT == "peepso" and url.path == "/members/":
            if VARIANT == "other":
                return self._send(200, f'<html><body><input value="{slashed(query.get("query", [""])[0])}" name="s"></body></html>')
            field = ""
            if VARIANT not in ("version_only", "libs"):
                value = slashed(query.get("query", [""])[0])
                if not VULN:
                    value = html.escape(value, quote=True)
                field = (f'<input value="{value}" type="search" name="query" class="ps-input ps-full" '
                         'placeholder="Start typing to search…" />')
            return self._send(200, f"<html><head>{self._asset(version)}</head><body>{field}</body></html>")
        if PRODUCT == "aws" and url.path == "/" and "s" in query and query.get("post_type") == ["product"]:
            body = "<html><body>"
            if VARIANT not in ("version_only", "other"):
                value = slashed(query["s"][0])
                if not VULN:
                    value = html.escape(value, quote=True)
                body += ("<script>var $navItems = jQuery('.dce-page-numbers a.page-numbers');\n"
                         f"var s = encodeURIComponent( '{value}' );</script>")
            return self._send(200, body + "</body></html>")
        return self._send(404, "Not found")

    def do_POST(self):
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace"))
        if VARIANT == "echo":
            return self._send(200, f"<html><body><p>{''.join(v[0] for v in form.values())}</p></body></html>")
        if (PRODUCT != "eventon" or VARIANT in ("other", "assets", "lite_assets", "libs", "version_only")
                or urlsplit(self.path).path != "/wp-admin/admin-ajax.php"
                or form.get("action") != ["eventon_select_virtual_moderator"]):
            return self._send(400, "0")
        eid = form.get("eid", [""])[0]
        if VULN:
            eid = slashed(eid)
        else:
            # 2.2.8 casts the identifier to an integer before printing it.
            eid = str(int(eid[:len(eid) - len(eid.lstrip("0123456789"))] or 0))
        content = ("<form class='evo_vir_select_mod'><input type=\"hidden\" name=\"eid\" "
                   f"value='{eid}'></form>")
        return self._send(200, json.dumps({"status": "good", "content": content}).replace("</", "<\\/"))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
