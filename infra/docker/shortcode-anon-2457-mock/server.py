#!/usr/bin/env python3
"""Anonymous shortcode execution in Avada (CVE-2024-13346), PirateForms (CVE-2024-13453), CURCY
(CVE-2024-13487), the Motors theme (CVE-2024-13738) and WooCommerce Food (CVE-2024-13792).
SC_MODE: vuln, patched, versiononly (affected versions, probes refused), echo (a page that reflects the
request as sent) or other (another theme or plugin at the same addresses)."""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("SC_MODE", "patched")
OLD = MODE in ("vuln", "versiononly")


def caption(text):
    """WordPress rendering of the caption shortcode, or None when the text holds none."""
    found = re.search(r'\[caption width="?99"? caption="?(\w+)"?\]x\[/caption\]', text)
    if not found:
        return None
    return ('<figure style="width: 99px" class="wp-caption alignnone">x'
            f'<figcaption class="wp-caption-text">{found.group(1)}</figcaption></figure>')


def style(name, version):
    return f"/*\nTheme Name: {name}\nAuthor: StylemixThemes, ThemeFusion\nVersion: {version}\n*/\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        if not isinstance(body, str):
            body, ct = json.dumps(body).replace("/", "\\/"), "application/json; charset=UTF-8"
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _files(self, path):
        other = MODE == "other"
        if path == "/wp-content/themes/Avada/style.css":
            return style("Avada Child" if other else "Avada", "7.11.13" if OLD or other else "7.11.14")
        if path == "/wp-content/themes/motors/style.css":
            return style("Motors Child" if other else "Motors", "5.6.65" if OLD or other else "5.6.66")
        if path == "/wp-content/plugins/pirate-forms/readme.txt":
            name = "Another Plugin" if other else "Contact Form & SMTP Plugin for WordPress by PirateForms"
            return f"=== {name} ===\nStable tag: {'2.6.0' if OLD or other else '2.6.1'}\n"
        if path == "/wp-content/plugins/woo-exfood/readme.txt":
            name = "Another Plugin" if other else "WooCommerce Food - Restaurant Menu & Food ordering"
            return f"=== {name} ===\nStable tag: {'3.3.2' if OLD or other else '3.3.3'}\n"
        if path == "/wp-content/plugins/woo-multi-currency/CHANGELOG.txt" and not other:
            release = "2.2.5 - 2024.12.21" if OLD else "2.2.6 - 2025.02.04"
            return f"/*{release}*/\n- Update\n"
        return None

    def do_GET(self):
        url = urlsplit(self.path)
        if MODE == "echo":
            return self._send(200, "<html>" + unquote(self.path) + "</html>")
        files = self._files(url.path)
        if files is not None:
            return self._send(200, files, "text/plain")
        query = parse_qs(url.query)
        if url.path == "/":
            route = query.get("rest_route", [""])[0]
        else:
            route = url.path.removeprefix("/wp-json") if url.path.startswith("/wp-json/") else ""
        if route == "/pirate-forms/v1/get_form/1/" and MODE != "other":
            if MODE == "patched" and "id" in query:
                return self._send(403, {"code": "id_invalid", "data": {"status": 403}})
            if MODE == "versiononly":
                return self._send(401, {"code": "rest_forbidden"})
            shown = caption(query.get("id", [""])[0])
            if shown:
                return self._send(200, {"html": '<div class="pirate_forms_container"></div>\n' + shown + "]"})
        if url.path == "/" and not route:
            tag = "" if MODE == "other" else ('<link href="/wp-content/plugins/woo-multi-currency/css/woo-multi-currency.min.css?ver='
                                              + ("2.2.5" if OLD else "2.2.6") + '">')
            return self._send(200, f"<html><head>{tag}</head></html>")
        self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("utf-8", "replace")
        url = urlsplit(self.path)
        if MODE == "echo":
            return self._send(200, "<html>" + unquote(body) + "</html>")
        route = parse_qs(url.query).get("rest_route", [url.path.removeprefix("/wp-json")])[0]
        if route == "/awb/rendered_content" and MODE != "other":
            if not OLD or MODE == "versiononly":
                return self._send(401, {"code": "rest_forbidden", "data": {"status": 401}})
            try:
                content = json.loads(body).get("content", "")
            except (ValueError, AttributeError):
                content = ""
            return self._send(200, {"content": caption(content) or content})
        if url.path == "/wp-admin/admin-ajax.php" and MODE != "other":
            form = parse_qs(body)
            if form.get("action") == ["wmc_get_products_price"]:
                if MODE != "vuln":
                    return self._send(200, {"success": False, "data": {"message": "Nonce invalid"}})
                value = form.get("exchange[0][product_id]", [""])[0]
                return self._send(200, {"success": True, "data": {"exchange": [
                    {"product_id": value, "shortcode": caption(value) or ""}]}})
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
