#!/usr/bin/env python3
# WordPress mock for the lot 5100 plugin XSS tests.
# MOCK_PRODUCT: plugin slug. MOCK_MODE: "" | other | echo | subdir | inactive | blocked (plugin PHP files not reachable).
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve

VULN = os.environ.get("LOT5100_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("MOCK_PRODUCT", "")
MODE = os.environ.get("MOCK_MODE", "")

# slug -> (readme title, affected Stable tag, later Stable tag, description)
PLUGINS = {
    "wc-ja-ja-pagamentos-multicaixa-express": (
        "Já-Já Pagamentos for WooCommerce - Payment with MULTICAIXA Express", "1.2.0", "1.3.1", "Payments"),
    "saoshyant-element": ("Saoshyant Element", "1.2", "1.3", "Custom Slider for WordPress"),
    "wp-slide-categorywise": ("Wp Slide Categorywise", "1.1", "1.2", "Categorywise slider"),
    "cf7-styler": ("WOW Styler for CF7 – Visual Styler for Contact Form 7 Forms", "1.6.8", "1.6.9", "Styler"),
    "events-manager-pro-extended": (
        "Plugin Name", "4.3", "4.4", "This plugin can use to send reminder mail to all the attendees"),
}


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

    def _path(self):
        url = urlsplit(self.path)
        path = url.path
        if MODE == "subdir":
            if not path.startswith("/blog/"):
                return None, url
            path = path[len("/blog"):]
        return path, url

    def _echo(self):
        # Catch-all server that reflects whatever it receives.
        length = int(self.headers.get("Content-Length") or 0)
        sent = self.rfile.read(length).decode("utf-8", "replace")
        self._send(200, "<html><body>" + unquote(self.path) + " " + unquote(sent) + "</body></html>")

    def do_GET(self):
        if MODE == "echo":
            return self._echo()
        path, url = self._path()
        if MODE == "other" or path is None or PRODUCT not in PLUGINS:
            return self._send(404, "<html><body>Not found</body></html>")
        title, old, new, text = PLUGINS[PRODUCT]
        base = "/wp-content/plugins/" + PRODUCT + "/"
        if path.lower() == base + "readme.txt":
            version = old if VULN else new
            readme = "=== %s ===\nStable tag: %s\n\n%s\n" % (title, version, text)
            return self._send(200, readme, "text/plain; charset=UTF-8")
        if (PRODUCT == "wc-ja-ja-pagamentos-multicaixa-express" and MODE != "blocked"
                and path == base + "mcxe-checkout.php"):
            token = parse_qs(url.query).get("token", [""])[0]
            if not VULN:
                token = html.escape(token)
            return self._send(200, '<iframe src="https://cerpagamentonline.emis.co.ao/online-payment-gateway'
                                   '/portal/frame?token=%s" width="100%%"></iframe>' % token)
        self._send(404, "<html><body>Not found</body></html>")

    def do_POST(self):
        if MODE == "echo":
            return self._echo()
        path, _ = self._path()
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode("utf-8", "replace"))
        if MODE in ("other", "inactive") or path != "/wp-admin/admin-ajax.php":
            return self._send(400, "0")
        action = form.get("action", [""])[0]
        if PRODUCT == "saoshyant-element" and action == "sor_module_slide_inner":
            title = form.get("option[title]", [""])[0]
            if not VULN:
                title = html.escape(title)
            return self._send(200, '<div class="sor_module_slide_inner">'
                                   '<span class="sor_module_slide_title">%s</span></div>' % title)
        if PRODUCT == "wp-slide-categorywise" and action == "wpsc_load_tabcontent":
            ident = form.get("id", [""])[0]
            # WordPress adds slashes to request values.
            ident = ident.replace('"', '\\"') if VULN else html.escape(ident)
            return self._send(200, '<li class="active_tab"><div id="banner-slide%s">'
                                   '<ul class="bxslider"></ul></div></li>' % ident)
        self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
