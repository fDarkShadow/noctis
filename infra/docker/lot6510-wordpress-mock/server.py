#!/usr/bin/env python3
"""WordPress plugins of lot 6510, one per container (LOT6510_APP), after their real code.

LOT6510_APP: bulk-assign | fibosearch | simple-file-list | locateandfilter | gs-testimonial | none
LOT6510_MODE (vuln | patched), LOT6510_VARIANT:
  ""         default
  inactive   the plugin files are on disk but it is not activated
  catchall   every POST succeeds, whatever the action
  reflect    gs-testimonial patched: the preview parameter comes back as text
  limit      fibosearch patched with a suggestions limit raised above 50
"""
import html
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

APP = os.environ.get("LOT6510_APP", "none")
VULN = os.environ.get("LOT6510_MODE", "patched") == "vuln"
VARIANT = os.environ.get("LOT6510_VARIANT", "")

# app: (plugin folder, readme file, readme title, vulnerable tag, fixed tag)
READMES = {
    "bulk-assign": ("wc-bulk-assign-linked-products", "readme.txt",
                    "Bulk Assign Linked Products For WooCommerce", "2.1", "2.1"),
    "simple-file-list": ("simple-file-list", "readme.txt", "Simple File List", "6.1.13", "6.1.14"),
    "locateandfilter": ("locateandfilter", "README.txt", "LocateAndFilter", "1.6.16", "1.6.17"),
}
SHORTCODE = re.compile(r"\[caption width=10 id=(noctis\d+) caption=(noctis\d+)\]a\[/caption\]")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        url = urlsplit(self.path)
        if APP in READMES:
            folder, name, title, old, new = READMES[APP]
            if url.path == "/wp-content/plugins/%s/%s" % (folder, name):
                return self._send(200, "=== %s ===\nStable tag: %s\n" % (title, old if VULN else new),
                                  "text/plain")
        preview = parse_qs(url.query).get("gstm_shortcode_preview", [""])[0]
        if url.path == "/" and preview and APP == "gs-testimonial":
            found = SHORTCODE.search(preview)
            if VARIANT == "reflect":
                return self._send(200, "<body>%s</body>" % html.escape(preview))
            if VULN and VARIANT != "inactive" and found:
                mark, caption = found.groups()
                return self._send(200, '<body class="gstm-shortcode-preview--page">No shortcode ID found'
                                  '<figure id="%s" aria-describedby="caption-%s" style="width: 10px" '
                                  'class="wp-caption alignnone">a<figcaption class="wp-caption-text">%s'
                                  '</figcaption></figure>"]</body>' % (mark, mark, caption))
            clean = re.sub(r"[^a-z0-9_-]", "", preview.lower())
            return self._send(200, '<body><div id="gs_tstm_area_%s"></div></body>' % clean)
        if url.path == "/":
            return self._send(200, "<html><body>Site</body></html>")
        self._send(404, "Not found", "text/plain")

    def do_POST(self):
        form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length", "0"))).decode(),
                        keep_blank_values=True)
        url = urlsplit(self.path)
        action = form.get("action", [""])[0]
        active = VARIANT != "inactive"
        if url.path == "/" and url.query == "wc-ajax=dgwt_wcas_result_details" and APP == "fibosearch" and active:
            ids = [form[k][0] for k in form if k.endswith("[objectID]")]
            if not VULN:
                ids = ids[:50 if VARIANT == "limit" else 7]
            items = [{"objectID": i, "html": "", "price": ""} for i in ids]
            return self._send(200, json.dumps({"items": items}, separators=(",", ":")), "application/json")
        if url.path != "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found", "text/plain")
        if VARIANT == "catchall":
            return self._send(200, '{"response":"TRUE"}' if APP == "bulk-assign" else "0")
        if APP == "bulk-assign" and action == "add_related_products" and active:
            return self._send(200, '{"response":"TRUE"}')
        if APP == "locateandfilter" and action == "getMarkers" and active:
            if VULN:
                return self._send(200, "0", "application/json")
            return self._send(400, '{"success":false,"data":"Missing map ID."}', "application/json")
        self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
