#!/usr/bin/env python3
"""Mock of a WordPress running Magic Import Document Extractor, NEX-Forms, Rupantorpay or Aplazo
(CVE-2025-15507, -15508, -15510, -15511, -15512).

MOCK_MODE: vuln | patched. MOCK_PRODUCT: magic-import | nex-forms | rupantorpay | aplazo.
MOCK_VARIANT: "" | quiet (rupantorpay: no readme) | readme-only (the readme, nothing else)
              | other (another plugin using the same generic names) | catchall (every request gets the same reply)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("MOCK_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("MOCK_PRODUCT", "magic-import")
VARIANT = os.environ.get("MOCK_VARIANT", "")

READMES = {
    "rupantorpay": ("rupantorpay", "Rupantorpay", "2.0.0", "2.0.1"),
    "aplazo": ("aplazo-payment-gateway", "Aplazo Payment Gateway", "1.4.3", "1.5.0"),
}
EXPORT = '{"Id":"NULL","plugin":"","title":"","mail_to":"","admin_email_body":""}'
DIE = '<body id="error-page"><div class="wp-die-message">Invalid request.</div></body>'


def widget_page():
    key = "NOCTIS-MOCK-LICENCE-KEY" if VULN else ""
    return ('<html><script>\nvar magicImportDocumentExtractor = {"ajaxUrl":"/wp-admin/admin-ajax.php",'
            f'"version":"{"1.0.6" if VULN else "1.0.7"}","licenseKey":"{key}","licenseStatus":{{}}}};\n</script></html>')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if VARIANT == "catchall":
            self._send(500 if "wc-api" in query else 200, DIE)
            return
        if PRODUCT in READMES:
            slug, title, old, fixed = READMES[PRODUCT]
            if url.path == f"/wp-content/plugins/{slug}/readme.txt" and VARIANT != "quiet":
                title = "Another Plugin" if VARIANT == "other" else title
                self._send(200, f"=== {title} ===\nStable tag: {old if VULN else fixed}\n", "text/plain")
                return
        if url.path != "/":
            self._send(404, "Not found")
        elif VARIANT in ("other", "readme-only"):
            self._send(200, "<html>WordPress</html>")
        elif PRODUCT == "magic-import":
            if query.get("rest_route") == ["/wp/v2/pages"]:
                self._send(200, '[{"link":"http:\\/\\/mock.invalid\\/?page_id=10"}]', "application/json")
            elif "rest_route" in query:
                self._send(200, "[]", "application/json")
            elif query.get("page_id") == ["10"]:
                self._send(200, widget_page())
            else:
                self._send(200, "<html>WordPress</html>")
        elif PRODUCT == "nex-forms" and "export_form" in query:
            if VULN:
                # Only an identifier that cannot exist: a real form would hand out its settings.
                self._send(200 if query.get("nex_forms_Id") == ["999999999"] else 500, EXPORT)
            else:
                self._send(500, DIE)
        elif PRODUCT == "rupantorpay" and "wc-api" in query:
            if query["wc-api"] == ["wc_rupantorpay_gateway"] and len(query) == 1:
                self._send(500 if VULN else 400, DIE if VULN else "-1")
            else:
                self._send(400, "-1")
        else:
            self._send(200, "<html>WordPress</html>")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode(errors="replace"))
        action = form.get("action", [""])[0]
        if VARIANT == "catchall":
            self._send(403, "-1")
        elif urlsplit(self.path).path != "/wp-admin/admin-ajax.php":
            self._send(404, "Not found")
        elif PRODUCT == "magic-import" and action == "magic_import_document_extractor_sync_usage" \
                and VULN and VARIANT == "":
            # With a nonce or usage figures the real handler writes: the test must never send them.
            self._send(403, "-1") if set(form) == {"action"} else self._send(500)
        elif PRODUCT == "aplazo" and action == "check_success_response" and (VULN or VARIANT == "other"):
            # With data the real handler changes an order: the test must never send it.
            self._send(200, "Check Request Failure") if set(form) == {"action"} else self._send(500)
        else:
            self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
