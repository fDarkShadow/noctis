#!/usr/bin/env python3
"""admin-ajax.php mock for ACF Flexible Layouts Manager, DTX for Contact Form 7 and AI ChatBot by AYS.

AJM_MODE=vuln|patched chooses the behaviour of the actions. AJM_CASE narrows it: "nonce" (DTX 5.0.4+: the action
needs the nonce printed on the home page), "echo" (every POST returns its own body) or "catchall" (every POST gets the
same answer, whatever the action or token)."""
import base64
import json
import os
import urllib.request
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs

from mocklib import serve

VULN = os.environ.get("AJM_MODE", "patched") == "vuln"
CASE = os.environ.get("AJM_CASE", "")
NONCE = "0123456789"


class Handler(BaseHTTPRequestHandler):
    server_version = "noctis-mock"
    sys_version = ""

    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="application/json"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path != "/":
            self._send(404, "Not found", "text/plain")
            return
        settings = base64.b64encode(json.dumps({"ajaxUrl": "/wp-admin/admin-ajax.php", "nonce": NONCE}, separators=(",", ":")).encode()).decode()
        page = ('<script>var dtx_obj = {"ajax_url":"/wp-admin/admin-ajax.php","n":"%s"};</script>\n'
                '<script id="ays-chatgpt-assistant-js-extra">\nvar AysChatGPTChatSettings = ["%s"];\n</script>\n') % (NONCE, settings)
        self._send(200, page, "text/html")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("utf-8", "replace")
        if self.path != "/wp-admin/admin-ajax.php":
            self._send(404, "Not found", "text/plain")
            return
        if CASE == "echo":
            self._send(200, raw, "text/plain")
            return
        if CASE == "catchall":
            self._send(200, '{"success":false}')
            return
        form = {k: v[0] for k, v in parse_qs(raw).items()}
        action = form.get("action", "")
        if action == "acf_flm_update_template_with_pasted_layout":
            self._send(200, '{"success":false}') if VULN else self._send(403, "-1", "text/html")
        elif action == "wpcf7dtx":
            self._dtx(form)
        elif action == "ays_chatgpt_admin_ajax" and form.get("function") == "ays_chatgpt_pinecone_upsert":
            self._ays(form)
        else:
            self._send(400, "0", "text/html")

    def _dtx(self, form):
        if not VULN or (CASE == "nonce" and form.get("n") != NONCE):
            self._send(200, "", "text/html")
            return
        value = form.get("shortcodes[0][value]", "")
        # [caption ...caption=TEXT]INNER[/caption] rendered and stripped of its tags gives INNER + TEXT
        if value.startswith("caption width=1 caption=") and value.endswith("[/caption"):
            text, _, inner = value[len("caption width=1 caption="):-len("[/caption")].partition("]")
            value = inner + text
        self._send(200, json.dumps([{"raw_value": form.get("shortcodes[0][value]", ""), "value": value}]))

    def _ays(self, form):
        if not VULN or form.get("nonce") != NONCE:
            self._send(200, '{"success":false,"data":{"message":"Request failed","error":[]}}')
            return
        url = form.get("pinecone_url", "")
        if not url:
            self._send(200, '"A valid URL was not provided."')
            return
        try:
            urllib.request.urlopen(urllib.request.Request(url, data=b""), timeout=5).read()
        except Exception:
            pass
        self._send(200, "true")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
