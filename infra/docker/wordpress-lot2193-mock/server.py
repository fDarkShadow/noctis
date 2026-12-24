#!/usr/bin/env python3
"""WordPress mock for Easy Stripe (CVE-2025-49302), HAPPY Helpdesk (CVE-2025-49372) and Drag and Drop File
Upload for Elementor Forms (CVE-2025-49387). APP = stripe | happy | dnd, LOT2193_MODE = vuln | patched.

VARIANT: fatal (stripe: the call fails with 500), catchall (every POST answers pi), inactive (admin-ajax 400 "0"),
norule (happy: no category rule, nothing runs), nosubject (happy: Subject not required; a probe would store a ticket,
so this mock answers the marker to show the test never sends it), notoken (dnd: no token on the home page),
other (dnd: another plugin refuses everything).
"""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("LOT2193_MODE", "patched") == "vuln"
APP = os.environ.get("APP", "")
VARIANT = os.environ.get("VARIANT", "")
PLUGINS = "/wp-content/plugins/"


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

    def readme(self, name, version, changelog=""):
        self._send(200, f"=== {name} ===\nStable tag: {version}\n\n== Changelog ==\n{changelog}", "text/plain")

    def do_GET(self):
        url = urlsplit(self.path)
        q = parse_qs(url.query)
        if APP == "stripe" and VARIANT != "catchall" and url.path == PLUGINS + "easy-stripe/readme.txt":
            return self.readme("Easy Stripe - Tips, Payments, and Donations", "1.1" if VULN else "1.2")
        if APP == "dnd":
            if url.path == PLUGINS + "drag-and-drop-file-upload-for-elementor-forms/readme.txt" and VARIANT != "other":
                return self.readme("Drag and Drop File Upload for Elementor Forms", "1.5.3" if VULN else "1.5.4")
            if url.path == "/" and VARIANT != "notoken":
                return self._send(200, '<script>var elementor_file_upload = {"nonce":"0a1b2c3d4e"};</script>')
        if APP == "happy":
            if url.path == PLUGINS + "happy-helpdesk-support-ticket-system/readme.txt":
                v = "1.0.7" if VULN else "1.0.8"
                return self.readme("HAPPY - Helpdesk Support Ticket System", "trunk", f"/**{v} - 2025.08.02**/\n")
            if url.path == "/" and q.get("pagename") == ["create-new-ticket"]:
                return self.happy_page(q.get("ticket_form_id"))
        self._send(404, "Not found")

    def happy_page(self, form, prefix=""):
        options = '<option value="/?pagename=create-new-ticket&amp;ticket_form_id=17">General support</option>'
        html = prefix + f'<select id="happy_choose_ticket_problem">{options}</select>'
        if form == ["17"]:
            required = "" if VARIANT == "nosubject" else " required"
            html += ('<form method="post" class="happy-helpdesk-problem-form">'
                     '<input type="hidden" name="_happy_create_ticket_nonce" value="f3617cca4b" />'
                     f'<input type="text" name="happy_new_ticket[subject]" value=""{required}/>'
                     '<input type="text" name="happy_new_ticket[company]" value="" /></form>')
        self._send(200, html)

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("latin-1")
        url = urlsplit(self.path)
        if APP == "happy":
            q = parse_qs(url.query)
            form = parse_qs(raw, keep_blank_values=True)
            runs = (form.get("happy_new_ticket[company]") == ["${@print(chr(78).(1234567*89))}"]
                    and form.get("happy_new_ticket[subject]") == [""]
                    and form.get("_happy_create_ticket_nonce") == ["f3617cca4b"])
            hit = runs and (VARIANT == "nosubject" or (VULN and VARIANT != "norule"))
            return self.happy_page(q.get("ticket_form_id"), "N109876463" if hit else "")
        if url.path != "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        if APP == "stripe":
            return self.stripe(parse_qs(raw))
        if APP == "dnd":
            return self.dnd(raw)
        self._send(400, "0")

    def stripe(self, form):
        if VARIANT == "catchall":
            return self._send(200, "3.1415926535898")
        if VARIANT == "fatal":
            return self._send(500, "There has been a critical error on this website.")
        if not VULN or VARIANT == "inactive" or form.get("action") != ["easystripe_load_function"]:
            return self._send(400, "0")
        self._send(200, "3.1415926535898" if form.get("function") == ["pi"] else "")

    def dnd(self, raw):
        def field(name):
            m = re.search(rf'name="{name}"\r\n\r\n(.*?)\r\n', raw)
            return m.group(1) if m else ""

        m = re.search(r'filename="([^"]*)"', raw)
        if field("action") != "elementor_file_upload" or field("nonce") != "0a1b2c3d4e" or not m:
            return self._send(400, "0")
        ext = m.group(1).rsplit(".", 1)[-1]
        allowed = ext == field("type") and ext != "php"
        if not VULN:
            allowed = allowed and ext == "txt"
        if VARIANT == "other" or not allowed:
            text = "This file type is not allowed."
        else:
            text = "This file exceeds the maximum allowed size."
        self._send(200, json.dumps({"status": "not", "text": text}, separators=(",", ":")), "application/json")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
