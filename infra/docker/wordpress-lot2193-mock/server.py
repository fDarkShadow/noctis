#!/usr/bin/env python3
"""WordPress mock for Easy Stripe (CVE-2025-49302), HAPPY Helpdesk (CVE-2025-49372) and Drag and Drop File
Upload for Elementor Forms (CVE-2025-49387). APP = stripe | happy | dnd, LOT2193_MODE = vuln | patched.

VARIANT: fatal (stripe: the call fails with 500), catchall (every POST answers pi), inactive (admin-ajax 400 "0"),
norule (happy: no category rule, nothing runs), nosubject (happy: Subject not required; a probe would store a ticket,
so this mock answers the marker to show the test never sends it), notoken (dnd: no token on the home page),
other (dnd: another plugin refuses everything).
"""
import base64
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
# The wordpress.org readme.txt of Drag and Drop File Upload for Elementor Forms 1.5.3 (GPL). The 1.5.4 readme still
# says "Stable tag: 1.5.3" and is the same file without its blank line number 21.
DND_153 = base64.b64decode(
    "PT09IERyYWcgYW5kIERyb3AgRmlsZSBVcGxvYWQgZm9yIEVsZW1lbnRvciBGb3JtcyA9PT0NCkNvbnRyaWJ1dG9yczogYWRkb25z"
    "b3JnDQpUYWdzOiBFbGVtZW50b3IgRm9ybXMsIEZpbGUgZmllbGQsIEVsZW1lbnRvciBGb3JtcyB1cGxvYWQsIHVwbG9hZHMsIHVw"
    "bG9hZHMgZmllbGQNClJlcXVpcmVzIGF0IGxlYXN0OiAyLjANClN0YWJsZSB0YWc6IDEuNS4zDQpUZXN0ZWQgdXAgdG86IDYuOA0K"
    "UmVxdWlyZXMgUEhQOiA1LjINCkxpY2Vuc2U6IEdQTHYyIG9yIGxhdGVyDQpMaWNlbnNlIFVSSTogaHR0cHM6Ly93d3cuZ251Lm9y"
    "Zy9saWNlbnNlcy9ncGwtMi4wLmh0bWwNCg0KQWxsb3dzIHlvdSB0byBhZGQgcG93ZXJmdWwgRHJhZyAmIERyb3Agb3IgY2hvb3Nl"
    "IE11bHRpcGxlIEZpbGVzIFVwbG9hZGluZyBhcmVhIHRvIHlvdXIgRWxlbWVudG9yIEZvcm1zLg0KDQo9PSBEZXNjcmlwdGlvbiA9"
    "PQ0KDQpbeW91dHViZSBodHRwczovL3d3dy55b3V0dWJlLmNvbS93YXRjaD92PTVKUGZGdVNEcFNNXQ0KDQoqKkRFTU8qKjogPGh0"
    "dHBzOi8vZGVtby5hZGQtb25zLm9yZy9kZW1vLWRyYWctYW5kLWRyb3AtZmllbGRzLz4NCg0KQWxsb3dzIHlvdSB0byBhZGQgcG93"
    "ZXJmdWwgRHJhZyAmIERyb3Agb3IgY2hvb3NlIE11bHRpcGxlIEZpbGVzIFVwbG9hZGluZyBhcmVhIHRvIHlvdXIgRWxlbWVudG9y"
    "IEZvcm1zLiBZb3UgY2FuIHByb3ZpZGUgeW91ciB3ZWJzaXRlIHZpc2l0b3JzIHdpdGggYSBzZWFtbGVzcyBhbmQgdXNlci1mcmll"
    "bmRseSBmaWxlIHVwbG9hZCBleHBlcmllbmNlLCBhbGxvd2luZyB0aGVtIHRvIHN1Ym1pdCBtdWx0aXBsZSBmaWxlcyBhcyBwYXJ0"
    "IG9mIHlvdXIgZm9ybXMgZWFzaWx5Lg0KDQoNCj09IEZlYXR1cmVzID09DQotICoqRWFzeSB0byB1c2UqKg0KLSAqKkRyb3Bib3gq"
    "KjogU2F2ZSBmaWxlcyB0byBEcm9wYm94DQotICoqSW1hZ2UgUHJldmlldyoqOiBTaG93IFRodW1ibmFpbCBmb3IgaW1hZ2VzDQot"
    "ICoqRmlsZSBUeXBlIFZhbGlkYXRpb24qKg0KLSAqKkZpbGUgU2l6ZSBWYWxpZGF0aW9uKioNCi0gKipMaW1pdCBudW1iZXIgb2Yg"
    "ZmlsZXMgVXBsb2FkKioNCi0gKipTZW5kIGZpbGVzIGFzIGVtYWlsIGF0dGFjaG1lbnQgb3IgYXMgYSBsaW5rcyoqDQotICoqU3Vw"
    "cG9ydCBtdWx0aXBsZSBsYW5ndWFnZXMqKg0KLSAqKk1vYmlsZSBSZXNwb25zaXZlKioNCg0KKipEb3dubG9hZCBQcm8gVmVyc2lv"
    "bioqOiA8aHR0cHM6Ly9hZGQtb25zLm9yZy9wbHVnaW4vZHJhZy1hbmQtZHJvcC1maWxlLXVwbG9hZC1mb3ItZWxlbWVudG9yLWZv"
    "cm1zLXByby8+DQoqKkRvY3VtZW50Kio6IDxodHRwczovL2FkZC1vbnMub3JnL2RvY3VtZW50LWVsZW1lbnRvci1kcmFnLWFuZC1k"
    "cm9wLW11bHRpcGxlLWZpbGUtdXBsb2FkLz4NCg0KDQo9PSBJbnN0YWxsYXRpb24gPT0NCioqTm9ybWFsIGluc3RhbGxhdGlvbioq"
    "DQoNCjEuIERvd25sb2FkIHRoZSBkcmFnLWFuZC1kcm9wLWZpbGUtdXBsb2FkLWZvci1lbGVtZW50b3ItZm9ybXMuemlwIGZpbGUg"
    "dG8geW91ciBjb21wdXRlci4NCjIuIFVuemlwIHRoZSBmaWxlLg0KMy4gVXBsb2FkIHRoZSBgZHJhZy1hbmQtZHJvcC1maWxlLXVw"
    "bG9hZC1mb3ItZWxlbWVudG9yLWZvcm1zYCBkaXJlY3RvcnkgdG8geW91ciBgL3dwLWNvbnRlbnQvcGx1Z2lucy9gIGRpcmVjdG9y"
    "eS4NCjQuIEFjdGl2YXRlIHRoZSBwbHVnaW4gdGhyb3VnaCB0aGUgJ1BsdWdpbnMnIG1lbnUgaW4gV29yZFByZXNzLg0KNS4gKipE"
    "b2N1bWVudCoqOiA8aHR0cHM6Ly9hZGQtb25zLm9yZy9kb2N1bWVudC1lbGVtZW50b3ItZHJhZy1hbmQtZHJvcC1tdWx0aXBsZS1m"
    "aWxlLXVwbG9hZC8+DQoNCj09IFNjcmVlbnNob3RzID09DQoNCjEuIEZyb250ZW5kIGVsZW1lbnRvciBmb3JtcyB1cGxvYWRzDQoy"
    "LiBCYWNrZW5kIGVsZW1lbnRvciBmb3JtcyB1cGxvYWRzDQoNCj09IENoYW5nZWxvZyA9PQ0KPSAxLjUuMSA9DQotIENoYW5nZWQ6"
    "IEhpZGUgc3R5bGUgb24gbW9iaWxlDQoNCj0gMS41LjAgPQ0KLSBGaXhlZDogU2VjdXJpdHkgaG9sZQ0KDQo9IDEuNC4zID0NCi0g"
    "Rml4ZWQ6IFJlbW92ZSBmaWxlcw0KDQo9IDEuNC4yID0NCi0gQ2hhbmdlZDogSGlkZSBzdHlsZSBvbiBtb2JpbGUNCg0KPSAxLjMu"
    "MCA9DQotIEZpeGVkOiBTYXZlIGZpbGVzIHRvIERyb3Bib3gNCi0gRml4ZWQ6IHNtYWxsIHByb2JsZW0NCg0KPSAxLjIuMCA9DQot"
    "IEFkZGVkOiBTYXZlIGZpbGVzIHRvIERyb3Bib3gNCg0KPSAxLjEuMCA9DQotIEFkZGVkOiBTYXZlIGZpbGVzIGluIFdvcmRQcmVz"
    "cyBNZWRpYSBMaWJyYXJ5DQoNCj0gMS4wLjcgPQ0KLSBGaXhlZDogUG9wdXAgRm9ybXMNCg0KPSAxLjAuNiA9DQotIEZpeGVkOiBD"
    "aGFuZ2Ugc3R5bGUgb3ZlcndyaXR0ZW4NCg0KPSAxLjAuMiA9DQotIEZpeGVkOiBBdHRhY2htZW50cyBlbWFpbA0KDQo9IDEuMC4x"
    "ID0NCi0gQWRkZWQ6IFN1cHBvcnRzIEVsZW1lbnRvciBQcm8gdmVyc2lvbnMgb2xkZXIgdGhhbiAzLjIxDQotIEFkZGVkOiBLZWVw"
    "IHRoZSBuYW1lcyBvZiB1cGxvYWRlZCBmaWxlcyBpbnRhY3QNCg0KPSAxLjAuMCA9DQotIFZlcnNpb24gMS4wIEluaXRpYWwgUmVs"
    "ZWFzZQ=="
)
DND_154 = DND_153.split(b"\n")
del DND_154[20]
DND_154 = b"\n".join(DND_154)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        data = body.encode() if isinstance(body, str) else body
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
                return self._send(200, DND_153 if VULN else DND_154, "text/plain")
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
                     '<input type="hidden" name="ticket_form_id" value="17">'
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
