#!/usr/bin/env python3
"""WordPress plugins: Kirki, Bit Integrations, FormGent, Participants Database.

LOT112_PRODUCT: kirki | bit | formgent | pdb
LOT112_MODE:    vuln | patched
LOT112_VARIANT: "" | other (same paths, another plugin) | lagging (vulnerable readme, fixed code)
                | noroute (readme only) | old (kirki 6.0.6, before the deserialising code)
"""
import base64
import json
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

PRODUCT = os.environ.get("LOT112_PRODUCT", "kirki")
VULN = os.environ.get("LOT112_MODE", "patched") == "vuln"
VARIANT = os.environ.get("LOT112_VARIANT", "")

# product -> (slug, readme title, vulnerable version, fixed version)
PLUGINS = {
    "kirki": ("kirki", "Kirki – Freeform Page Builder, Website Builder & Customizer", "6.0.12", "6.0.13"),
    "bit": ("bit-integrations", "Bit integrations - Form Integration, Webhook", "2.9.0", "2.9.1"),
    "formgent": ("formgent", "FormGent – Next-Gen AI Form Builder", "1.9.2", "1.10.0"),
    "pdb": ("participants-database", "Participants Database", "2.7.8.3", "2.7.8.4"),
}
SLUG, TITLE, OLD, NEW = PLUGINS[PRODUCT]
VERSION = OLD if VULN or VARIANT == "lagging" else NEW
if VARIANT == "old":
    VERSION = "6.0.6"
if VARIANT == "other":
    TITLE = "Another Plugin"
EXPLOITABLE = VULN and VARIANT not in ("lagging", "noroute", "other")

FORM = """<html><body><div class="pdb-list">
<form action="/participants-list/#participants-list-1" class="sort_filter_form" method="post">
<input name="action" type="hidden" value="pdb_list_filter">
<input name="target_instance" type="hidden" value="1">
<select name="search_field"><option value="none">(select)</option><option value="first_name">First Name</option></select>
<input name="value" type="text" value="">
<input name="submit_button" type="submit" value="Search">
</form></div></body></html>"""


def injected_sleep(text):
    m = re.search(r"SLEEP\((\d)\)", text)
    return int(m.group(1)) if m else 0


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

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")

    def _route(self):
        u = urlsplit(self.path)
        return u.path, parse_qs(u.query).get("rest_route", [""])[0]

    def do_GET(self):
        path, _ = self._route()
        if path == "/wp-content/plugins/%s/readme.txt" % SLUG:
            return self._send(200, "=== %s ===\nContributors: example\nStable tag: %s\n" % (TITLE, VERSION), "text/plain")
        if PRODUCT == "pdb" and VARIANT not in ("noroute", "other"):
            if path == "/":
                return self._send(200, '<html><a href="/participants-list/">Participants</a></html>')
            if path == "/participants-list/":
                return self._send(200, FORM)
        if path == "/":
            return self._send(200, "<html>Just another WordPress site</html>")
        self._send(404, "Not found")

    def do_POST(self):
        path, route = self._route()
        body = self._body()
        query = parse_qs(urlsplit(self.path).query)
        if (PRODUCT == "formgent" and route == "/formgent/responses/attachments" and query.get("_method") == ["DELETE"]
                and VARIANT not in ("noroute", "other")):
            try:
                named = base64.b64decode(json.loads(body)["file_token"], validate=True).decode()
            except (ValueError, KeyError, TypeError):
                named = ""
            if not named.startswith("formgent/"):
                return self._send(400, '{"code":"rest_missing_callback_param"}', "application/json")
            message = "Invalid file path" if EXPLOITABLE else "Invalid file token"
            return self._send(400, json.dumps({"data": {"status_code": 400}, "message": message},
                                              separators=(",", ":")), "application/json")
        if PRODUCT == "kirki" and route == "/kirki/v1/frontend/collection" and VARIANT != "noroute":
            if EXPLOITABLE:
                data = json.loads(json.loads(body)["kirki_data"])
                flt = data["blocks"]["rootcol"]["properties"]["dynamicContent"]["filters"][0]
                time.sleep(injected_sleep(flt["items"][0]["relation"]))
            return self._send(200, '"<div data-kirki=\\"rootcol\\"></div>"', "application/json")
        if PRODUCT == "pdb" and path == "/participants-list/" and VARIANT not in ("noroute", "other"):
            form = parse_qs(body)
            if EXPLOITABLE and form.get("action") == ["pdb_list_filter"]:
                time.sleep(injected_sleep(form.get("value[]", [""])[0]))
            return self._send(200, FORM)
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
