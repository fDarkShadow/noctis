#!/usr/bin/env python3
"""WordPress plugin mock: one public readme and one anonymous AJAX action of a plugin.

WPM_PATH/WPM_BODY  public text file and its content, served under WPM_PREFIX
WPM_AJAX           "<plugin>:<mode>" with plugin wbw, hostel or oppso. mode "vuln": the value is written as sent;
                   "patched": as the fixed release writes it; "inactive" (or unset): WordPress answers "0"
"""
import html
import json
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

PATH = os.environ.get("WPM_PATH", "")
BODY = os.environ.get("WPM_BODY", "").replace("\\n", "\n")
PREFIX = os.environ.get("WPM_PREFIX", "")
PLUGIN, _, MODE = os.environ.get("WPM_AJAX", "").partition(":")
ACTIONS = {"wbw": "getProductContentPage", "hostel": "wphostel_ajax", "oppso": "oppso_do_change"}


def slashed(value):
    """WordPress adds slashes to the posted value before the plugin reads it."""
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("'", "\\'")


def number(value):
    digits = ""
    for char in value:
        if not char.isdigit():
            break
        digits += char
    return digits or "0"


def render(form):
    def field(name):
        return form.get(name, [""])[0]

    if PLUGIN == "wbw":
        ids = field("idsExist")
        if MODE == "patched":
            ids = ",".join(number(part) for part in ids.split(","))
        return ('{"code":0,"error":false,"errors":[],"messages":["Done"],"html":"<tbody><\\/tbody>","data":[],'
                '"recordsFiltered":0,"recordsTotal":0,"draw":"1","ids":%s}' % json.dumps(ids))
    if PLUGIN == "hostel":
        room = slashed(field("room_id"))
        if MODE == "patched":
            room = number(room)
        return ('<div class="wrap wphostel-box" id="WPHostelBookingroomID%s">\n'
                '<form class=\'wphostel-form-simple\' method="post" id="WPHostelBookingroomID%s"></form></div>' % (room, room))
    kind = slashed(field("converter_type"))
    if MODE == "patched":
        kind = html.escape(kind)
    return ('<div></div><div class="oppso-converter-description"></div><div class="oppso-converter-form">\n'
            '<input type="hidden" name="oppso_converter_type" value="%s" id="oppso_converter_type"/></div>' % kind)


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

    def do_GET(self):
        if PATH and urlsplit(self.path).path == PREFIX + PATH:
            self._send(200, BODY, "text/plain; charset=UTF-8")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or 0)
        form = parse_qs(self.rfile.read(length).decode(errors="replace"))
        if urlsplit(self.path).path != PREFIX + "/wp-admin/admin-ajax.php":
            self._send(404, "Not found")
            return
        if MODE not in ("vuln", "patched") or form.get("action") != [ACTIONS.get(PLUGIN)]:
            self._send(400, "0")
            return
        self._send(200, render(form))


if __name__ == "__main__":
    serve(Handler, HTTPServer)
