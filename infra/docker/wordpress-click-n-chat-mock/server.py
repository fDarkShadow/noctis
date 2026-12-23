#!/usr/bin/env python3
"""Click n Chat (WordPress plugin) mock — CVE-2026-92997 / CVE-2026-92998.

CNC_MODE vuln|patched. CNC_PREFIX: WordPress directory. CNC_WIDGET=0 hides the widget (no nonce on the front page).
CNC_SLOW=<s> delays every AJAX call by that many seconds. CNC_OTHER=1 serves an unrelated site with a lead-list look-alike.
"""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

from mocklib import serve

VULN = os.environ.get("CNC_MODE", "patched") == "vuln"
PREFIX = os.environ.get("CNC_PREFIX", "")
WIDGET = os.environ.get("CNC_WIDGET", "1") == "1"
SLOW = float(os.environ.get("CNC_SLOW", "0"))
OTHER = os.environ.get("CNC_OTHER", "0") == "1"
NONCE = "3f9a1c0b7d"
VERSION = os.environ.get("CNC_VERSION", "1.1.2" if VULN else "1.1.3")
README = ("=== Click n Chat (Chat Widget Integration) ===\nContributors: flag92\nStable tag: %s\n\n"
          "== Changelog ==\n\n= %s =\n* Maintenance release.\n" % (VERSION, VERSION))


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
        path = self.path.split("?", 1)[0]
        if OTHER:
            return self._send(200, "<html><body>Another site</body></html>") if path == "/" else self._send(404, "Not found")
        if path == PREFIX + "/":
            page = "<html><head></head><body>Demo shop"
            if WIDGET:
                page += ('<script>var click_n_chat_ajax_object  = {"ajax_url":"http:\\/\\/x\\/wp-admin\\/admin-ajax.php",'
                         '"nonce":"%s","plugin_url":"\\/wp-content\\/plugins\\/click-n-chat\\/"};</script>' % NONCE)
            return self._send(200, page + "</body></html>")
        if path == PREFIX + "/wp-content/plugins/click-n-chat/README.txt":
            return self._send(200, README, "text/plain")
        self._send(404, "Not found")

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length", "0") or 0)).decode("utf-8", "replace")
        if SLOW:
            time.sleep(SLOW)
        if self.path.split("?", 1)[0] != PREFIX + "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        f = {k: v[0] for k, v in parse_qs(raw).items()}
        action = f.get("action", "")
        if OTHER:
            return self._send(200, '{"table":"","success":true}', "application/json")
        if action not in ("click_n_chat_update_lead_list_action", "click_n_chat_update_user_status_action"):
            return self._send(400, "0")
        if f.get("security") != NONCE:
            return self._send(200, '{"success":false,"data":"invalid nonce"}', "application/json")
        if not VULN:
            return self._send(403, '{"success":false,"data":"Unauthorized"}', "application/json")
        if action.endswith("lead_list_action"):
            sql = f.get("sort_by", "")
            m = re.fullmatch(r"\(SELECT 1 UNION SELECT SLEEP\((\d+)\)\)", sql)
            if m:
                time.sleep(min(int(m.group(1)), 10))
            return self._send(200, '{"table":"","pagination":""}', "application/json")
        sql = f.get("datacolumn", "")
        m = re.fullmatch(r"id`=`id` WHERE id IN \(SELECT -1 FROM \(SELECT SLEEP\((\d+)\)\)noctis\)#", sql)
        if m:
            time.sleep(min(int(m.group(1)), 10))
        self._send(200, '{"success":true,"data":"Updated"}', "application/json")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
