#!/usr/bin/env python3
# WordPress mock for Realty Workstation, PegaPoll, User Toolkit, DS.DownloadList and Matix Popup Builder.
# Replies follow what the official plugin packages return on a real WordPress.
import base64
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

VULN = os.environ.get("LOT4143_MODE", "patched") == "vuln"
# "" (the plugin), "catchall" (reflects every request) or "cookieblind" (same notice with or without cookie) or "nonotice" (no switch notice), "full" (five agents already: no fields in the New Agent form)
EXTRA = os.environ.get("MOCK_MODE", "")
SITE = "http://wp.example.test"
NOTICE = ('<div id="switch_back_user"><p>You are logged in as . <a href="' + SITE +
          '/wp-login.php?action=restore_user&amp;user_id=1&amp;user_from=0&amp;_wpnonce=0123456789">'
          'Switch back to admin</a>.</p></div>')


def stable_value(data):
    """What PHP serialize(unserialize(x)) does to the probe: a repeated property is stored once."""
    return data.replace('O:8:"stdClass":2:{s:1:"n";i:1;s:1:"n";i:2;}', 'O:8:"stdClass":1:{s:1:"n";i:2;}')


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _form(self):
        n = int(self.headers.get("Content-Length") or 0)
        return {k: v[0] for k, v in parse_qs(self.rfile.read(n).decode(), keep_blank_values=True).items()}

    def _handle(self, form):
        u = urlsplit(self.path)
        q = {k: v[0] for k, v in parse_qs(u.query, keep_blank_values=True).items()}
        q.update(form)
        if EXTRA == "catchall":
            return self._send(200, "%s %s %s" % (self.path, q, self.headers.get("Cookie", "")))
        if u.path == "/wp-content/plugins/user-toolkit/README.txt":
            return self._send(200, "=== User Toolkit ===\nStable tag: %s\n" % ("1.2.3" if VULN else "1.2.4"), "text/plain")
        if u.path == "/wp-admin/admin-ajax.php":
            return self._ajax(q)
        if u.path == "/" and q.get("rest_route") == "/":
            return self._send(200, '{"name":"lab","url":"http:\\/\\/wp.example.test"}', "application/json")
        if u.path == "/" and q.get("rest_route") == "/wp/v2/users":
            return self._send(200, '[{"slug":"editor"}]', "application/json")
        if u.path == "/":
            forged = "wp_usrtk_user_switched_" in self.headers.get("Cookie", "") and "=admin|" in self.headers.get("Cookie", "")
            if EXTRA == "cookieblind" or (VULN and forged and EXTRA != "nonotice"):
                return self._send(200, "<html><body>Home" + NOTICE + "</body></html>")
            return self._send(200, "<html><body>Home</body></html>")
        return self._send(404, "Not found")

    def _ajax(self, q):
        action = q.get("action", "")
        if action == "workstation_ajax" and VULN:
            if q.get("param") == "add_users":
                field = ('<div class="alert alert-danger">Please upgrade your plugin to PRO version to add more users. </div>'
                         if EXTRA == "full" else '<input type="text" name="first_name">')
                return self._send(200, '<form id="add_Questions" action="#" method="post">' + field + '</form>')
            return self._send(200, '{"msg":"Something was wrong"}')
        if action == "get_all_options":
            # The read-only listing stays anonymous on the patched mock: only the update must refuse.
            return self._send(200, '{"success":true,"data":{"showComments":"","showUpDownVote":"","showVoteNumber":""}}')
        if action == "hit-bottom":
            if VULN:
                return self._send(200, '{"success":false,"message":"Missing required information."}')
            return self._send(403, "-1")
        if action == "medma_mtx_get_analytics" and VULN:
            return self._send(200, "<br />\n<b>Warning</b>: Cannot modify header information<br />\n"
                              '{"total_sales":[0],"items_sold":[0],"total_revenue":[0],"days":["Today"],'
                              '"text":"Today\'s Woo-commerce Analytics"}')
        if action == "insert_content_value" and VULN:
            return self._send(200, "")
        if action == "dsdl":
            atts = base64.b64decode(q.get("atts", "")).decode()
            if VULN:
                atts = stable_value(atts)
            out = base64.b64encode(atts.encode()).decode()
            return self._send(500 if VULN else 200,
                              '<div class="dsdownloadlist"><div class="head"><a href="#" data-atts="%s">x</a>' % out)
        return self._send(400, "0")

    def do_GET(self):
        self._handle({})

    def do_POST(self):
        self._handle(self._form())


if __name__ == "__main__":
    serve(Handler, HTTPServer)
