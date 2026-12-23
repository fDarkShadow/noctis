#!/usr/bin/env python3
"""ARMember Premium member directory (CVE-2026-5073). patched: 7.3.2, sort parameter ignored."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("ARMEMBER_SQLI_MODE", "patched")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    FORM = ('<div class=\\"arm_template_wrapper\\"><input type=\\"hidden\\" name=\\"arm_wp_nonce\\" value=\\"0123456789\\"\\/>\\n'
            '<input type=\\"hidden\\" class=\\"arm_temp_field_id\\" name=\\"id\\" value=\\"1\\">\\n\\t\\t'
            '<input type=\\"hidden\\" class=\\"arm_temp_field_type\\" name=\\"type\\" value=\\"directory\\">')

    def do_GET(self):
        # nodir: vulnerable version without a public member directory. lite: the free plugin only.
        if self.path == "/wp-content/plugins/armember/readme.txt" and MODE not in ("lite", "assets", "coreassets"):
            version = "7.3.2" if MODE == "patched" else "7.3.1"
            self._send(200, "=== ARMember - Membership Plugin ===\nStable tag: %s\n" % version, "text/plain")
        elif self.path == "/" and MODE in ("assets", "coreassets"):
            version = "7.3.1" if MODE == "assets" else "7.0.2"
            self._send(200, '<meta name="generator" content="WordPress 7.0.2" />'
                       '<link href="/wp-content/plugins/armember/css/arm_front.css?ver=%s">' % version)
        elif self.path.startswith("/?rest_route=/wp/v2/pages"):
            content = "" if MODE in ("nodir", "assets", "coreassets") else self.FORM
            self._send(200, '[{"content":{"rendered":"%s"}}]' % content, "application/json")
        else:
            self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        if self.path != "/wp-admin/admin-ajax.php" or "action=arm_directory_paging_action" not in body:
            self._send(404, "Not found")
        elif "arm_wp_nonce=0123456789" not in body:
            self._send(200, '{"type":"error","message":"nonce"}')
        elif MODE in ("vuln", "lite") and "IF(7%3D8" in body:
            self._send(200, '<div class="arm_directory_paging_container arm_directory_empty_list">No Users Found.</div>')
        else:
            self._send(200, '<div class="arm_user_block">member</div>')


if __name__ == "__main__":
    serve(Handler, HTTPServer)
