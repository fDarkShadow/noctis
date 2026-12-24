#!/usr/bin/env python3
"""WordPress stand-in for the lot 2020 feeds: plugin readme files, a theme style sheet and the WP Freeio
registration followed by the WordPress login, REST nonce and users/me endpoints."""
import json
import os
import secrets
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("LOT2020_MODE", "patched") == "vuln"
VARIANT = os.environ.get("LOT2020_VARIANT", "")

READMES = {
    "elex-helpdesk-customer-support-ticket-system":
        ("=== ELEX WordPress HelpDesk & Customer Ticketing System ===", "3.3.1", "3.3.2"),
    "easycommerce": ("= EasyCommerce – AI-Powered Ecommerce Plugin =", "1.8.2", "1.8.3"),
    "tablesome": ("=== Tablesome Table - Contact Form DB ===", "1.1.32", "1.1.33"),
}

ACCOUNTS = {}  # email -> {"password", "role"}
SESSIONS = {}  # cookie value -> email


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/plain", headers=()):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in headers:
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _form(self):
        length = int(self.headers.get("Content-Length") or 0)
        return {k: v[0] for k, v in parse_qs(self.rfile.read(length).decode()).items()}

    def _user(self):
        for part in (self.headers.get("Cookie") or "").split(";"):
            name, _, value = part.strip().partition("=")
            if name.startswith("wordpress_logged_in_"):
                return SESSIONS.get(value)
        return None

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if VARIANT == "catchall":
            return self._send(200, "Stable tag: 1.0\nVersion: 1.0\nhello", "text/html")
        other = VARIANT == "other"
        for slug, (title, vuln, fixed) in READMES.items():
            if url.path == f"/wp-content/plugins/{slug}/readme.txt":
                if other:
                    title = "=== Another Plugin ==="
                return self._send(200, f"{title}\nContributors: x\nStable tag: {vuln if VULN else fixed}\n")
        if url.path == "/wp-content/themes/search-and-go/style.css":
            name = "Another Theme" if other else "Search and Go"
            return self._send(200, f"/*\nTheme Name: {name}\nVersion: {'2.7' if VULN else '2.8'}\n*/\n", "text/css")
        if url.path == "/wp-content/plugins/wp-freeio/languages/wp-freeio.pot":
            name = "Another Plugin" if other else "WP Freeio 1.2.0"
            return self._send(200, f'msgid ""\nmsgstr ""\n"Project-Id-Version: {name}\\n"\n')
        if url.path == "/wp-admin/admin-ajax.php" and query.get("action") == ["rest-nonce"]:
            if self._user():
                return self._send(200, "a1b2c3d4e5", "text/html")
            return self._send(400, "0")
        if query.get("rest_route") == ["/wp/v2/users/me"]:
            email = self._user()
            if not email or self.headers.get("X-WP-Nonce") != "a1b2c3d4e5":
                return self._send(401, '{"code":"rest_not_logged_in"}', "application/json")
            body = {"id": 7, "roles": [ACCOUNTS[email]["role"]]}
            return self._send(200, json.dumps(body, separators=(",", ":")), "application/json")
        return self._send(404, "Not found")

    def do_POST(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        form = self._form()
        if VARIANT:
            return self.do_GET()
        if query.get("wpfi-ajax") == ["wp_freeio_ajax_register"]:
            email, password = form.get("email", ""), form.get("password", "")
            if not email or not password or password != form.get("confirmpassword"):
                return self._send(200, '{"status":false,"msg":"Please fill all fields."}', "application/json")
            role = form.get("role", "wp_freeio_candidate")
            # Assumed fixed behaviour: only the plugin's own roles are granted.
            if not VULN and role not in ("wp_freeio_employer", "wp_freeio_freelancer"):
                role = "wp_freeio_freelancer"
            ACCOUNTS[email] = {"password": password, "role": role}
            return self._send(200, '{"status":true,"msg":"You have registered."}', "application/json")
        if url.path == "/wp-login.php":
            account = ACCOUNTS.get(form.get("log", ""))
            if not account or account["password"] != form.get("pwd"):
                return self._send(200, "<div id=\"login_error\">Unknown user</div>", "text/html")
            token = secrets.token_hex(16)
            SESSIONS[token] = form["log"]
            return self._send(302, "", "text/html", [
                ("Set-Cookie", "wordpress_test_cookie=WP%20Cookie%20check; path=/"),
                ("Set-Cookie", f"wordpress_logged_in_abc={token}; path=/; HttpOnly"),
                ("Location", "/wp-admin/"),
            ])
        return self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
