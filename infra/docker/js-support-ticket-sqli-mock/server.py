#!/usr/bin/env python3
import base64, json, os, re, time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit
from mocklib import serve

# JSHD_MODE: vuln | patched | noinject (vulnerable readme, cookie ignored) | slow (every
# ticket view takes 4 s) | other (another product). JSHD_DIR: install sub-directory.
MODE = os.environ.get("JSHD_MODE", "patched")
DIR = os.environ.get("JSHD_DIR", "")
README = "=== JS Help Desk - Best Help Desk & Support Plugin ===\nStable tag: %s\n"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD": self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        q = parse_qs(url.query)
        if not url.path.startswith(DIR + "/"):
            return self._send(404, "Not found")
        path = url.path[len(DIR):]
        if path == "/wp-content/plugins/js-support-ticket/readme.txt":
            if MODE == "other":
                return self._send(200, "=== Another Plugin ===\nStable tag: 1.0.0\n", "text/plain")
            return self._send(200, README % ("2.8.3" if MODE == "patched" else "2.8.2"), "text/plain")
        if q.get("rest_route") == ["/wp/v2/pages"]:
            return self._send(200, '[{"id":4,"slug":"js-support-ticket-controlpanel"}]', "application/json")
        if q.get("page_id") == ["4"] and q.get("jstlay") == ["ticketdetail"]:
            m = re.search(r"js-support-ticket-token-tkstatus=([^;]+)", self.headers.get("Cookie", ""))
            if MODE == "slow":
                time.sleep(4)
            elif MODE == "vuln" and m:
                try:
                    data = json.loads(base64.b64decode(unquote(m.group(1))))
                    s = re.search(r"SLEEP\((\d)\)", data.get("emailaddress", "")) if data.get("emailaddress", "").startswith("'") else None
                except ValueError:
                    s = None
                if s:
                    time.sleep(int(s.group(1)))
            return self._send(200, "<div class=\"js-ticket-error-message-wrapper\">No record found</div>")
        self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
