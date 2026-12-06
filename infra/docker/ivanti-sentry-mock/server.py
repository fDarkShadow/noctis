#!/usr/bin/env python3
import json, os, re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote_plus
from mocklib import serve

MODE = os.environ.get("IVANTI_SENTRY_MODE", "patched")
VULN_MODE = MODE == "vuln"
# echo: honeypot / debug page that answers 200 and quotes the raw request back —
# must never be reported (#2359).
ECHO_MODE = MODE == "echo"

MICS_ENDPOINT = "/mics/api/v2/sentry/mics-config/handleMessage"

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/plain"):
        if isinstance(body, str): body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_body(self):
        length = int(self.headers.get("Content-Length", 0))
        return self.rfile.read(length).decode("utf-8", errors="replace") if length > 0 else ""

    def do_GET(self):
        if ECHO_MODE:
            self._send(200, f"<html><body><pre>{self.requestline}</pre></body></html>", "text/html")
            return
        self._send(200, b"<html><title>Ivanti Sentry</title></html>", "text/html")

    def do_POST(self):
        if ECHO_MODE:
            body = self._read_body()
            raw = f"{self.requestline}\r\n{self.headers}\r\n{body}"
            self._send(200, "<html><body><pre>" + raw + "</pre>\n"
                       + unquote_plus(raw) + "</body></html>", "text/html")
            return

        if self.path != MICS_ENDPOINT:
            self._send(404, b"Not found", "text/plain")
            return

        if not VULN_MODE:
            self._send(403, b"Forbidden", "text/plain")
            return

        body = self._read_body()
        message = parse_qs(body).get("message", [""])[0]

        # Reply shape of a vulnerable Sentry: JSON whose "data" holds the command
        # output in <result><success>…</success></result>.
        output = ""
        m = re.search(r"<reqandres>(.*?)</reqandres>", message)
        if "commandexec" in message and m:
            argv = m.group(1).split()
            # Simulate `expr A + B` (the only command the feed sends).
            if len(argv) == 4 and argv[0] == "expr" and argv[2] == "+" \
                    and argv[1].isdigit() and argv[3].isdigit():
                output = f"{int(argv[1]) + int(argv[3])}\n"
        reply = {"message": "Message handled successfully",
                 "data": f"<result><success>{output}</success></result>"}
        self._send(200, json.dumps(reply), "application/json")

    def do_PUT(self): self.do_POST()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
