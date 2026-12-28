#!/usr/bin/env python3
"""WordPress plugin mock: one public readme and the ABA PayWay pushback route.

WPM_PATH/WPM_BODY  public text file and its content, served under WPM_PREFIX
WPM_ABA            "vuln": the response parameter is echoed as sent (release 2.1.4);
                   "patched": tags are stripped (fixed release); unset: the route shows the home page
"""
import json
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

PATH = os.environ.get("WPM_PATH", "")
BODY = os.environ.get("WPM_BODY", "").replace("\\n", "\n")
PREFIX = os.environ.get("WPM_PREFIX", "")
ABA = os.environ.get("WPM_ABA", "")
HOME = "<!DOCTYPE html><html><body>Home</body></html>"


def pushback(query):
    data = {"pw_version": "2.1.4" if ABA == "vuln" else "2.1.8"}
    if "response" in query:
        try:
            response = json.loads(query["response"][0])
        except ValueError:
            response = None
        if ABA == "patched" and isinstance(response, dict):
            response = {k: re.sub(r"<[^>]*>", "", v) if isinstance(v, str) else "" for k, v in response.items()}
        data["request"] = response
    # PHP's json_encode escapes the slash but not the angle brackets
    return json.dumps(data, separators=(",", ":")).replace("/", "\\/")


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
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if PATH and url.path == PREFIX + PATH:
            self._send(200, BODY, "text/plain; charset=UTF-8")
        elif url.path == PREFIX + "/" and ABA and "aba_payway_pushback" in query:
            self._send(200, pushback(query))
        elif url.path == PREFIX + "/":
            self._send(200, HOME)
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
