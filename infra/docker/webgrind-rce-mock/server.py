#!/usr/bin/env python3
import base64, json, os, re, time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit
from mocklib import serve

# WEBGRIND_MODE: vuln | patched (argument escaped) | slow (every graph takes 4 s) | other.
MODE = os.environ.get("WEBGRIND_MODE", "patched")
DIR = os.environ.get("WEBGRIND_DIR", "/webgrind")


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
        if url.path != DIR + "/index.php":
            return self._send(404, "Not found")
        if q.get("op") == ["function_graph"]:
            m = re.search(r";sleep (\d);#", q.get("dataFile", [""])[0])
            if MODE == "slow":
                time.sleep(4)
            elif MODE == "vuln" and m:
                time.sleep(int(m.group(1)))
            return self._send(200, "<b>Warning</b>: file_put_contents(): failed to open stream")
        title = "Other app" if MODE == "other" else "webgrind"
        self._send(200, "<html><head>\n\t<title>%s</title></head></html>" % title)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
