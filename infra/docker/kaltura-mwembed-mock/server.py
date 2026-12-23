#!/usr/bin/env python3
"""Kaltura mwEmbedLoader.php mock (CVE-2026-19912).

KALTURA_MWEMBED_MODE
  vuln     honours ServiceUrl: calls <ServiceUrl>/api_v3/index.php and reports that the
           reply could not be unserialized
  patched  ignores ServiceUrl (its own API says the uiconf does not exist)
  broken   patched, but its own API returns garbage with or without ServiceUrl
"""
import json
import os
import ssl
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("KALTURA_MWEMBED_MODE", "patched")
LOADER = "/html5/html5lib/v2.75/mwEmbedLoader.php"
ERR = "Error getting sources from server. Please try again.\n"


def fetch(service_url):
    url = service_url + "/api_v3/index.php?service=uiconf&action=get"
    ctx = ssl._create_unverified_context()
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=ctx))
    try:
        return opener.open(url, timeout=5).read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.read().decode("utf-8", "replace")
    except Exception:
        return None


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/javascript"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        parts = urlsplit(self.path)
        if parts.path != LOADER:
            self._send(404, "Not Found", "text/plain")
            return
        q = parse_qs(parts.query)
        error = None
        if MODE == "broken":
            error = ERR + "failed to unserialize server result\n<html>"
        elif "ServiceUrl" in q and MODE == "vuln":
            reply = fetch(q["ServiceUrl"][0])
            if reply is None:
                error = ERR + "curl error: connection failed"
            else:
                error = ERR + "failed to unserialize server result\n" + reply[:200]
        elif "uiconf_id" in q:
            error = ERR + "Invalid id"
        out = ""
        if error:
            out = "if( console ){ console.log('" + json.dumps(error) + "'); }"
        out += ("/**\n* Kaltura HTML5 Library v2.75\n*/\n"
                "window['MWEMBED_VERSION'] = '2.75';\nkWidget.setup();\n")
        self._send(200, out)


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
