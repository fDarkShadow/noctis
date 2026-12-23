#!/usr/bin/env python3
"""DPCalendar events feed (CVE-2026-57831): filter_created_by reaches the SQL query unfiltered.

DPC_MODE:    vuln | patched
DPC_VARIANT: "" | slow (every request is slow) | other (no DPCalendar)
DPC_PREFIX:  Joomla sub-directory, e.g. /joomla
"""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

VULN = os.environ.get("DPC_MODE", "patched") == "vuln"
VARIANT = os.environ.get("DPC_VARIANT", "")
PREFIX = os.environ.get("DPC_PREFIX", "")
EMPTY = '{"success":true,"message":null,"messages":null,"data":{"events":[],"location":null}}'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        code, body = 404, "Not found"
        if VARIANT != "other" and url.path == PREFIX + "/index.php" and query.get("option") == ["com_dpcalendar"] \
                and query.get("view") == ["events"] and query.get("format") == ["raw"]:
            code, body = 200, EMPTY
            sleep = re.search(r"SLEEP\((\d+)\)", query.get("filter_created_by", [""])[0])
            if VARIANT == "slow" and sleep:
                time.sleep(7)
            elif VULN and sleep:
                time.sleep(min(int(sleep.group(1)), 10))
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json" if code == 200 else "text/plain")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
