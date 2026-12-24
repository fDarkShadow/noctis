#!/usr/bin/env python3
"""Masa CMS mock. MASA_MODE: vuln (7.5.2) | patched (7.5.3) | other (a different CMS).
MASA_API: on | hidden (errors without database detail, JSON API of a vulnerable release).
MASA_IDS: eval (content ids evaluate [m]sleep(n)[/m], CVE-2024-32641) | literal. MASA_SLOW: delay in ms added to every reply."""
import json
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("MASA_MODE", "patched")
VERSION = os.environ.get("MASA_VERSION", "7.5.2" if MODE == "vuln" else "7.5.3")


HIDDEN = os.environ.get("MASA_API") == "hidden"
IDS_EVAL = os.environ.get("MASA_IDS") == "eval"
SLOW = int(os.environ.get("MASA_SLOW", "0"))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _json(self, code, data):
        body = json.dumps(data).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json;charset=UTF-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _error(self, message, query=""):
        if HIDDEN:
            message, query = "Unhandled Exception", ""
        self._json(500, {"error": {"message": "Unhandled Exception", "code": "server_error",
                                   "stacktrace": {"message": message, "queryerror": query}}})

    def _api(self, entity, params):
        sort = params.get("sortBy", [""])[0]
        table = params.get("altTable", [""])[0]
        if entity == "" and params.get("entityname", [""])[0] == "content":
            m = re.fullmatch(r"\[m\]sleep\((\d{1,5})\)\[/m\]", params.get("ids", [""])[0])
            if IDS_EVAL and m:
                time.sleep(min(int(m.group(1)), 15000) / 1000)
            self._json(200, {"data": {"entityname": "content", "items": []}, "method": "findQuery", "apiversion": "v1"})
        elif entity == "category" and " " in sort:
            if MODE != "vuln":
                self._error("Invalid sort by field: '%s'" % sort)
            else:
                self._error("You have an error in your SQL syntax; check the manual that corresponds to your MariaDB "
                            "server version for the right syntax to use near '%s asc' at line 37" % sort.split(" ", 1)[1],
                            "select * from tcontentcategories order by %s asc" % sort)
        elif entity == "content" and table and MODE == "vuln":
            self._error("Table 'muradb.%s' doesn't exist" % table, "SELECT tcontent.* FROM %s tcontent" % table)
        else:
            self._json(200, {"data": {"entityname": entity, "items": []}, "method": "findQuery", "apiversion": "v1"})

    def do_GET(self):
        time.sleep(SLOW / 1000)
        url = urlsplit(self.path)
        prefix = "/index.cfm/_api/json/v1/default/"
        if MODE != "other" and url.path.startswith(prefix):
            self._api(url.path[len(prefix):], parse_qs(url.query))
            return
        body = b"<html><head><title>Home</title></head><body>Welcome</body></html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html;charset=UTF-8")
        self.send_header("Content-Length", str(len(body)))
        generator = "WordPress 7.5.2" if MODE == "other" else f"Masa CMS {VERSION}"
        self.send_header("Generator", generator)
        self.end_headers()
        self.wfile.write(body)


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
