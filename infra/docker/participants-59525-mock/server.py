#!/usr/bin/env python3
""""""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
import json
import re

from mocklib import serve

MODE = os.environ.get("PDB_MODE", "patched")


def readme(title, version):
    return ("=== " + title + " ===\nContributors: noctis\nStable tag: " + version
            + "\n\n== Changelog ==\n\n= " + version + " =\n* Update\n")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _list(self, value):
        rows = MODE == "vuln" and re.search(r'\*"\) OR (\d+)=(\d+) LIMIT 1-- -$', value)
        if rows and rows.group(1) == rows.group(2):
            body = '<tr><td class="first_name-field">Ann</td></tr>'
        else:
            body = "<tr><td>No Records Found</td></tr>"
        return ('<html><body><div class="pdb-searchform"><select name="search_field">'
                '<option value="none">(select)</option><option value="first_name">First Name</option>'
                '</select></div><table><tbody>' + body + "</tbody></table></body></html>")

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if url.path == "/wp-content/plugins/participants-database/readme.txt":
            if MODE == "other":
                self._send(200, readme("Members List", "1.0"), "text/plain")
            else:
                self._send(200, readme("Participants Database", "2.7.8.4" if MODE == "patched" else "2.7.8.3"),
                           "text/plain")
        elif query.get("rest_route") == ["/wp/v2/pages"]:
            pages = []
            if MODE not in ("nolist", "other"):
                form = self._list("").replace("<html><body>", "").replace("</body></html>", "")
                link = "http://" + self.headers.get("Host", "localhost") + "/people/"
                pages.append({"link": link, "content": {"rendered": form}})
            self._send(200, json.dumps(pages, separators=(",", ":")).replace("/", "\\/"), "application/json")
        elif url.path == "/people/" and MODE not in ("nolist", "other"):
            value = query.get("value", [""])[0]
            self._send(200, self._list("" if MODE == "empty" else value))
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
