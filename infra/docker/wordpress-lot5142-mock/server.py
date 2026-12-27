#!/usr/bin/env python3
"""Mock of five WordPress plugins (CVE-2024-13881/-13884/-13885/-13891/-14015).

PRODUCT selects the installed plugin; "other" is a site without them and "echo" reflects
every query string without being any of them.
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

from mocklib import serve  # provided by noctis/py-mock-base

VULN = os.environ.get("LOT5142_MODE", "patched") == "vuln"
PRODUCT = os.environ.get("PRODUCT", "other")

# (product, readme path, header lines, affected version, fixed version)
READMES = {
    "linkmyposts": ("linkmyposts/readme.txt", "=== Plugin Name ===\nContributors: gunnettmd\n", "1.0", "1.1"),
    "ecustomers": ("wp-e-customers/readme.txt",
                   "=== Plugin Name ===\nContributors: WebTechGlobal\n\nWP e-Customers Beta by WebTechGlobal\n",
                   "0.0.1", "0.0.2"),
    "studiocart": ("studiocart/README.txt",
                   "=== Studiocart - an eCommerce plugin for digital product ===\nContributors: ncstudio\n",
                   "2.9.0", "2.9.1"),
}


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        if PRODUCT == "echo":
            return self._send(200, "<p>You asked for " + unquote(url.query) + "</p>")
        if PRODUCT == "ecustomers" and url.path == "/wp-admin/admin-post.php" and "wpecustomersdebug" in query:
            value = query["wpecustomersdebug"][0]
            if not VULN:
                value = html.escape(value)
            return self._send(200, '<h1>$_GET</h1><pre>array(2) {\n  ["page"]=>\n  string(12) "wpecustomers"\n'
                              + '  ["wpecustomersdebug"]=>\n  string(' + str(len(value)) + ') "' + value + '"\n}\n</pre>')
        # "ecustomers-readme": the plugin files are there but it is not active (no dump).
        readme = READMES.get("ecustomers" if PRODUCT == "ecustomers-readme" else PRODUCT)
        if readme and url.path == "/wp-content/plugins/" + readme[0]:
            version = readme[2] if VULN else readme[3]
            return self._send(200, readme[1] + "Stable tag: " + version + "\n", "text/plain")
        if PRODUCT == "limitbio" and url.path == "/wp-content/plugins/limit-bio/bio.php":
            char = query.get("char", [""])[0]
            if not VULN:
                char = html.escape(char)
            return self._send(200, char + '\njQuery(document).ready(function() {\n\tvar character_count = "' + char
                              + '";\n\tjQuery("#description").charCount({\n\t\tallowed: character_count\n\t});\n});\n')
        if PRODUCT == "schedule" and url.path == "/wp-content/plugins/schedule/read_note.php":
            note = query.get("id", [""])[0]
            if VULN:
                # WordPress magic quotes, then esc_sql: the quote ends up behind three backslashes.
                note = note.replace('"', '\\\\\\"')
            else:
                note = html.escape(note)
            return self._send(200, '<body>\n<h1></h1><a href="delete_note.php?id=' + note
                              + '">DELETE</a><span><strong>Schedule</strong> Wordpress Plugin. Simple. Powerful.</span></body>')
        return self._send(404, "<html>Not found</html>")


if __name__ == "__main__":
    serve(Handler, HTTPServer)  # HTTP:80 + HTTPS:443 (cert from the base image)
