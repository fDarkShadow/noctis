#!/usr/bin/env python3
"""Mock for Ultimate PHP Board (UPB) 1.8 - 1.9.6 viewforum.php flaws
(CVE-2005-1614 / CVE-2005-1615 / CVE-2005-1616).

UPB stores its data in flat files (textdb.inc.php). viewforum.php builds the
file name of the forum's sorted topic list from the id parameter without any
check, so an unknown id makes textdb.inc.php print
    Warning: fopen(./db/<id>_sorted.dat): failed to open stream: No such file
    or directory in /var/www/html/upb/textdb.inc.php on line 246
(full path disclosure), and the postorder parameter is written back into the
page's sort links without escaping (cross-site scripting). magic_quotes_gpc
adds a backslash before quotes first. Every page ends with
"Powered by UPB Version : <version>".

Modes (UPB_MODE):
  vuln         1.9.6, display_errors on: warnings with the path + raw postorder.
  vuln_quiet   1.9.6, display_errors off: postorder still raw, no warning.
  vuln_blocked 1.9.6 behind a filter that answers 403 on viewforum.php
               (only the version footer is left to go on).
  vuln_strict  1.9.6 whose viewforum.php stops after the warnings on an
               unknown id (sort links only rendered for an existing forum).
  patched_echo 1.9.7 that echoes postorder HTML-encoded (TN: an encoded
               echo is not XSS).
  (login.php, CVE-2005-2004: vuln* modes write ref back raw, patched* encode it)
  patched      1.9.7: id must name an existing forum, postorder is a
               whitelist (DESC/ASC), no warning.
  vuln_add     1.0 (CVE-2002-2276): a direct request to add.php (no forum
               or topic parameters) makes the page print PHP warnings that
               name the script's physical path.
  vuln_add_quiet 1.0 with display_errors off: add.php prints no warning.
  other_app    not UPB: add.php prints a PHP warning naming its path but
               no page carries the UPB footer (gate TN).
UPB_USERS (db/users.dat, CVE-2005-2005 / CVE-2005-2030): open (default for vuln*: the
  file is served), none (default for patched*: 404), blocked (403 on db/*),
  echo (catch-all: every db/ path answers with member-looking records).
UPB_DIR (default /upb): install directory ("" = web root).
"""
import html
import os
import re
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("UPB_MODE", "patched")
BASE = os.environ.get("UPB_DIR", "/upb").rstrip("/")
VERSION = ("1.0" if MODE.startswith("vuln_add") else
           "1.9.6" if MODE.startswith("vuln") else "1.9.7")
VULN_ERRORS = MODE in ("vuln", "vuln_strict")
FORUMS = {"1": "General Discussion", "2": "Support"}
USERS_DAT = ("admin<~>5f4dcc3b5aa765d61d8327deb882cf99<~>3<~>admin@example.test<~>1<~>1<~><~><~><~><~><~><~><~>2005-06-01<~>1\n"
             "alice<~>e10adc3949ba59abbe56e057f20f883e<~>1<~>alice@example.test<~>1<~>1<~><~><~><~><~><~><~><~>2005-06-02<~>2\n")
DOCROOT = "/var/www/html" + BASE

HEAD = ("<html><head><title>UPB Forums</title></head><body>"
        "<table width=\"90%\" align=\"center\" class=\"main\">")
FOOTER = ("</table><br><center><font size=\"1\" face=\"Verdana\">"
          f"Powered by UPB Version : {VERSION} - <a href=\"http://www.myupb.com\">myupb.com</a>"
          "</font></center></body></html>\n")


def warn(fn, msg, line, script="textdb.inc.php"):
    return (f"<br />\n<b>Warning</b>:  {fn}{msg} in <b>{DOCROOT}/{script}</b>"
            f" on line <b>{line}</b><br />\n")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode("latin1", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        qs = urllib.parse.parse_qs(url.query, keep_blank_values=True)
        if MODE == "other_app":
            # Some other PHP application in the same directory: no UPB footer.
            page = "<html><body><h1>Shop</h1>"
            if url.path == BASE + "/add.php":
                page += warn("Undefined variable: cart", "", 12, "add.php")
            self._send(200, page + "</body></html>")
            return
        if url.path in (BASE + "/", BASE + "/index.php"):
            rows = "".join(f"<tr><td><a href=\"viewforum.php?id={k}\">{v}</a></td></tr>"
                           for k, v in FORUMS.items())
            self._send(200, HEAD + rows + FOOTER)
            return
        if url.path == BASE + "/add.php":
            if MODE == "vuln_add":
                body = HEAD + warn("Cannot modify header information - headers already sent", "", 41, "add.php")
                self._send(200, body + "<tr><td>Missing forum.</td></tr>" + FOOTER)
            elif MODE == "vuln_add_quiet":
                self._send(200, HEAD + "<tr><td>Missing forum.</td></tr>" + FOOTER)
            else:
                self._send(200, HEAD + "<tr><td>You must be logged in.</td></tr>" + FOOTER)
            return
        if url.path == BASE + "/login.php":
            # CVE-2005-2004: login.php writes ref back into its hidden field
            ref = qs.get("ref", [""])[0]
            if MODE == "patched" or MODE == "patched_echo":
                ref = html.escape(ref, quote=True)
            elif MODE.startswith("vuln"):
                ref = re.sub(r"(['\"\\])", r"\\\1", ref)  # magic_quotes_gpc
            self._send(200, HEAD + "<tr><td><form action=\"login.php\" method=\"post\">"
                       f"<input type=\"hidden\" name=\"ref\" value=\"{ref}\">"
                       "<input name=\"username\"><input type=\"password\" name=\"password\">"
                       "</form></td></tr>" + FOOTER)
            return
        if url.path.startswith(BASE + "/db/"):
            users = os.environ.get("UPB_USERS", "open" if MODE.startswith("vuln") else "none")
            if users == "echo":  # catch-all server: same record-looking body for any file
                self._send(200, USERS_DAT)
            elif users == "blocked":
                self._send(403, "<html><body><h1>Forbidden</h1></body></html>")
            elif users == "open" and url.path == BASE + "/db/users.dat":
                self._send(200, USERS_DAT, "text/plain")
            else:
                self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        if url.path != BASE + "/viewforum.php":
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        fid = qs.get("id", ["1"])[0]
        order = qs.get("postorder", ["DESC"])[0]
        if MODE == "vuln_blocked":
            self._send(403, "<html><body><h1>Forbidden</h1></body></html>")
            return
        if MODE == "patched_echo":
            esc = html.escape(order, quote=True)
            if fid not in FORUMS:
                self._send(200, HEAD + f"<tr><td>Forum does not exist (order {esc}).</td></tr>" + FOOTER)
                return
            self._send(200, HEAD + f"<tr><td><a href=\"viewforum.php?id={fid}&postorder={esc}\">Topics</a>"
                       "</td></tr>" + FOOTER)
            return
        if MODE == "patched":
            if fid not in FORUMS:
                self._send(200, HEAD + "<tr><td>Forum does not exist.</td></tr>" + FOOTER)
                return
            if order not in ("ASC", "DESC"):
                order = "DESC"
        else:
            order = re.sub(r"(['\"\\])", r"\\\1", order)  # magic_quotes_gpc
        body = HEAD
        if VULN_ERRORS and fid not in FORUMS:
            body += warn(f"fopen(./db/{fid}_sorted.dat)",
                         ": failed to open stream: No such file or directory", 246)
            body += warn("fclose()", ": supplied argument is not a valid stream resource", 248)
            if MODE == "vuln_strict":
                self._send(200, body + "<tr><td>No topics.</td></tr>" + FOOTER)
                return
        name = FORUMS.get(fid, "")
        body += (f"<tr><td><b>{name}</b> - sort: "
                 f"<a href=\"viewforum.php?id={fid}&postorder={order}\">Topics</a></td></tr>"
                 "<tr><td>No topics in this forum.</td></tr>")
        self._send(200, body + FOOTER)

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
