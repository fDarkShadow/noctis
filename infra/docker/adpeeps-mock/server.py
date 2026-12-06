#!/usr/bin/env python3
# Mock for AdPeeps 8.5d1 (Impact Software, PHP + MySQL banner / text ad
# rotator, commercial, no source published) — CVE-2009-4943 (view_adrates
# uid error message disclosing the install path) and CVE-2009-4939 (uid
# reflected unescaped, cross-site scripting).
#
# Modelled on the public advisory (InterN0T, Bugtraq 2009-05-27, EDB-8818):
#   * index.php is the "Advertisement Management Control Panel", with an
#     "Ad Peeps" link;
#   * index.php?loc=view_adrates&uid=<unknown> calls mysql_result() on an
#     empty result and PHP prints its warning, which names the script path:
#       <b>Warning</b>:  mysql_result() [<a href='function.mysql-result'>...]:
#       Unable to jump to row 0 on MySQL result index 5 in
#       <b>/var/www/html/adpeeps/index.php</b> on line <b>1288</b><br />
#   * uid is printed unescaped in a quoted attribute (hidden form field) on
#     the default page, loc=adminlogin, loc=login_lookup and loc=view_adrates;
#     with magic_quotes_gpc the quote is backslash-escaped (\"), which does
#     not stop the breakout in HTML.
#
# ADPEEPS_MODE
#   vuln       : both flaws, magic_quotes_gpc off, display_errors on.
#   patched    : hardened copy — uid cast to an integer and escaped, no
#                warning printed for an unknown account.
#   noerrors   : vulnerable code, display_errors off — XSS still there, the
#                path is not disclosed (CVE-2009-4943 clean).
#   magicquotes: vulnerable code with magic_quotes_gpc on.
#   nopath     : the warning is printed without its " in <file> on line" part
#                (a customised error handler) — CVE-2009-4943 clean.
#   reflector  : not AdPeeps — a page with the same title that prints every
#                parameter unescaped and the mysql warning on any request.
# ADPEEPS_DIR  install folder, default "/adpeeps" ("" = web root).
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, urlsplit

from mocklib import serve

MODE = os.environ.get("ADPEEPS_MODE", "patched")
DIR = os.environ.get("ADPEEPS_DIR", "/adpeeps")
SCRIPT = "/var/www/html" + DIR + "/index.php"
ACCOUNTS = {"100000": "Demo Advertiser"}

HEAD = ("<html>\n<head>\n<title>Advertisement Management Control Panel</title>\n"
        "<link rel=\"stylesheet\" href=\"style.css\" type=\"text/css\">\n</head>\n<body>\n"
        "<table width=\"100%\"><tr><td><h2>Advertisement Management Control Panel</h2></td></tr></table>\n")
FOOT = ("<p align=\"center\"><font size=\"1\">Powered by <a href=\"http://www.adpeeps.com\" "
        "target=\"_blank\">Ad Peeps</a> 8.5d1</font></p>\n</body>\n</html>\n")


def warning():
    msg = ("<br />\n<b>Warning</b>:  mysql_result() [<a href='function.mysql-result'>"
           "function.mysql-result</a>]: Unable to jump to row 0 on MySQL result index 5")
    if MODE == "nopath":
        return msg + "<br />\n"
    return msg + " in <b>%s</b> on line <b>1288</b><br />\n" % SCRIPT


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html"):
        if isinstance(body, str):
            body = body.encode("latin-1", "replace")
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        if url.path not in (DIR + "/index.php", DIR + "/"):
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        q = dict(parse_qsl(url.query, keep_blank_values=True))
        if MODE == "reflector":
            body = HEAD + warning() + "".join("<input type=\"hidden\" name=\"%s\" value=\"%s\">\n" % (k, v)
                                              for k, v in q.items()) + FOOT
            self._send(200, body)
            return
        loc = q.get("loc", "")
        uid = q.get("uid", "")
        if MODE == "magicquotes":
            uid = uid.replace("\\", "\\\\").replace("'", "\\'").replace('"', '\\"')
        if MODE == "patched":
            uid = re.sub(r"[^0-9]", "", uid)
            shown = html.escape(uid)
        else:
            shown = uid

        out = [HEAD]
        if loc == "view_adrates":
            if uid not in ACCOUNTS:
                if MODE in ("vuln", "magicquotes", "nopath"):
                    out.append(warning())
                if MODE == "patched":
                    out.append("<p>Unknown account.</p>\n")
                else:
                    out.append("<p>Ad rates for </p>\n")
            else:
                out.append("<p>Ad rates for %s</p>\n" % ACCOUNTS[uid])
            out.append("<form action=\"index.php\" method=\"post\"><input type=\"hidden\" name=\"uid\" "
                       "value=\"%s\"><input type=\"hidden\" name=\"loc\" value=\"view_adrates\"></form>\n" % shown)
        elif loc in ("adminlogin", "login_lookup", ""):
            title = {"adminlogin": "Administrator Login", "login_lookup": "Advertiser Login",
                     "": "Advertiser Login"}[loc]
            out.append("<h3>%s</h3>\n<form action=\"index.php\" method=\"post\">\n"
                       "<input type=\"hidden\" name=\"loc\" value=\"%s\">\n"
                       "<input type=\"hidden\" name=\"uid\" value=\"%s\">\n"
                       "Login: <input type=\"text\" name=\"accname\"><br>\n"
                       "Password: <input type=\"password\" name=\"loginpass\"><br>\n"
                       "<input type=\"submit\" value=\"Login\"></form>\n"
                       % (title, loc or "login_lookup", shown))
        else:
            out.append("<p>Invalid request.</p>\n")
        out.append(FOOT)
        self._send(200, "".join(out))

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
