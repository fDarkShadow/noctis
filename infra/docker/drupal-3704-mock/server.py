#!/usr/bin/env python3
"""Drupal 7 "Drupalgeddon" (CVE-2014-3704, SA-CORE-2014-005) mock.

Drupal < 7.32 builds the IN (...) placeholder list of an array argument from the
array KEYS (DatabaseConnection::expandArguments), so a login form posted with
`name[<sql>]=x` splices <sql> into the query. 7.32 switched to array_values().

Modes (DRUPAL3704_MODE):
  vuln        7.31, errors displayed: a runtime SQL error is shown as a
              PDOException message on the 500 maintenance page.
  vuln_blind  7.31, error display off (production): the 500 maintenance page
              only says "The website encountered an unexpected error".
  patched     7.32: expandArguments() iterates array_values(), so the keys never
              reach SQL. `name` is still an array, though: the query becomes
              `name = :name_0, :name_1`, a plain MySQL 1064 syntax error, so
              7.32 answers the 500 "unexpected error" page to BOTH probes
              (errors displayed, but no injected expression ever runs).

DRUPAL3704_NOBLOCK=1 simulates a site whose theme has no login block: a POSTed
form_id=user_login_block is ignored (Drupal only processes forms it builds on
the page), so only POST /?q=user/login with form_id=user_login reaches the
validator.

Drupal HTML-escapes the exception message (check_plain), so quotes come out as
&#039; exactly like on a real site.

The MySQL side is simulated just enough for the feed: updatexml() with a
non-XPath string raises error 1105 whose text is the (32 char max) offending
string, and md5(<int>) is really computed.
"""
import hashlib
import html
import os
import re
import urllib.parse
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("DRUPAL3704_MODE", "patched")
VULN = MODE in ("vuln", "vuln_blind")
SHOW_ERRORS = MODE in ("vuln", "patched")
NO_BLOCK = os.environ.get("DRUPAL3704_NOBLOCK", "") == "1"

UPDATEXML_RE = re.compile(
    r"updatexml\(\s*0x23\s*,\s*concat\(\s*0x7e\s*,\s*md5\((\d+)\)\s*\)\s*,\s*1\s*\)", re.I
)

PAGE = """<!DOCTYPE html>
<html lang="en"><head>
<meta name="Generator" content="Drupal 7 (http://drupal.org)" />
<title>{title} | Drupal</title></head>
<body class="html not-front not-logged-in">
<div id="page">{content}</div></body></html>
"""

MB_WARNING = (
    '<div class="messages error"><h2 class="element-invisible">Error message</h2>'
    "<ul><li><em class=\"placeholder\">Warning</em>: mb_strlen() expects parameter 1 "
    "to be string, array given in <em class=\"placeholder\">drupal_strlen()</em> "
    "(line <em class=\"placeholder\">478</em> of <em class=\"placeholder\">"
    "/var/www/html/includes/unicode.inc</em>).</li>"
    "<li>Sorry, unrecognized username or password. "
    '<a href="/?q=user/password">Have you forgotten your password?</a></li></ul></div>'
)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", reason=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code, reason)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Generator", "Drupal 7 (http://drupal.org)")
        self.end_headers()
        self.wfile.write(body)

    def _login_failed(self):
        self._send(200, PAGE.format(title="Welcome", content=MB_WARNING))

    def _fatal(self, pdo_message, query):
        content = ""
        if SHOW_ERRORS:
            content += (
                '<div class="messages error"><h2 class="element-invisible">Error message</h2>'
                "PDOException: " + html.escape(pdo_message + ": " + query).replace("&#x27;", "&#039;") +
                "; Array ( ) in user_login_authenticate_validate() (line 2149 of "
                "/var/www/html/modules/user/user.module).</div>"
            )
        content += "The website encountered an unexpected error. Please try again later."
        self._send(500, PAGE.format(title="Error", content=content),
                   reason="Service unavailable (with message)")

    def do_GET(self):
        self._send(200, PAGE.format(title="Welcome", content="<h1>Welcome to Drupal</h1>"))

    def do_POST(self):
        length = int(self.headers.get("Content-Length", 0) or 0)
        raw = self.rfile.read(length).decode("latin-1") if length > 0 else ""
        fields = urllib.parse.parse_qsl(raw, keep_blank_values=True)
        form = dict(fields)
        route = urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query).get("q", [""])[0]
        built = {"user_login"} if route == "user/login" else set()
        if not NO_BLOCK:
            built.add("user_login_block")
        if form.get("form_id") not in built:
            self._send(200, PAGE.format(title="Welcome", content="<h1>Welcome to Drupal</h1>"))
            return
        keys = [k[len("name["):-1] for k, _ in fields if k.startswith("name[") and k.endswith("]")]
        injected = [k for k in keys if not k.isdigit()]
        if not VULN:
            if len(keys) > 1:
                placeholders = ", ".join(":name_%d" % i for i in range(len(keys)))
                self._fatal("SQLSTATE[42000]: Syntax error or access violation: 1064 You have "
                            "an error in your SQL syntax", "SELECT * FROM {users} WHERE name = "
                            + placeholders + " AND status = 1")
            else:
                self._login_failed()
            return
        if not injected:
            self._login_failed()
            return
        # 7.31: every array key becomes part of the placeholder list.
        placeholders = ", ".join(":name_" + k for k in keys)
        query = ("SELECT * FROM {users} WHERE name = " + placeholders + " AND status = 1")
        for key in injected:
            m = UPDATEXML_RE.search(key)
            if m:
                digest = hashlib.md5(m.group(1).encode()).hexdigest()
                xpath = ("~" + digest)[:32]
                self._fatal("SQLSTATE[HY000]: General error: 1105 XPATH syntax error: '"
                            + xpath + "'", query)
                return
            if not re.fullmatch(r"0 or \d+#", key):
                self._fatal("SQLSTATE[42000]: Syntax error or access violation: 1064 You have "
                            "an error in your SQL syntax", query)
                return
        # Syntactically valid injection with no runtime error: login simply fails.
        self._login_failed()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
