#!/usr/bin/env python3
"""Pixie CMS mock — CVE-2009-1066 (Referer SQL injection) and CVE-2009-1067 (x XSS).

Modelled on Pixie 1.01 (github.com/thiur/pixie-cms, tag pixie_v1.01) and the fix
in commit bce6f8f (released as 1.02):

* index.php calls referral() (admin/lib/lib_logs.php) on every page view. It
  stores the Referer header unescaped:
      insert into pixie_log set user_id = 'Visitor', user_ip = '<ip>',
        log_time = now(), log_type = 'referral', log_icon = 'referral',
        log_message = '<Referer>'
  The fix runs sterilise($referral, true), which ends in mysql_real_escape_string().
  error_reporting(0) and a silent safe_query(): a failed query shows nothing.
* index.php prints the page variables in the <body> class attribute:
      <body id="pixie" class="pixie y2009 m3 d20 h18 s_blog m_permalink x_<x> ">
  1.01 takes $x raw from extract($_REQUEST); 1.02 strips it to [A-Za-z0-9-].

The mock does not run SQL: in vuln mode a Referer that closes the quoted string
and carries SLEEP(n) inside a derived table followed by a two-row subquery
(the shape that sleeps once, then makes the INSERT fail) delays the reply by n s.

PIXIE_MODE:
  vuln         Pixie 1.01: Referer injectable, x reflected raw.
  magicquotes  Pixie 1.01 under PHP magic_quotes_gpc: x's quote comes back as \\".
  patched      Pixie 1.02+: Referer escaped, x reduced to letters/digits/dashes.
  static       a Pixie page that always prints the bare well-known payload
               "><script>alert(document.cookie)</script> and is not injectable.
  tarpit       patched Pixie behind a filter that delays EVERY request carrying
               a quote in its Referer by 5 s (same delay whatever SLEEP asks).
  other        not Pixie (no "Pixie Powered", no bb2_screener_ cookie), same
               raw reflection and injectable Referer — must not be reported.
PIXIE_DIR: install directory (default /cms; "" = web root).
PIXIE_STATUS: HTTP status of the Pixie page (default 200). 404 models Pixie's own
  "not found" page (clean URLs on, blank install, blog page removed): index.php sends
  it after referral() ran and with the same template and body class.
"""
import os
import re
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("PIXIE_MODE", "patched")
DIR = os.environ.get("PIXIE_DIR", "/cms").rstrip("/")
STATUS = int(os.environ.get("PIXIE_STATUS", "200"))

SLEEP_SHAPE = re.compile(
    r"'=CONCAT\(\(SELECT 1 FROM \(SELECT SLEEP\((\d+)\)\)noctis\),"
    r"\(SELECT 1 UNION SELECT 2\)\) OR 'a'='$"
)

PAGE = """<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Strict//EN"
        "http://www.w3.org/TR/xhtml1/DTD/xhtml1-strict.dtd">
<html xmlns="http://www.w3.org/1999/xhtml" lang="en">
<head>
	<!-- {powered}
	Licence: GNU General Public License v3
	Copyright (C) 2009, Scott Evans
	-->
	<title>My Site - Blog</title>
	<meta http-equiv="content-type" content="text/html; charset=utf-8" />
	<meta name="generator" content="{generator}" />
</head>
<body id="pixie" class="{bodyclass}">
	<div id="wrap"><div id="pixie_body"><h1>Blog</h1>
	<div class="post"><h2>My first post</h2><p>Welcome.</p></div>
	</div></div>
</body>
</html>
"""


def slug(v):
    v = v.replace("-", "BREAK")
    v = re.sub(r"[^a-zA-Z0-9]", "", v)
    return v.replace("BREAK", "-")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=utf-8", cookie=True):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        if cookie and MODE != "other":
            self.send_header("Set-Cookie", "bb2_screener_=1733400000+127.0.0.1; path=/")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _referral(self):
        ref = self.headers.get("Referer")
        if not ref:
            return
        if MODE == "tarpit":
            if "'" in ref:
                time.sleep(5)
            return
        if MODE not in ("vuln", "magicquotes", "other"):
            return  # escaped: stored as a plain string
        m = SLEEP_SHAPE.search(ref)
        if m:
            time.sleep(min(int(m.group(1)), 20))

    def do_GET(self):
        parts = urlsplit(self.path)
        if parts.path not in (DIR + "/", DIR + "/index.php"):
            self._send(404, "<h1>Not Found</h1>", cookie=False)
            return
        self._referral()
        q = parse_qs(parts.query, keep_blank_values=True)
        s = q.get("s", ["blog"])[0]
        m = q.get("m", [""])[0]
        x = q.get("x", [""])[0]
        if MODE in ("vuln", "other"):
            pass
        elif MODE == "magicquotes":
            s, m, x = (v.replace("\\", "\\\\").replace('"', '\\"').replace("'", "\\'") for v in (s, m, x))
        else:
            s, m, x = slug(s), slug(m), slug(x)
        cls = "pixie y2009 m3 d20 h18 "
        if s:
            cls += "s_" + s + " "
        if m:
            cls += "m_" + m + " "
        if x:
            cls += "x_" + x + " "
        if MODE == "static":
            cls += '"><script>alert(document.cookie)</script><b class="'
        powered = "Pixie Powered (www.getpixie.co.uk)" if MODE != "other" else "Site engine"
        generator = "Pixie 1.01 - Copyright (C) 2006 - 2009." if MODE != "other" else "SiteEngine"
        self._send(STATUS, PAGE.format(powered=powered, generator=generator, bodyclass=cls))

    def do_HEAD(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
