#!/usr/bin/env python3
"""w-Agora forum mock — CVE-2010-4868 (search.php bn reflected XSS).

w-Agora 4.2.1 and earlier (init.inc, read from the SourceForge 4.2.1 tarball)
take the forum name `bn` from the query (register_globals), keep only its
basename(), then look for conf/<bn>.php. When neither that file nor the site
file conf/site_<site>.php exists (site = bn up to the first "_"), init.inc
calls msgWarning() (include/misc_func.php), which echoes the path raw:

    <div align="center"><div class="msgwarning">Forum <b></b> does not exist<br>Could not access configuration file: <b>conf/<bn>.php</b></div></div>

WAGORA_MODE:
  vuln       w-Agora 4.2.1 "php" package under /w-agora/: search.php echoes
             bn unescaped in the warning.
  php3       w-Agora 4.2.1 "php3" package under /news/: only search.php3
             answers, the config file extension is .php3.
  patched    a w-Agora whose msgWarning() output is HTML-escaped
             (htmlspecialchars) — the injected tag comes back as &lt;...&gt;.
  static     a w-Agora that always prints a fixed tag in the warning,
             whatever bn holds — the scan's random marker must be required.
  reflector  not w-Agora: any request URL is echoed raw in a 404 page.
  site_vuln  w-Agora 4.2.0 index.php (CVE-2005-2648): the site parameter goes
             into conf/site_<site>.php unfiltered, so "<x>/../agora" finds no
             file and init.inc redirects to the main page (302).
  site_patched  w-Agora 4.2.1: site = trim(basename(site)), so "<x>/../agora"
             is the installed "agora" site and the normal page is served.
  site_redirect  not w-Agora behaviour: a server that redirects every request
             that carries a site parameter (the control page is never 200).
"""
import html
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("WAGORA_MODE", "patched")
SITE_MODES = ("site_vuln", "site_patched", "site_redirect")
if MODE == "php3":
    BASE, EXT = "/news", "php3"
else:
    BASE, EXT = "/w-agora", "php"

HEAD = """<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01 Transitional//EN">
<html lang="en" dir="ltr">
<head>
<title>w-agora</title>
<meta name="GENERATOR" Content="w-agora version 4.2.1"/>
</head>
<body>
"""

FORM = HEAD + """<form action="search.{ext}" method="post">
<input type="hidden" name="site" value="agora">
<input type="text" name="search_words" size="30">
<select name="search_forum"><option value="ALL" selected>All forums</option></select>
<input type="submit" value="Search">
</form>
<p align="center"><small>Powered by <a href="http://www.w-agora.net">w-agora</a> version 4.2.1</small></p>
</body>
</html>
"""


def warning(text):
    return ('<div align="center"><div class="msgwarning">%s</div></div>' % text)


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
        if MODE == "reflector":
            self._send(404, "<html><body><h1>Not Found</h1><p>The requested URL "
                       + self.path + " was not found on this server.</p></body></html>")
            return
        if MODE in SITE_MODES:
            self._site(url)
            return
        if url.path != "%s/search.%s" % (BASE, EXT):
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        bn = parse_qs(url.query, keep_blank_values=True).get("bn", [""])[0]
        # init.inc: $bn = trim(basename($bn)); $site = strtok($bn, "_");
        bn = bn.rsplit("/", 1)[-1].strip()
        if not bn:
            self._send(200, FORM.format(ext=EXT))
            return
        if MODE == "static":
            shown = "<b class=noctis>.%s" % EXT
            path = "conf/" + shown
        else:
            path = "conf/%s.%s" % (bn, EXT)
        parts = bn.split("_")
        forum = parts[1] if len(parts) > 1 else ""
        text = ("Forum <b>%s</b> does not exist<br>Could not access configuration file: <b>%s</b>"
                % (forum, path))
        if MODE == "patched":
            text = ("Forum <b>%s</b> does not exist<br>Could not access configuration file: <b>%s</b>"
                    % (html.escape(forum), html.escape(path)))
        self._send(200, warning(text))

    def _site(self, url):
        """index.php site handling of w-Agora 4.2.0 / 4.2.1 (CVE-2005-2648)."""
        if url.path != "%s/index.%s" % (BASE, EXT):
            self._send(404, "<html><body><h1>Not Found</h1></body></html>")
            return
        site = parse_qs(url.query, keep_blank_values=True).get("site", [""])[0]
        if MODE == "site_patched":
            site = site.rsplit("/", 1)[-1].strip()
        # conf/site_<site>.php exists only for the installed "agora" site; any
        # path through a missing directory ("site_<x>/..") fails file_exists().
        if MODE != "site_redirect" and (site or "agora") == "agora":
            self._send(200, FORM.format(ext=EXT))
            return
        self.send_response(302)
        self.send_header("Location", "index.%s" % EXT)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
