#!/usr/bin/env python3
# Mock for Serendipity 1.5.2 / its bundled Xinha editor (/htmlarea) —
# CVE-2010-1916, ImageManager "deprecated config passing" signature bypass.
#
# Modelled on the real source (github.com/s9y/Serendipity, before commit
# 0575e407 / 6836ebbf of 2010-05-10 = 1.5.3):
#   htmlarea/plugins/ImageManager/config.inc.php
#     elseif(isset($_REQUEST['backend_config'])) {
#       session_start();
#       $secret = $_SESSION[$_REQUEST['backend_config_secret_key_location']];
#       if($_REQUEST['backend_config_hash'] !== sha1($_REQUEST['backend_config'] . $secret))
#         die("Backend security error.");
#       $to_merge = unserialize($_REQUEST['backend_config']);
#       if(!is_array($to_merge)) die("Backend config syntax error.");
#       $IMConfig = array_merge($IMConfig, $to_merge);
#       $IMConfig['backend_url'] .= "backend_config=" . rawurlencode(..) . '&';
#       ... backend_config_hash=..&backend_config_secret_key_location=..&
#     }
#   htmlarea/plugins/ImageManager/manager.php prints
#     _backend_url = "<?php print $IMConfig['backend_url']; ?>";
# The mock's session is always empty, so the secret is "" for any key name.
#
# SERENDIPITY_MODE
#   vuln      : 1.5.2 — the forged signature is accepted.
#   patched   : 1.5.3 — php-xinha.php unsets backend_config / backend_data,
#               so the parameters are ignored (plain backend URL). The
#               Xinha example page is still shipped, as in the real 1.5.3.
#   reflector : not Xinha — the same page shape, but _backend_url echoes the
#               raw query string for any hash (never "Backend security error.").
# SERENDIPITY_DIR  Xinha folder, default "/htmlarea" (e.g. "/blog/htmlarea").
import hashlib
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qsl, quote, urlsplit

from mocklib import serve

MODE = os.environ.get("SERENDIPITY_MODE", "patched")
XDIR = os.environ.get("SERENDIPITY_DIR", "/htmlarea")

BASE_URL = "backend.php?__plugin=ImageManager&"

MANAGER = """<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Transitional//EN" "http://www.w3.org/TR/xhtml1/DTD/xhtml1-transitional.dtd">

<html>
<head>
	<title>Insert Image</title>
  <script type="text/javascript">
    // temporary. An ImageManager rewrite will take care of this kludge.
    _backend_url = "{url}";
    _resized_prefix = ".";
    _resized_dir = "";
  </script>
 <link href="assets/manager.css" rel="stylesheet" type="text/css" />
</head>
<body>
<form action="{url}" id="uploadForm" method="post" enctype="multipart/form-data">
<fieldset><legend>Image Manager</legend>
<iframe src="{url}__function=images" name="imgManager" id="imgManager" class="imageFrame" scrolling="auto" title="Image Selection" frameborder="0"></iframe>
</fieldset>
</form>
</body>
</html>
"""

DEMO = """<html><head><title>Xinha Extended Example</title></head>
<body><h1>Xinha Extended Example</h1></body></html>
"""

HOME = """<html><head>
<meta name="generator" content="Serendipity v.{ver}" />
<title>John Doe's personal blog</title></head>
<body><div id="serendipity_banner"><h1>John Doe's personal blog</h1></div>
<div class="serendipityPlug">Powered by Serendipity</div></body></html>
"""


def rawurlencode(s):
    return quote(s, safe="-_.~")


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _manager(self, query):
        params = dict(parse_qsl(query, keep_blank_values=True))
        url = BASE_URL
        if MODE == "reflector":
            return self._send(200, MANAGER.format(url=url + query + "&"))
        if MODE == "vuln" and "backend_config" in params:
            cfg = params["backend_config"]
            # The session is empty: $secret is NULL for every key name.
            if params.get("backend_config_hash", "") != hashlib.sha1(cfg.encode()).hexdigest():
                return self._send(200, "Backend security error.")
            if not re.match(r"^a:\d+:\{", cfg):
                return self._send(200, "Backend config syntax error.")
            url += "backend_config=" + rawurlencode(cfg) + "&"
            url += "backend_config_hash=" + rawurlencode(params.get("backend_config_hash", "")) + "&"
            url += ("backend_config_secret_key_location="
                    + rawurlencode(params.get("backend_config_secret_key_location", "")) + "&")
        return self._send(200, MANAGER.format(url=url))

    def do_GET(self):
        parts = urlsplit(self.path)
        path = parts.path
        if path in ("/", "/index.php"):
            ver = "1.5.3" if MODE == "patched" else "1.5.2"
            return self._send(200, HOME.format(ver=ver))
        if path == XDIR + "/plugins/ImageManager/manager.php":
            return self._manager(parts.query)
        if path == XDIR + "/examples/ExtendedDemo.html":
            return self._send(200, DEMO)
        return self._send(404, "<html><body><h1>Not Found</h1></body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
