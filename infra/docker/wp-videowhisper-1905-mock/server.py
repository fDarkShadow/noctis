#!/usr/bin/env python3
"""WordPress VideoWhisper Live Streaming Integration mock — CVE-2014-1905..1908.

Emulates two standalone scripts of the plugin under
<base>/wp-content/plugins/videowhisper-live-streaming-integration/ls/ (any base
path, so the feed's "", /wordpress and /blog candidates all reach it):

vuln mode (VWLS_MODE=vuln) — plugin 4.27.3, the code the advisory covers:
  * channel.php  — `$n=$_GET["n"]` echoed raw as `<title><?=$n?> Live Video
    Streaming</title>`, then strip_tags($n) in the body and raw again in the
    video.php / htmlchat.php links (verbatim layout of ls/channel.php @ 4.27.3).
  * lb_logout.php — `<h1><?=$_GET[message]?></h1>Chat session ended: ...`.

patched mode — plugin 4.29.x: channel.php sanitises the channel name (sanV()
keeps only [0-9a-zA-Z.\\-\\s_], and the title no longer echoes the parameter),
lb_logout.php was removed (404).

VWLS_NO_CHANNEL=1 (inventory container_env) answers 404 on channel.php, like a site
whose admin deleted the demo channel page, so the feed's lb_logout.php branch is
exercised on its own.
"""
import html
import os
import re
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs, quote_plus

from mocklib import serve

VULN_MODE = os.environ.get("VWLS_MODE", "patched") == "vuln"
NO_CHANNEL = os.environ.get("VWLS_NO_CHANNEL", "") == "1"
PLUGIN_LS = "/wp-content/plugins/videowhisper-live-streaming-integration/ls/"


def strip_tags(s):
    return re.sub(r"<[^>]*>?", "", s)


def channel_page(n, vuln):
    if vuln:
        title_n, body_n, link_n, swf_n = n, strip_tags(n), n, quote_plus(n)
    else:
        clean = re.sub(r"[^0-9a-zA-Z.\-\s_]", "", re.sub(r"\.{2,}", "", n))
        title_n, body_n, link_n, swf_n = "", clean, html.escape(clean), quote_plus(clean)
    return (
        "<head>\n<style type=\"text/css\">\n<!--\nbody {\n\tfont-family: Arial, Helvetica, sans-serif;\n"
        "\tbackground-color: #000;\n}\n-->\n</style>"
        f"<title>{title_n} Live Video Streaming</title>\n</head>\n"
        "<body leftmargin=\"0\" topmargin=\"0\" marginwidth=\"0\" marginheight=\"0\">\n"
        "<table width=\"100%\" border=\"0\" cellspacing=\"0\" cellpadding=\"0\">\n"
        "  <tr>\n    <td align=\"center\" bgcolor=\"#000000\"><p><strong>You are watching:\n"
        f"        {body_n}\n        </strong><br>\n        Channel Demo Page - Edit channel.php to change this</p></td>\n  </tr>\n"
        f"  <tr><td height=400><object><param name=\"movie\" value=\"live_watch.swf?n={swf_n}\"></param></object></td></tr>\n"
        "  <tr>\n    <td align=\"center\" bgcolor=\"#000000\">\n"
        f"      <p>You can also embed just <a href=\"video.php?n={link_n}\">plain video</a> or a "
        f"<a href=\"htmlchat.php?n={link_n}\">plain html external text chat interface</a>.</p>\n"
        "      <p><a href=\"http://www.videowhisper.com/?p=Live+Streaming\">Video Whisper Live Streaming</a></p></td>\n"
        "  </tr>\n</table>\n"
    )


def logout_page(message):
    return (
        "<style type=\"text/css\">\n.info { padding: 10px; }\n</style>\n\n<BODY>\n"
        "<div style=\"background-color:#333; padding:10px\"><font color=\"#CCCCCC\">VideoWhisper "
        "<a href=\"http://www.videowhisper.com/?p=Live+Streaming\">Live Streaming</a></font></a></div>\n"
        f"<div class=\"info\"><h1>{message}</h1>Chat session ended: You can close this window.</div>"
    )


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

    def do_GET(self):
        parts = urlsplit(self.path)
        qs = parse_qs(parts.query, keep_blank_values=True)
        idx = parts.path.find(PLUGIN_LS)
        script = parts.path[idx + len(PLUGIN_LS):] if idx >= 0 else None
        if script == "channel.php" and not NO_CHANNEL:
            self._send(200, channel_page(qs.get("n", [""])[0], VULN_MODE))
        elif script == "lb_logout.php" and VULN_MODE:
            self._send(200, logout_page(qs.get("message", [""])[0]))
        else:
            self._send(404, "<html><head><title>404 Not Found</title></head><body>Not Found</body></html>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
