#!/usr/bin/env python3
"""WordPress + Design Chemical Social Network Tabs 1.7.1 mock (CVE-2018-20555).

The vulnerable plugin prints the site owner's Twitter API credentials
(consumer_key, consumer_secret, access_token, access_token_secret) into the
inline jQuery widget config of every page that shows the tabs widget.

SNT_MODE:
  vuln        widget config carries the four credentials (fake values)
  patched     widget config without any credential (tweets fetched server-side)
  empty_keys  vulnerable layout, but the credential fields are empty strings
              (nothing is configured, so nothing leaks)
  other_token patched widget, plus another plugin's script in <head> that
              prints its own access_token (must not be reported)
SNT_DIR: install dir of the WordPress site ("" = web root, e.g. "/blog").
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

MODE = os.environ.get("SNT_MODE", "patched")
WP_DIR = os.environ.get("SNT_DIR", "").rstrip("/")

FAKE = {
    "consumer_key": "nZq3Xc8KpL0vTy2Rb7MdWe5Ja",
    "consumer_secret": "Hc4uQ9rT1yVb6Np0Lk3Zx8Ws2Jm5Df7Ga1Ek4Ro9Ti6Uy3Pq",
    "access_token": "1085828186708066304-sR2tY5uI8oP1aS4dF7gH0jK3lZ6xC9",
    "access_token_secret": "vB4nM7qW0eR3tY6uI9oP2aS5dF8gH1jK4lZ7xC0vB3nM6",
}


def widget_config():
    plugin = WP_DIR + "/wp-content/plugins/social-network-tabs"
    if MODE in ("patched", "other_token"):
        twitter = (
            '\t\t\turl: "' + plugin + '/inc/dcwp_twitter.php",\n'
            '\t\t\ttitle: "Latest Tweets",\n'
            '\t\t\tlimit: "10"\n'
        )
    else:
        keys = FAKE if MODE == "vuln" else {k: "" for k in FAKE}
        q = "&".join("%d=%s" % (i + 1, keys[k]) for i, k in enumerate(FAKE))
        twitter = (
            '\t\t\turl: "' + plugin + '/inc/dcwp_twitter.php?' + q + '",\n'
            '\t\t\ttitle: "Latest Tweets",\n'
            '\t\t\tfollow: "Follow",\n'
            '\t\t\tlimit: "10",\n'
            '\t\t\tretweets: true,\n'
            + "".join('\t\t\t%s: "%s",\n' % (k, v) for k, v in keys.items())
        )
    return (
        "<script type='text/javascript'>\n"
        "jQuery(document).ready(function ($) {\n"
        "\tvar config = {\n"
        '\t\twidgets: "twitter,facebook,youtube",\n'
        '\t\ttwitterId: "noctismock",\n'
        "\t\ttwitter: {\n" + twitter + "\t\t},\n"
        "\t}\n"
        "\t$('#dcsmt-1').dcSocialTabs(config);\n"
        "});\n"
        "</script>\n"
    )


def home_page():
    plugin = WP_DIR + "/wp-content/plugins/social-network-tabs"
    return (
        "<!DOCTYPE html>\n<html lang=\"en-US\"><head>\n"
        "<meta name=\"generator\" content=\"WordPress 5.0.3\" />\n"
        "<title>Noctis Mock Blog</title>\n"
        + (
            "<script type='text/javascript'>\n"
            "var sbi_feed = {feed_id: \"noctismock\", access_token: \"IGQVJXb2tRdUZAnoctisMockInstagramToken\", limit: 8};\n"
            "</script>\n"
            if MODE == "other_token" else ""
        )
        + "<link rel='stylesheet' href='" + plugin + "/css/dcsnt.css?ver=5.0.3' type='text/css' />\n"
        "<script type='text/javascript' src='" + plugin + "/js/jquery.social.media.tabs.1.7.1.min.js?ver=5.0.3'></script>\n"
        "</head><body class=\"home blog\">\n"
        "<h1>Noctis Mock Blog</h1>\n<p>Just another WordPress site</p>\n"
        "<div id=\"dcsmt-1\" class=\"dcsmt\"></div>\n"
        + widget_config()
        + "</body></html>\n"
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
        path = self.path.split("?", 1)[0]
        if path in (WP_DIR + "/", WP_DIR + "/index.php") or (WP_DIR and path == WP_DIR):
            self._send(200, home_page())
        elif path == "/":
            self._send(200, "<html><body><h1>It works!</h1></body></html>\n")
        else:
            self._send(404, "<html><body><h1>Not Found</h1></body></html>\n")

    def do_HEAD(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
