#!/usr/bin/env python3
"""WordPress 2.x mock for CVE-2009-2762 (wp-login.php key[] password reset bypass).

Pages are shaped after the real WordPress 2.8.3 / 2.8.4 sources: the
wp_generator() meta tag on the home page, the RSS2 <generator> tag,
readme.html's "<br /> Version X" logo heading and wp-login.php's
lostpasswordform.

WP_MODE=vuln (2.8.3) | patched (2.8.4). Optional overrides:
  WP_VERSION   version string served (e.g. 2.5.1, 2.5, 2.8.4a)
  WP_DIR       install directory ("" = web root, e.g. /blog)
  WP_SOURCE    where the version shows: generator (home page meta tag, default),
               feed (RSS2 generator only), readme (readme.html only)
  WP_LOGIN     "0" = wp-login.php answers 403 (blocked by the web server)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("WP_MODE", "patched")
VERSION = os.environ.get("WP_VERSION") or ("2.8.3" if MODE == "vuln" else "2.8.4")
WP_DIR = os.environ.get("WP_DIR", "").rstrip("/")
SOURCE = os.environ.get("WP_SOURCE", "generator")
LOGIN_OPEN = os.environ.get("WP_LOGIN", "1") != "0"


def _vtuple(v):
    parts = []
    for p in v.split("."):
        digits = "".join(ch for ch in p if ch.isdigit())
        parts.append(int(digits or 0))
    while len(parts) < 3:
        parts.append(0)
    return tuple(parts[:3])


# key[] bypass: 2.5.1 .. 2.8.3 (2.5 and earlier interpolate "Array" into the SQL).
VULN_RESET = (2, 5, 1) <= _vtuple(VERSION) <= (2, 8, 3)

# A post on every site quotes an old version in its text: only the tags count.
POST = ("<div class=\"post\"><h2>Upgraded!</h2><p>We moved from WordPress 2.8.3 "
        "to the latest release this week.</p></div>")


def home_page():
    gen = ('\t<meta name="generator" content="WordPress %s" /> <!-- leave this for stats please -->\n' % VERSION
           if SOURCE == "generator" else "")
    return ("<!DOCTYPE html PUBLIC \"-//W3C//DTD XHTML 1.0 Transitional//EN\" "
            "\"http://www.w3.org/TR/xhtml1/DTD/xhtml1-transitional.dtd\">\n"
            "<html xmlns=\"http://www.w3.org/1999/xhtml\" dir=\"ltr\" lang=\"en-US\">\n<head>\n"
            "<meta http-equiv=\"Content-Type\" content=\"text/html; charset=UTF-8\" />\n"
            "<title>Noctis Blog</title>\n"
            "<link rel=\"alternate\" type=\"application/rss+xml\" title=\"Noctis Blog RSS Feed\" href=\"%s/?feed=rss2\" />\n"
            "%s</head>\n<body>\n<div id=\"page\">%s</div>\n</body>\n</html>\n" % (WP_DIR, gen, POST))


def feed_page():
    gen = ("\t<generator>http://wordpress.org/?v=%s</generator>\n" % VERSION
           if SOURCE in ("generator", "feed") else "")
    return ("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<rss version=\"2.0\">\n<channel>\n"
            "\t<title>Noctis Blog</title>\n\t<link>http://localhost</link>\n"
            "\t<description>Just another WordPress weblog</description>\n"
            "%s\t<language>en</language>\n</channel>\n</rss>\n" % gen)


def readme_page():
    return ("<!DOCTYPE html PUBLIC \"-//W3C//DTD XHTML 1.0 Strict//EN\" "
            "\"http://www.w3.org/TR/xhtml1/DTD/xhtml1-strict.dtd\">\n"
            "<html xmlns=\"http://www.w3.org/1999/xhtml\">\n<head>\n"
            "\t<meta http-equiv=\"Content-Type\" content=\"text/html; charset=utf-8\" />\n"
            "\t<title>WordPress &rsaquo; ReadMe</title>\n"
            "\t<link rel=\"stylesheet\" href=\"wp-admin/css/install.css\" type=\"text/css\" />\n"
            "</head>\n<body>\n<h1 id=\"logo\" style=\"text-align: center\">\n"
            "\t<img alt=\"WordPress\" src=\"wp-admin/images/wordpress-logo.png\" />\n"
            "\t<br /> Version %s\n</h1>\n"
            "<p style=\"text-align: center\">Semantic Personal Publishing Platform</p>\n"
            "</body>\n</html>\n" % VERSION)


def lostpassword_page():
    return ("<!DOCTYPE html PUBLIC \"-//W3C//DTD XHTML 1.0 Transitional//EN\" "
            "\"http://www.w3.org/TR/xhtml1/DTD/xhtml1-transitional.dtd\">\n"
            "<html xmlns=\"http://www.w3.org/1999/xhtml\" dir=\"ltr\" lang=\"en-US\">\n<head>\n"
            "\t<title>Noctis Blog &rsaquo; Lost Password</title>\n</head>\n"
            "<body class=\"login\">\n<div id=\"login\"><h1><a href=\"http://wordpress.org/\" "
            "title=\"Powered by WordPress\">Noctis Blog</a></h1>\n"
            "<p class=\"message\">Please enter your username or e-mail address. "
            "You will receive a new password via e-mail.</p>\n\n"
            "<form name=\"lostpasswordform\" id=\"lostpasswordform\" "
            "action=\"%s/wp-login.php?action=lostpassword\" method=\"post\">\n"
            "\t<p>\n\t\t<label>Username or E-mail:<br />\n"
            "\t\t<input type=\"text\" name=\"user_login\" id=\"user_login\" class=\"input\" "
            "value=\"\" size=\"20\" tabindex=\"10\" /></label>\n\t</p>\n"
            "\t<p class=\"submit\"><input type=\"submit\" name=\"wp-submit\" id=\"wp-submit\" "
            "class=\"button-primary\" value=\"Get New Password\" tabindex=\"100\" /></p>\n"
            "</form>\n</div>\n</body>\n</html>\n" % WP_DIR)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=None):
        if isinstance(body, str):
            body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _redirect(self, location):
        self._send(302, "", headers={"Location": location})

    def do_GET(self):
        url = urlsplit(self.path)
        path, qs = url.path, parse_qs(url.query, keep_blank_values=True)
        if WP_DIR and not (path == WP_DIR or path.startswith(WP_DIR + "/")):
            return self._send(404, "<h1>Not Found</h1>")
        rel = path[len(WP_DIR):] or "/"

        if rel in ("/", "/index.php"):
            if "feed" in qs:
                return self._send(200, feed_page(), "text/xml; charset=UTF-8")
            return self._send(200, home_page())
        if rel == "/readme.html":
            if SOURCE == "readme" or SOURCE == "generator":
                return self._send(200, readme_page())
            return self._send(404, "<h1>Not Found</h1>")
        if rel == "/wp-login.php":
            if not LOGIN_OPEN:
                return self._send(403, "<h1>Forbidden</h1>")
            action = (qs.get("action") or [""])[0]
            if action in ("rp", "resetpass"):
                # Never sent by the feed (it would reset the admin's password).
                key_is_array = any(k.startswith("key[") for k in qs)
                if VULN_RESET and key_is_array:
                    return self._redirect(WP_DIR + "/wp-login.php?checkemail=newpass")
                return self._redirect(WP_DIR + "/wp-login.php?action=lostpassword&error=invalidkey")
            if action == "lostpassword":
                return self._send(200, lostpassword_page())
            return self._send(200, lostpassword_page().replace("lostpasswordform", "loginform"))
        return self._send(404, "<h1>Not Found</h1>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
