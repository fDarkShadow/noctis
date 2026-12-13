#!/usr/bin/env python3
"""WordPress mock for the July 2009 multi-vulnerability check (CVE-2009-2334 family).

Pages are shaped after real WordPress 2.8 sources: the wp_generator() meta tag,
the RSS2 <generator> tag, readme.html's logo heading, and the error PHP prints
when wp-settings.php is requested directly (ABSPATH undefined).

WP_MODE=vuln (2.8) | patched (2.8.1). Optional overrides:
  WP_VERSION   version string served (e.g. 2.7.1, 2.8.1, 2.8.1a)
  WP_DIR       install directory ("" = web root, e.g. /blog)
  WP_SOURCE    where the version shows: generator (default), feed, readme
  WP_PHP       "5" (default; "Warning ... ABSPATHwp-includes ... include_path"),
               "8" (Fatal error: Undefined constant "ABSPATH"), "0" (errors hidden)
  WP_SETTINGS  "0" = wp-settings.php answers 403 (blocked by the web server)
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import urlsplit, parse_qs
from mocklib import serve

MODE = os.environ.get("WP_MODE", "patched")
VERSION = os.environ.get("WP_VERSION") or ("2.8" if MODE == "vuln" else "2.8.1")
WP_DIR = os.environ.get("WP_DIR", "").rstrip("/")
SOURCE = os.environ.get("WP_SOURCE", "generator")
PHP = os.environ.get("WP_PHP", "5")
SETTINGS_OPEN = os.environ.get("WP_SETTINGS", "1") != "0"

# A post on every site quotes an old version in its text: only the tags count.
POST = ("<div class=\"post\"><h2>Upgraded!</h2><p>We moved from WordPress 2.7.1 "
        "to the latest release this week.</p></div>")


def home_page():
    gen = ('\t<meta name="generator" content="WordPress %s" /> <!-- leave this for stats please -->\n' % VERSION
           if SOURCE == "generator" else "")
    return ("<!DOCTYPE html PUBLIC \"-//W3C//DTD XHTML 1.0 Transitional//EN\" "
            "\"http://www.w3.org/TR/xhtml1/DTD/xhtml1-transitional.dtd\">\n"
            "<html xmlns=\"http://www.w3.org/1999/xhtml\" dir=\"ltr\" lang=\"en-US\">\n<head>\n"
            "<title>Noctis Blog</title>\n%s</head>\n<body>\n<div id=\"page\">%s</div>\n</body>\n</html>\n"
            % (gen, POST))


def feed_page():
    gen = ("\t<generator>http://wordpress.org/?v=%s</generator>\n" % VERSION
           if SOURCE in ("generator", "feed") else "")
    return ("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<rss version=\"2.0\">\n<channel>\n"
            "\t<title>Noctis Blog</title>\n%s</channel>\n</rss>\n" % gen)


def readme_page():
    return ("<!DOCTYPE html PUBLIC \"-//W3C//DTD XHTML 1.0 Strict//EN\" "
            "\"http://www.w3.org/TR/xhtml1/DTD/xhtml1-strict.dtd\">\n<html>\n<head>\n"
            "\t<title>WordPress &rsaquo; ReadMe</title>\n</head>\n<body>\n"
            "<h1 id=\"logo\" style=\"text-align: center\">\n"
            "\t<img alt=\"WordPress\" src=\"wp-admin/images/wordpress-logo.png\" />\n"
            "\t<br /> Version %s\n</h1>\n</body>\n</html>\n" % VERSION)


def settings_page():
    path = "/var/www/html%s/wp-settings.php" % WP_DIR
    if PHP == "8":
        return ("<br />\n<b>Fatal error</b>:  Uncaught Error: Undefined constant &quot;ABSPATH&quot; in %s:3\n"
                "Stack trace:\n#0 {main}\n  thrown in <b>%s</b> on line <b>3</b><br />\n" % (path, path))
    if PHP == "0":
        return ""
    return ("<br />\n<b>Warning</b>:  require_once(ABSPATHwp-includes/compat.php) "
            "[<a href='function.require-once'>function.require-once</a>]: failed to open stream: "
            "No such file or directory in <b>%s</b> on line <b>3</b><br />\n<br />\n"
            "<b>Fatal error</b>:  require_once() [<a href='function.require'>function.require</a>]: "
            "Failed opening required 'ABSPATHwp-includes/compat.php' "
            "(include_path='.:/usr/share/php:/usr/share/pear') in <b>%s</b> on line <b>3</b><br />\n"
            % (path, path))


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
        url = urlsplit(self.path)
        path, qs = url.path, parse_qs(url.query, keep_blank_values=True)
        if WP_DIR and not (path == WP_DIR or path.startswith(WP_DIR + "/")):
            return self._send(404, "<h1>Not Found</h1>")
        rel = path[len(WP_DIR):] or "/"
        # Path disclosure through a direct request: every release before 2.8.1.
        if rel == "/wp-settings.php":
            if not SETTINGS_OPEN:
                return self._send(403, "<h1>Forbidden</h1>")
            if MODE == "vuln":
                return self._send(500, settings_page())
            return self._send(200, "")
        if rel in ("/", "/index.php"):
            if "feed" in qs:
                return self._send(200, feed_page(), "text/xml; charset=UTF-8")
            return self._send(200, home_page())
        if rel == "/readme.html":
            return self._send(200, readme_page()) if SOURCE in ("readme", "generator") \
                else self._send(404, "<h1>Not Found</h1>")
        return self._send(404, "<h1>Not Found</h1>")

    def do_POST(self):
        self.do_GET()


if __name__ == "__main__":
    serve(Handler, HTTPServer)
