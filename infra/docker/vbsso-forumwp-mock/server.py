#!/usr/bin/env python3
"""WordPress with ListApp Mobile Manager, CoSchool LMS, vBSSO-lite, Wp NssUser Register and ForumWP.

WPLOT_MODE: vuln (the flaws answer as on a real site), version (affected releases where the active proof
does not apply: route closed, custom shared key, no public topic), patched (later or fixed releases),
absent (WordPress without these plugins), echo (a server that passes every preliminary check, on later releases, then only reflects what it
is sent, and accepts any shared key)."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, quote, unquote, urlsplit

from mocklib import serve

MODE = os.environ.get("WPLOT_MODE", "patched")

# slug: (readme title, affected release, later release)
PLUGINS = {
    "listapp-mobile-manager": ("ListApp Mobile Manager", "1.7.6", "1.7.8"),
    "coschool": ("CoSchool LMS", "1.4.3", "1.4.4"),
    "wp-nssuser-register": ("Wp NssUser Register", "1.1.0", "1.1.1"),
    "forumwp": ("ForumWP \u2013 Forum & Discussion Board", "2.1.0", "2.1.1"),
}
# Message of an unhandled event type, signed with the plugin default shared key.
DEFAULT_KEY_BLOB = "bm9jdGlzdmVjdG9ybm9jdEbIixfyUZbUSIxGvyEtKvKXDNLAG%2B6uWEwfCWp7ZJ1cLtvmVfo2W3OaQSZ7%2F1W5sG1nv3Qbx%2FU5tc5UiPIPcZU%3D"
PROBE_VIEWS = "a:2:{i:7;i:1;i:7;i:999999991;}"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        url = urlsplit(self.path)
        query = parse_qs(url.query)
        cookie = self.headers.get("Cookie", "")
        if MODE == "echo":
            for slug, (title, _, new) in PLUGINS.items():
                if url.path == "/wp-content/plugins/%s/readme.txt" % slug:
                    return self._send(200, "=== %s ===\nStable tag: %s\n" % (title, new), "text/plain")
            if query.get("vbsso") == ["1.0"]:
                return self._send(200, '{"product":4,"version":"6.1.1","plugin_version":"1.4.4"}')
            if query.get("rest_route") == ["/wp/v2/fmwp_topic"]:
                return self._send(200, '[{"id":5,"link":"http:\\/\\/forum.example\\/?fmwp_topic=hello"}]')
            target = query.get("url", [""])[0]
            headers = [("Set-Cookie", cookie)] if cookie else []
            if target:
                headers.append(("Location", target))
            return self._send(302 if target else 200, self.path, headers=headers)
        if MODE == "absent":
            return self._send(404, "Not Found")
        parts = url.path.split("/")
        if len(parts) == 5 and parts[1:3] == ["wp-content", "plugins"] and parts[4] == "readme.txt":
            plugin = PLUGINS.get(parts[3])
            if plugin:
                title, old, new = plugin
                version = new if MODE == "patched" else old
                return self._send(200, "=== %s ===\nStable tag: %s\n" % (title, version), "text/plain")
            return self._send(404, "Not Found")
        route = query.get("rest_route", [""])[0]
        if url.path == "/" and route == "/wp/v2/add-listing" and MODE == "vuln":
            gone = "=%20; expires=Thu, 01-Jan-1970 00:00:01 GMT; Max-Age=0; path=/"
            return self._send(302, "", headers=[("Set-Cookie", "wordpress_logged_in_0" + gone),
                                                ("Set-Cookie", "wp-settings-0" + gone),
                                                ("Location", query.get("url", ["/"])[0])])
        if url.path == "/" and query.get("vbsso") == ["1.0"]:
            accepted = MODE == "vuln" and query.get("data") == [unquote(DEFAULT_KEY_BLOB)]
            error = "" if accepted else '"error":"Wrong Shared Password",'
            version = "1.4.4" if MODE == "patched" else "1.4.3"
            return self._send(200, '{"product":4,"version":"6.1.1","plugin_version":"%s",%s"php":"7.4.33"}'
                              % (version, error))
        if url.path == "/" and route == "/wp/v2/fmwp_topic":
            if MODE == "version":
                return self._send(200, "[]", "application/json")
            link = "http:\\/\\/forum.example\\/?fmwp_topic=hello"
            return self._send(200, '[{"id":5,"link":"%s"}]' % link, "application/json")
        if url.path == "/" and query.get("fmwp_topic") == ["hello"]:
            headers = []
            sent = cookie.partition("fmwp_topic_views=")[2]
            if MODE == "vuln" and unquote(sent) == PROBE_VIEWS:
                views = "a:2:{i:7;i:999999991;i:8;i:5;}"
                headers.append(("Set-Cookie", "fmwp_topic_views=" + quote(views, safe="")))
            return self._send(200, "<title>Hello</title>", headers=headers)
        self._send(404, "Not Found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length", 0))).decode("utf-8", "replace")
        if MODE == "echo":
            return self._send(200, body)
        if urlsplit(self.path).path == "/wp-admin/admin-ajax.php":
            if body == "action=nssTheme_registration_form" and MODE == "vuln":
                return self._send(200, '<p>successful, just Check this: </p>            '
                                       '<a href="http://wp.example/wp-login.php" title="Login">Login</a>\n')
            return self._send(400, "0")
        self._send(404, "Not Found")


if __name__ == "__main__":
    serve(Handler, HTTPServer)
