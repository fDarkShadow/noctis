#!/usr/bin/env python3
"""WWBN AVideo mock (CVE-2026-28501, -33292, -33352, -33479, -33485, -72748, -84208, -84478, -86729,
-89250, -126542, -145028, -33043, -33513, -40911, -84187, -85155, -86727, -86728).

AVIDEO_MODE: vuln (synthetic server with every flaw at once, footer 26.0), patched (29.0,
fixed behaviour), other (a different product that answers 200 to everything).
AVIDEO_VERSION overrides the footer release (version tests).
AVIDEO_REGIONS=absent: the User_Location table is not installed.
AVIDEO_PROTECTED=none: no password-protected video. AVIDEO_PROMPT=always: every watch page asks.
AVIDEO_SOCIAL=none: no social login plugin is enabled on /view/user.php.
AVIDEO_WPLOGIN=1: the LoginWordPress sign-in form is on /view/user.php (CVE-2026-145051).
AVIDEO_VIDEOS=none: no public video.
AVIDEO_LOCALE=echo: the locale API returns translations whatever language is asked (control).
AVIDEO_SOCKET=off: the YPTSocket plugin is disabled.
AVIDEO_HIDDEN=none: no hidden live stream (CVE-2026-86727); =empty: the list is served empty.
AVIDEO_EPG=none: the site has no programme schedule (CVE-2026-86728).
AVIDEO_CALLBACK=guarded: on_publish.php refuses outside callers; lan: the caller is on a private network.
A request without User-Agent gets no WordPress form, as on a real server.
"""
import itertools
import json
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

from mocklib import serve

MODE = os.environ.get("AVIDEO_MODE", "patched")
VULN = MODE == "vuln"
CALLBACK = os.environ.get("AVIDEO_CALLBACK", "open")
VERSION = os.environ.get("AVIDEO_VERSION") or ("26.0" if VULN else "29.0")
SLEEP = re.compile(r"'\s*OR \(SELECT 0 FROM \(SELECT SLEEP\((\d)\)\)a\)")


ATTEMPTS = itertools.count(1)


def sleep_of(value, factor=1):
    """Run the injected SLEEP only when the value is concatenated unescaped."""
    match = SLEEP.search(value)
    if VULN and match:
        time.sleep(factor * int(match.group(1)))


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8", headers=()):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        return self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("utf-8", "replace")

    def _page(self, title):
        self._send(200, f"<!DOCTYPE html><html><head><title>{title} &middot; AVideo</title></head><body>"
                   f"<footer><ul><li>\n Powered by AVideo \u00ae Platform v{VERSION}\n </li></ul></footer>"
                   f'<script src="/view/js/addView.js" type="text/javascript"></script>\n'
                   f"<!--\n\nv:{VERSION}\n\n--></body></html>")

    def _session_id(self):
        # CVE-2026-33043: the vulnerable server reflects any Origin with credentials.
        origin = self.headers.get("Origin")
        allow = origin if VULN and origin else f"http://{self.headers.get('Host')}"
        headers = [("Access-Control-Allow-Origin", allow)]
        if VULN and origin:
            headers.append(("Access-Control-Allow-Credentials", "true"))
        self._send(200, '{"phpsessid":"0123456789abcdefghijklmnop"}', "application/json", headers)

    def _preauthorize(self):
        # Fixed servers count these credential checks against the sign-in limit of 10.
        if not VULN and next(ATTEMPTS) > 10:
            self._send(429, json.dumps({"error": True, "msg": "Rate limit exceeded. Try again later",
                                        "users_id": 0}), "application/json")
            return
        result = {"error": True, "msg": "Invalid credentials", "rtmpUrl": "", "expiresIn": 60}
        self._send(200, json.dumps({"error": True, "msg": "Invalid credentials", "response": result,
                                    "users_id": 0, "user_age": None, "session_id": None},
                                   separators=(",", ":")), "application/json")

    def _locale(self, query):
        # CVE-2026-33513: releases before 29.0 include locale/<language>.php as written.
        language = parse_qs(query).get("language", [""])[0].lower()
        obj = {"error": False, "message": "", "response": {"site config": "nastaveni"}, "msg": "",
               "users_id": 0, "user_age": 0, "session_id": "s", "execution_time": None}
        found = language.rsplit("/", 1)[-1] in ("cs", "es", "de")
        if os.environ.get("AVIDEO_LOCALE") != "echo":
            if not VULN and not re.fullmatch(r"[a-z0-9_]+", language):
                obj.update(error=True, message="Invalid language code", response=[])
            elif not found:
                obj.update(error=True, message="This language does not exists", response=[])
        self._send(200, json.dumps(obj, separators=(",", ":")), "application/json")

    def _categories(self, query):
        values = parse_qs(query).get("doNotShowCats[]", [])
        rows = [{"id": 1, "name": "Default", "clean_name": "default", "hierarchyAndName": "/Default"}]
        # Only single quotes are stripped: a trailing backslash lets the next value run as SQL.
        if VULN and len(values) == 2 and values[0].endswith("\\"):
            match = re.search(r"\) \) AND (\d+)\*(\d+)=(\d+)-- -", values[1])
            if match and int(match.group(1)) * int(match.group(2)) != int(match.group(3)):
                rows = []
        self._send(200, json.dumps({"current": 1, "rowCount": 1000, "total": 1, "rows": rows,
                                    "onlyWithVideos": False, "sameUserGroupAsMe": False}), "application/json")

    def _roku(self):
        # Releases before 29.9.0 keep password-protected videos (id 2) in the public feeds.
        ids = [1, 2] if VULN and os.environ.get("AVIDEO_PROTECTED") != "none" else [1]
        movies = [{"id": f"video_{i}", "videos_id": i, "title": f"clip {i}",
                   "content": {"videos": [{"url": f"http://{self.headers.get('Host')}/videos/v{i}/v{i}_HD.mp4"}]}}
                  for i in ids]
        body = json.dumps({"providerName": "AVideo", "movies": movies}, separators=(",", ":"))
        self._send(200, body.replace("/", "\\/"), "application/json")

    def _watch(self, query):
        video = parse_qs(query).get("videos_id", [""])[0]
        prompt = video == "2" or os.environ.get("AVIDEO_PROMPT") == "always"
        field = '<input type="password" name="video_password">' if prompt else "<video></video>"
        self._send(200, f"<!DOCTYPE html><html><body>{field}</body></html>")

    def _listing(self, query):
        # ORDER BY keys: fixed servers accept one column or alias.column and ignore anything else.
        videos = [] if os.environ.get("AVIDEO_VIDEOS") == "none" else [{"id": 1, "title": "one", "users_id": 1}]
        total = len(videos)
        unsafe = VULN
        for name in parse_qs(query):
            if unsafe and name.startswith("sort[") and "noctis_absent" in name:
                videos = []  # unknown column: the statement fails, the count query does not sort
        self._send(200, json.dumps({"current": None, "rowCount": None, "total": total, "videos": videos},
                                   separators=(",", ":")), "application/json")

    def _channels(self, body):
        # CVE-2026-85155: a vulnerable server puts any sort key into ORDER BY and prints the failed statement.
        names = [n[5:-1] for n in parse_qs(body) if n.startswith("sort[") and n.endswith("]")]
        if VULN and names and re.fullmatch(r"noctis\w+", names[0]):
            self._send(200, "SELECT u.*,  (SELECT count(v.id) FROM videos v where v.users_id = u.id) as total_videos  "
                       "FROM users u  HAVING total_videos > 0  AND u.status = 'a'  ORDER BY  "
                       f"{names[0]} ASC  LIMIT 0, 1000 \\nError : (1054) Unknown column '{names[0]}' in 'ORDER BY'",
                       "application/json")
            return
        self._send(200, json.dumps({"error": False, "message": "", "response": []}, separators=(",", ":")),
                   "application/json")

    def _stats(self):
        # CVE-2026-86727: releases before 29.1.0 serialize the streams hidden from the visitor.
        data = {"error": False, "msg": "OFFLINE", "nclients": 1, "applications": [], "total": 1,
                "countLiveStream": 0, "name": "undefined"}
        mode = os.environ.get("AVIDEO_HIDDEN")
        if VULN and mode != "none":
            data["hidden_applications"] = [] if mode == "empty" else [
                {"type": "live", "title": "hidden live", "className": "live_1_mockstreamkey", "key": "mockstreamkey"}]
        self._send(200, json.dumps(data, separators=(",", ":")), "application/json")

    def _epg(self):
        # CVE-2026-86728: releases before 29.1.0 keep the stream key in each schedule entry.
        if os.environ.get("AVIDEO_EPG") == "none":
            self._send(200, "[]", "application/json")
            return
        entry = {"playlist_id": 1, "key": "mockstreamkey", "live_servers_id": 1, "playlist": []}
        playlists = {"1": entry} if VULN else []
        self._send(200, json.dumps({"1": {"playlists": playlists}, "generated": 1}, separators=(",", ":")),
                   "application/json")

    def do_GET(self):
        url = urlsplit(self.path)
        if MODE == "other":
            self._send(200, "<html><title>Media Portal</title><body>Welcome</body></html>")
        elif url.path == "/plugin/Live/stats.json.php":
            self._stats()
        elif url.path == "/plugin/PlayLists/epg.json.php":
            self._epg()
        elif url.path == "/objects/phpsessionid.json.php":
            self._session_id()
        elif url.path == "/feed/index.php" and parse_qs(url.query).get("roku") == ["1"]:
            self._roku()
        elif url.path == "/view/modeYoutube.php":
            self._watch(url.query)
        elif url.path in ("/view/about.php", "/view/help.php"):
            self._page("About" if "about" in url.path else "Help")
        elif url.path == "/view/user.php":
            button = ""
            if os.environ.get("AVIDEO_SOCIAL") != "none":
                button = "<script>var popup = window.open('/login?type=Yahoo&redirectUri=', 'loginYPT');</script>"
            if os.environ.get("AVIDEO_WPLOGIN") == "1" and self.headers.get("User-Agent"):
                button += '<form class="form-horizontal"  id="WordPressloginForm"></form>'
            self._send(200, f'<!DOCTYPE html><html><body><form id="loginForm"></form>{button}</body></html>')
        elif url.path == "/plugin/YPTSocket/getWebSocket.json.php":
            off = os.environ.get("AVIDEO_SOCKET") == "off"
            self._send(200, json.dumps({"error": off, "msg": "Socket plugin not enabled" if off else "",
                                        "webSocketToken": "" if off else "dG9rZW4=", "webSocketURL": ""},
                                       separators=(",", ":")), "application/json")
        elif url.path == "/plugin/YPTSocket/script.js":
            line = ('var code = "if (typeof " + json.callback + " == \'function\') { myfunc = " + json.callback + "; }";\n'
                    "eval(code);\n") if VULN else "myfunc = defaultCallback;\n"
            self._send(200, "function processSocketJson(json) {\n" + line + "}\n", "application/javascript")
        elif url.path == "/objects/videosAndroid.json.php":
            self._listing(url.query)
        elif url.path == "/plugin/Live/standAloneFiles/getRecordedFile.php":
            if not VULN:
                self._send(403, "forbidden")
            elif not parse_qs(url.query).get("file"):
                self._send(200, "<br />\n<b>Warning</b>:  Undefined array key \"file\"<br />\nfile not found")
            else:
                self._send(200, "file does not exists")
        elif url.path == "/view/hls.php":
            directory = parse_qs(url.query).get("videoDirectory", [""])[0]
            if not VULN and ".." in directory:
                self._send(302, "", headers=[("Location", "/")])
                return
            base = f"http://{self.headers.get('Host')}/plugin/Live/view/loopBGHLS"
            self._send(200, f"#EXTM3U\n#EXT-X-VERSION:3\n#EXT-X-STREAM-INF:BANDWIDTH=300000\n{base}/res240/index.m3u8\n",
                       "text/plain;charset=UTF-8")
        elif url.path == "/plugin/API/get.json.php" and parse_qs(url.query).get("APIName") == ["preauthorize"]:
            self._preauthorize()
        elif url.path == "/plugin/User_Location/regions.json.php":
            absent = os.environ.get("AVIDEO_REGIONS") == "absent"
            self._send(200, "false" if absent else "[]", "application/json")
        elif url.path == "/plugin/API/get.json.php" and parse_qs(url.query).get("APIName") == ["locale"]:
            self._locale(url.query)
        elif url.path == "/plugin/API/get.json.php":
            code = parse_qs(url.query).get("code", [""])[0]
            # The fixed release trims the value before looking for a file.
            if not VULN:
                code = code.strip()
            message = "Code not found" if code else "You need to provide a code"
            self._send(200, json.dumps({"error": True, "message": message, "response": False}, separators=(",", ":")),
                       "application/json")
        elif url.path == "/objects/categories.json.php":
            self._categories(url.query)
        else:
            self._send(404, "Not found")

    def do_POST(self):
        url = urlsplit(self.path)
        body = self._body()
        if MODE == "other":
            self._send(200, "<html><title>Media Portal</title><body>Welcome</body></html>")
        elif url.path == "/objects/videos.json.php":
            try:
                cat = str(json.loads(body).get("catName", ""))
            except (ValueError, AttributeError):
                cat = ""
            # The real query carries the value twice and runs twice (rows and total).
            sleep_of(cat, 4)
            self._send(200, json.dumps({"users_id": 0, "catName": cat, "current": 1, "rowCount": 1000,
                                        "total": 0, "rows": [], "status": "", "process_duration": 0.01}),
                       "application/json")
        elif url.path == "/plugin/API/get.json.php" and parse_qs(url.query).get("APIName") == ["channels"]:
            self._channels(body)
        elif url.path == "/plugin/Live/on_publish.php":
            # AVIDEO_CALLBACK=guarded: 29.1.0 and later refuse outside callers (CVE-2026-84187).
            if CALLBACK == "guarded":
                self._send(403, "")
                return
            sleep_of(parse_qs(body).get("name", [""])[0])
            self._send(401, "")
        elif url.path == "/plugin/Live/on_record_done.php":
            # Guarded since 29.0; a private-network caller (CALLBACK=lan) gets through.
            self._send(200 if CALLBACK == "lan" else 403, "")
        else:
            self._send(404, "Not found")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
