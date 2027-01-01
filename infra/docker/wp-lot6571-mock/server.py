#!/usr/bin/env python3
"""WordPress plugins of lot 6571. MOCK_PRODUCT=brave|wpstream|happy|twitch|claspo, MOCK_MODE=vuln|patched,
MOCK_OTHER=1: another plugin's files. MOCK_NO_POST=1: admin-ajax.php is filtered (readme fallback)."""
import os
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from mocklib import serve

PRODUCT = os.environ.get("MOCK_PRODUCT", "brave")
VULN = os.environ.get("MOCK_MODE", "patched") == "vuln"
OTHER = os.environ.get("MOCK_OTHER") == "1"
NO_POST = os.environ.get("MOCK_NO_POST") == "1"
NONCE = "0a1b2c3d4e"

# readme path, title line, vulnerable release, fixed release (Twitch Player has none: 2.1.4 is hypothetical)
READMES = {
    "brave": ("brave-popup-builder/readme.txt", "=== Brave - Create Popup, Optins, Lead Generation ===", "0.8.3", "0.8.4"),
    "wpstream": ("wpstream/readme.txt", "=== WpStream - Live Streaming, Video on Demand, Pay Per View ===", "4.9.5", "4.9.6"),
    "happy": ("happy-helpdesk-support-ticket-system/readme.txt", "=== HAPPY - Helpdesk Support Ticket System ===", "1.0.9", "1.0.10"),
    "twitch": ("ttv-easy-embed-player/README.txt", "=== Twitch Player  ===", "2.1.3", "2.1.4"),
    "claspo": ("claspo/readme.txt", "=== Claspo - Popups, Spin the Wheel & Email Capture ===", "1.0.7", "1.0.8"),
}


def readme():
    path, title, vuln, fixed = READMES[PRODUCT]
    version = vuln if VULN else fixed
    if PRODUCT == "happy":
        body = "%s\nStable tag: trunk\n\n== Changelog ==\n/**%s - 2025.12.12**/\n- Fixed: security\n" % (title, version)
    else:
        body = "%s\nStable tag: %s\n\n== Changelog ==\n\n= %s =\n* Fix\n" % (title, version, version)
    return "/wp-content/plugins/" + path, body


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body="", ct="text/html; charset=utf-8"):
        data = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/":
            script = ""
            if not OTHER and PRODUCT == "brave":
                script = '<script>var bravepop_global = {"loggedin":"false","security":"%s"};</script>' % NONCE
            if not OTHER and PRODUCT == "happy":
                script = '<script>var happyParams = {"ajaxUrl":"/wp-admin/admin-ajax.php","nonce":"%s"};</script>' % NONCE
            return self._send(200, "<html><body>home%s</body></html>" % script)
        target, body = readme()
        if not OTHER and path == target:
            return self._send(200, body, "text/plain; charset=utf-8")
        self._send(404, "Not found")

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode("latin-1")
        if self.path != "/wp-admin/admin-ajax.php":
            return self._send(404, "Not found")
        if OTHER or NO_POST:
            return self._send(400, "0")
        if PRODUCT == "brave" and body.startswith("action=bravepop_ajax_load_popup_content&popupID=999999999&type=popup&security="):
            if not body.endswith("security=" + NONCE):
                return self._send(403, "-1")
            return self._send(200, "" if VULN else "Popup not found")
        if PRODUCT == "wpstream" and body == "action=wpstream_player_check_status&channel_id=999999999":
            if not VULN:
                return self._send(403, "-1")
            return self._send(200, '{"started":"no","usefull_info":" no cache found","server_id":"",'
                                   '"channel_id":999999999,"event_uri":"","live_conect_views":"","chat_url":""}')
        if PRODUCT == "happy" and body == "action=happy_get_tickets&nonce=%s&search=noctisnomatch7q" % NONCE:
            if not VULN:
                return self._send(200, '{"data":[],"args_tickets":[],"message":"Sorry, You are not allowed to do this."}')
            return self._send(200, '{"total_items":0,"items_per_page":20,"current_page":1,"total_pages":0,"has_next_page":0,'
                                   '"data":[],"args_tickets":{"items_per_page":20,"page_no":1,"search":"noctisnomatch7q"}}')
        self._send(400, "0")


if __name__ == "__main__":
    serve(Handler, ThreadingHTTPServer)
