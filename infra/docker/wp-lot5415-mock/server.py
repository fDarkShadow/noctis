#!/usr/bin/env python3
"""WordPress mock for CVE-2024-7573 / 7630 / 7727 / 7894. WP_VARIANT = <plugin>[-readme|-noreadme]-<version> | other | catchall."""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from urllib.parse import parse_qs, urlsplit
from mocklib import serve

VARIANT = os.environ.get("WP_VARIANT", "other")
PREFIX = os.environ.get("WP_PREFIX", "")
READMES = {
    "lrs-2.4": "=== Relevanssi Live Ajax Search ===\nContributors: msaari\nTags: search, live, ajax\nRequires at least: 4.9\nTested up to: 6.4\nStable tag: 2.4\nLicense: GPLv2 or later\nLicense URI: http://www.gnu.org/licenses/gpl-2.0.html\n\n== Description ==\n\n== Changelog ==\n= 2.4 =\n* New filter hook `relevanssi_live_search_template_function` lets you override the default template function used to display the results.\n* Removes the unnecessary origin_id parameter.\n* If Relevanssi is active, Live Ajax Search makes sure min_chars cannot be lower than the minimum word length in Relevanssi.\n* When you remove letters from the search terms and go below the min_chars value, the results disappear instead of showing the spinner.\n\n= 2.3.1 =\n* Fixes the bugs in search results placement introduced in 2.3.\n\n= 2.3 =\n* The messages template is no longer loaded with AJAX. Instead, it is included in the JS localization. If you want to load it with AJAX, have the `relevanssi_live_ajax_search_ajax_messages` filter hook return `true`.\n* If the parent element is set with the `rlv-parentel` attribute and located away from the input field, the results will be placed under the parent element and not under the input field.\n* If the window is resized and that makes the search form hidden, the search results will also be removed.\n",
    "lrs-2.5": "=== Relevanssi Live Ajax Search ===\nContributors: msaari\nTags: search, live, ajax\nRequires at least: 4.9\nTested up to: 6.9\nStable tag: 2.5\nLicense: GPLv2 or later\nLicense URI: http://www.gnu.org/licenses/gpl-2.0.html\n\n== Description ==\n\n== Changelog ==\n= 2.5 =\n* Security update: if used with the default WP search, this plugin could be used to see private post titles. This is no longer possible. With Relevanssi, this has never been a problem.\n\n= 2.4 =\n* New filter hook `relevanssi_live_search_template_function` lets you override the default template function used to display the results.\n* Removes the unnecessary origin_id parameter.\n* If Relevanssi is active, Live Ajax Search makes sure min_chars cannot be lower than the minimum word length in Relevanssi.\n* When you remove letters from the search terms and go below the min_chars value, the results disappear instead of showing the spinner.\n\n= 2.3.1 =\n* Fixes the bugs in search results placement introduced in 2.3.\n\n= 2.3 =\n",
    "rlv-4.22.2": "=== Relevanssi - A Better Search ===\nContributors: msaari\nDonate link: https://www.relevanssi.com/buy-premium/\nTags: search, relevance, better search, product search, woocommerce search\nRequires at least: 4.9\nTested up to: 6.5\nRequires PHP: 7.0\nStable tag: 4.22.2\nLicense: GPLv2 or later\nLicense URI: http://www.gnu.org/licenses/gpl-2.0.html\n\n== Description ==\n\n== Changelog ==\n= 4.22.2 =\n* Security fix: Prevent CSV injection attack in log export.\n* Security fix: Restrict access to doc count updates.\n* Minor fix: Product variations check the parent product for access restrictions, to avoid situations where variations of a draft product appear in the results.\n* Minor fix: Improved TablePress compatibility.\n* Minor fix: Added error handling to the Ninja Table compatibility code.\n\n= 4.22.1 =\n* Security fix: Relevanssi had a vulnerability where anyone could access the search logs and click logs. The log export is now protected.\n* Minor fix: Relevanssi had problems with Polylang when a post or term didn't have language specified. Now Relevanssi handles those situations better.\n* Minor fix: Post date throttling had a MySQL error that made it replace JOINs instead of concatenating.\n* Minor fix: The log database table now has an index on session_id, as not having that index can slow down the search a lot.\n\n",
    "rlv-4.23.0": "=== Relevanssi - A Better Search ===\nContributors: msaari\nDonate link: https://www.relevanssi.com/buy-premium/\nTags: search, relevance, better search, product search, woocommerce search\nRequires at least: 4.9\nTested up to: 6.6\nRequires PHP: 7.0\nStable tag: 4.2.30\nLicense: GPLv2 or later\nLicense URI: http://www.gnu.org/licenses/gpl-2.0.html\n\n== Description ==\n\n== Changelog ==\n= 4.23.0 =\n* New feature: New filter hook `relevanssi_forbidden_post_types` filters the list of post types excluded from Relevanssi indexing.\n* New feature: New filter hook `relevanssi_forbidden_taxonomies` filters the list of taxonomies excluded from Relevanssi indexing.\n* New feature: New filter hook `relevanssi_show_password_protected` controls whether password protected posts are shown in the search results.\n* New feature: Support for `post_mime_type` query parameter.\n* New feature: Relevanssi settings tabs have more CSS ids to help hide individual settings.\n* Changed behaviour: Password protected posts are excluded from the search results by default to protect their contents.\n* Minor fix: In rare cases, the search results would not be in relevance order if the throttle wasn't used.\n* Minor fix: The settings tab query parameter was renamed to avoid collisions with other plugins.\n* Minor fix: User searches page now uses `wp_print_inline_script_tag()`.\n\n= 4.22.2 =\n* Security fix: Prevent CSV injection attack in log export.\n",
    "h5vp-2.5.32": "=== HTML5 Video Player - mp4 Video Player Plugin and Block  ===\nContributors: bplugins,shehabulislam, freemius, abuhayat\nTags: HTML5 video player, plyr, video, video player, mp4 Player \nDonate link: https://www.buymeacoffee.com/abuhayat\nRequires at least: 5.8\nTested up to: 6.6.1\nStable tag: 2.5.32\nRequires PHP: 7.1\nLicense: GPLv2 or later\nLicense URI: http://www.gnu.org/licenses/gpl-2.0.html\n\n== Description ==\n\n== Changelog ==\n\n= 2.5.32 - 3 Aug, 2024 = \n* Tried to Fixed: Unknown Error when activate (not for everyone)\n\n= 2.5.31 - 29 July, 2024 = \n* Improved: Removed extra code\n\n= 2.5.30 - 23 June, 2024 = \n* Fixed: brand color\n* Fixed: Caption font-size \n\n= 2.5.28 - 17 March, 2024 = \n* Improved: Password Protected\n",
    "h5vp-2.5.33": "=== HTML5 Video Player - mp4 Video Player Plugin and Block  ===\nContributors: bplugins,shehabulislam, freemius, abuhayat\nTags: HTML5 video player, plyr, video, video player, mp4 Player \nDonate link: https://www.buymeacoffee.com/abuhayat\nRequires at least: 5.8\nTested up to: 6.6.1\nStable tag: 2.5.33\nRequires PHP: 7.1\nLicense: GPLv2 or later\nLicense URI: http://www.gnu.org/licenses/gpl-2.0.html\n\n== Description ==\n\n== Changelog ==\n\n= 2.5.33 - 22 Aug, 2024 = \n* Fixed: Security Issue\n\n= 2.5.32 - 3 Aug, 2024 = \n* Tried to Fixed: Unknown Error when activate (not for everyone)\n\n= 2.5.31 - 29 July, 2024 = \n* Improved: Removed extra code\n\n",
    "ifm-0.19.1": "=== If Menu - Visibility control for Menus ===\nContributors: andreiigna,atanasprchev\nTags: menu, visibility, rules, roles, hide\nTested up to: 6.7\nRequires PHP: 6.0\nStable tag: 0.19.1\nLicense: GPL-3.0-or-later\nLicense URI: https://www.gnu.org/licenses/gpl-3.0.html\n\n== Description ==\n\n== Changelog ==\n\n= 0.19.1 - 5 Dec 2024 =\n* Updated - Improved WordPress v6.7 compatibility\n\n= 0.19.0 - 4 Mar 2024 =\n* Updated - Improved WordPress v6.6 compatibility\n* Fixed - Integration with Restrict Content Pro plugin\n\n= 0.18.0 - 4 Mar 2024 =\n* Updated - WordPress v6.4 compatibility\n* Updated - Improved check for IP geolocation\n\n= 0.17.0 - 26 Mar 2023 =\n",
    "ifm-0.19.2": "=== If Menu - Visibility control for Menus ===\nContributors: andreiigna,atanasprchev\nTags: menu, visibility, rules, roles, hide\nTested up to: 6.7\nRequires PHP: 6.0\nStable tag: 0.19.2\nLicense: GPL-3.0-or-later\nLicense URI: https://www.gnu.org/licenses/gpl-3.0.html\n\n== Description ==\n\n== Changelog ==\n\n= 0.19.2 - 5 Dec 2024 =\n* Updated - Improved WordPress v6.7 compatibility\n\n= 0.19.0 - 4 Mar 2024 =\n* Updated - Improved WordPress v6.6 compatibility\n* Fixed - Integration with Restrict Content Pro plugin\n\n= 0.18.0 - 4 Mar 2024 =\n* Updated - WordPress v6.4 compatibility\n* Updated - Improved check for IP geolocation\n\n= 0.17.0 - 26 Mar 2023 =\n",
    "rlvp-2.25.1": "=== Relevanssi Premium - A Better Search ===\nStable tag: 2.25.1\n\n== Changelog ==\n= 2.25.1 =\n* Fixes.\n",
    "rlvp-2.25.2": "=== Relevanssi Premium - A Better Search ===\nStable tag: 2.25.2\n\n== Changelog ==\n= 2.25.2 =\n* Fixes.\n",
}
PLUGINS = {"lrs": "relevanssi-live-ajax-search", "rlv": "relevanssi", "rlvp": "relevanssi-premium",
           "h5vp": "html5-video-player", "ifm": "if-menu"}
KIND = VARIANT.split("-")[0]
VERSION = VARIANT.rsplit("-", 1)[-1]
KEY = "%s-%s" % (KIND, VERSION)
NO_README = "-noreadme-" in VARIANT
# -readme- variants: the Ajax handlers are not reachable (plugin deactivated, files left)
NO_AJAX = "-readme-" in VARIANT
HIT = ('<div class="relevanssi-live-search-result-status" role="status"><p>1 results found.</p></div>'
       '<div class="relevanssi-live-search-result" role="option"><p><a href="/?p=1">Hello world!</a></p></div>')
NONE = '<p class="relevanssi-live-search-no-results" role="status">No results found.</p>'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _send(self, code, body, ct="text/html; charset=UTF-8"):
        body = body.encode()
        self.send_response(code)
        self.send_header("Content-Type", ct)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _route(self):
        if VARIANT == "catchall":
            return self._send(200, "<html><body>Welcome</body></html>")
        path = urlsplit(self.path).path
        if KIND not in PLUGINS or not path.startswith(PREFIX + "/wp-"):
            return self._send(404, "Not found")
        rest = path[len(PREFIX):]
        if rest == "/wp-content/plugins/%s/readme.txt" % PLUGINS[KIND] and not NO_README:
            return self._send(200, READMES[KEY], "text/plain")
        if rest == "/wp-admin/admin-ajax.php" and self.command == "POST":
            form = parse_qs(self.rfile.read(int(self.headers.get("Content-Length", 0))).decode())
            action = form.get("action", [""])[0]
            fixed = VERSION in ("2.5", "2.5.33")
            if not NO_AJAX and action == "relevanssi_live_search" and KIND == "lrs":
                # 2.5 drops has_password before the query, 2.4 hands it over
                return self._send(200, NONE if "has_password" in form and not fixed else HIT)
            if not NO_AJAX and action == "h5vp_ajax_handler" and KIND == "h5vp":
                message = "403 Forbidden" if fixed else "invalid request"
                return self._send(200, '{"success":false,"data":"%s"}' % message, "application/json")
            return self._send(400, "0")
        return self._send(404, "Not found")

    do_GET = _route
    do_POST = _route


if __name__ == "__main__":
    serve(Handler, HTTPServer)
