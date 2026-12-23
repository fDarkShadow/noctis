#!/usr/bin/env python3
"""Version files of commercial WordPress themes and plugins (static pages only).

WPPREM_PRODUCT: malmo | mrseo | hitek | blocksy-pro | wcpf | idpay | ppv | perfmatters | nf-uploads | pearl | cleantalk | golo | gf-bookings | betterdocs-pro | sps | testimonial-pro | slider-pro | betterdocs-pro-lfi | moderno | elessi
WPPREM_MODE:    vuln | patched
WPPREM_VARIANT: "" | bom (old cleantalk header) | other (same paths, another product) | assets (no readme) | changelog (no readme)
WPPREM_PREFIX:  WordPress sub-directory, e.g. /wordpress
"""
import os
from http.server import BaseHTTPRequestHandler, HTTPServer
from mocklib import serve

PRODUCT = os.environ.get("WPPREM_PRODUCT", "malmo")
VULN = os.environ.get("WPPREM_MODE", "patched") == "vuln"
VARIANT = os.environ.get("WPPREM_VARIANT", "")
PREFIX = os.environ.get("WPPREM_PREFIX", "")

# product -> (vulnerable version, fixed version)
VERSIONS = {"malmo": ("2.2", "2.3"), "mrseo": ("2.0", "2.1"), "hitek": ("1.8.2", "1.8.3"),
            "blocksy-pro": ("2.1.28", "2.1.29"), "wcpf": ("2.0.5", "2.0.6"),
            "perfmatters": ("2.6.4", "2.6.5"), "nf-uploads": ("3.3.29", "3.3.30"), "pearl": ("3.4.10", "3.4.11"),
            "idpay": ("2.2.5", "2.2.6"), "ppv": ("7.3.23", "7.3.24"),
            "cleantalk": ("2.184", "2.185"), "golo": ("1.7.4", "1.7.5"),
            "gf-bookings": ("2.5.9", "2.6"), "betterdocs-pro": ("3.7.0", "3.7.1"),
            "sps": ("4.0.1", "4.0.2"), "testimonial-pro": ("3.2.4", "3.2.5"), "slider-pro": ("3.5.2", "3.5.3"),
            "betterdocs-pro-lfi": ("3.8.0", "3.8.1"), "moderno": ("1.42", "1.43"), "elessi": ("6.6.4.2", "6.6.5")}
# paid plugins read from readme.txt, else from their asset version: slug, readme title, asset path
ASSET_PLUGINS = {"gf-bookings": ("gf-bookings-premium", "Gravity Bookings", "assets/js/booking.js"),
                 "betterdocs-pro": ("betterdocs-pro", "BetterDocs Pro", "assets/public/js/betterdocs-pro.js"),
                 "sps": ("smart-post-show-pro", "Smart Post Show Pro", "public/assets/js/scripts.min.js"),
                 "testimonial-pro": ("testimonial-pro", "Real Testimonials Pro", "Frontend/assets/js/sp-scripts.min.js"),
                 "slider-pro": ("woo-product-slider-pro", "Product Slider for WooCommerce Pro", "Frontend/assets/js/scripts.min.js"),
                 "betterdocs-pro-lfi": ("betterdocs-pro", "BetterDocs Pro", "assets/public/js/betterdocs-pro.js")}
READMES = {"idpay": ("woo-idpay-gateway", "IDPay Payment Gateway for Woocommerce"),
           "ppv": ("ppv-live-webcams", "Paid Videochat Turnkey Site &#8211; HTML5 PPV Live Webcams")}
THEMES = {"malmo": ("malmo", "Malmö"), "mrseo": ("mrseo", "Mr. SEO"), "hitek": ("xts-hitek", "Hitek"),
          "moderno": ("moderno", "Moderno"),
          "elessi": ("elessi-theme", "Elessi Theme")}
VERSION = VERSIONS[PRODUCT][0 if VULN else 1]


def files():
    if PRODUCT in THEMES:
        slug, name = THEMES[PRODUCT]
        if VARIANT == "other":
            name = "Twenty Twenty-Four"
        css = "/*\nTheme Name: %s\nAuthor: Example\nVersion: %s\n*/\n" % (name, VERSION)
        return {"/wp-content/themes/%s/style.css" % slug: css}
    if PRODUCT in READMES:
        slug, name = READMES[PRODUCT]
        if VARIANT == "other":
            name = "Another Plugin"
        # the shipped IDPay readme.txt starts with a UTF-8 BOM
        bom = "\ufeff" if PRODUCT == "idpay" else ""
        readme = bom + "=== %s ===\nContributors: example\nStable tag: %s\n" % (name, VERSION)
        return {"/wp-content/plugins/%s/readme.txt" % slug: readme}
    if PRODUCT in ASSET_PLUGINS:
        slug, name, asset = ASSET_PLUGINS[PRODUCT]
        base = "/wp-content/plugins/%s/" % slug
        if VARIANT == "other":
            name = "Another Plugin"
            return {base + "readme.txt": "=== %s ===\nStable tag: %s\n" % (name, VERSION)}
        if VARIANT == "libs":
            return {"/": '<script src="%sassets/vendor/swiper/swiper.min.js?ver=%s"></script>' % (base, VERSION)}
        page = '<html><script src="%s%s?ver=%s"></script></html>' % (base, asset, VERSION)
        if VARIANT == "assets":
            return {"/": page}
        return {base + "readme.txt": "=== %s ===\nStable tag: %s\n" % (name, VERSION), "/": page}
    if PRODUCT == "blocksy-pro":
        base = "/wp-content/plugins/blocksy-companion-pro/"
        if VARIANT == "other":
            # free plugin only: its own directory, never reported
            free = "/wp-content/plugins/blocksy-companion/"
            return {free + "readme.txt": "=== Blocksy Companion ===\nStable tag: 2.1.28\n",
                    "/": '<link href="%sstatic/bundle/main.min.css?ver=2.1.28">' % free}
        link = '<html><link rel="stylesheet" href="%s%sstatic/bundle/main.min.css?ver=%s" /></html>' % (PREFIX, base, VERSION)
        if VARIANT == "assets":
            return {"/": link}
        return {base + "readme.txt": "=== Blocksy Companion ===\nStable tag: %s\n" % VERSION, "/": link}
    if PRODUCT == "pearl":
        name = "Pearl Child" if VARIANT == "other" else "Pearl"
        css = "/*\nTheme Name: %s\nAuthor: StylemixThemes\nVersion: %s\n*/\n" % (name, VERSION)
        return {"/wp-content/themes/pearl/style.css": css}
    if PRODUCT == "cleantalk":
        # header of the shipped readme.txt
        name, who = "Security Plugin, Firewall & Malware Scanner with Auto Removal", "glomberg, alexandergull, sergefcleantalk"
        if VARIANT == "other":
            name, who = "Another Security Plugin", "example"
        bom = ""
        if VARIANT == "bom":
            # releases up to 2.160 ship a UTF-8 BOM, the oldest ones another author
            bom, name, who = "\ufeff", "Security & Malware scan by CleanTalk", "shagimuratov"
        readme = bom + "=== %s ===\nContributors: %s\nStable tag: %s\n" % (name, who, VERSION)
        return {"/wp-content/plugins/security-malware-firewall/readme.txt": readme}
    if PRODUCT == "golo":
        name = "Another Plugin" if VARIANT == "other" else "Golo Framework"
        readme = "=== %s ===\nStable tag: %s\n" % (name, VERSION)
        return {"/wp-content/plugins/golo-framework/readme.txt": readme}
    if PRODUCT == "nf-uploads":
        title = "Ninja Forms - Layout and Styles" if VARIANT == "other" else "Ninja Forms - File Uploads"
        readme = "=== %s ===\nStable tag: %s\n\n== Changelog ==\n\n= %s =\n* Fix.\n" % (title, VERSION, VERSION)
        return {"/wp-content/plugins/ninja-forms-uploads/readme.txt": readme}
    if PRODUCT == "perfmatters":
        base = "/wp-content/plugins/perfmatters/"
        if VARIANT == "other":
            return {base + "readme.txt": "=== Another Plugin ===\nStable tag: 1.0\n",
                    "/": '<script src="/wp-content/plugins/other/js/lazyload.min.js?ver=2.6.4"></script>'}
        page = '<html><script src="%s%svendor/instant-page/pminstantpage.min.js?ver=%s"></script></html>' % (PREFIX, base, VERSION)
        if VARIANT == "assets":
            return {"/": page}
        if VARIANT == "stale":
            # fixed readme behind a page cache that still links the old script
            page = '<html><script src="%svendor/instant-page/pminstantpage.min.js?ver=2.6.4"></script></html>' % base
        return {base + "readme.txt": "=== Perfmatters ===\nStable tag: %s\n" % VERSION, "/": page}
    base = "/wp-content/plugins/woocommerce-product-filters/"
    if VARIANT == "other":
        # same directory name, another publisher with a 1.x version
        return {base + "readme.txt": "=== Product Filters for WooCommerce ===\nContributors: woocommerce\nStable tag: 1.4.0\n",
                base + "changelog.txt": "*** Product Filters Changelog ***\n\n2021-04-12 - version 1.4.0\n"}
    log = "= %s =\nRelease date 13 January 2026\n\n* Fix: maintenance.\n" % VERSION
    if VARIANT == "changelog":
        return {base + "changelog.txt": log}
    return {base + "readme.txt": "=== WooCommerce Product Filters ===\nContributors: barn2media\nStable tag: %s\n" % VERSION,
            base + "changelog.txt": log}


FILES = files()


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        path = self.path.split("?", 1)[0]
        body = None
        if path.startswith(PREFIX + "/"):
            body = FILES.get(path[len(PREFIX):])
        data = (body if body is not None else "Not found").encode()
        self.send_response(200 if body is not None else 404)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    serve(Handler, HTTPServer)
