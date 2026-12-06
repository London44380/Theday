#!/usr/bin/env python3
"""Disposable local test server for Phppoint's demo recording. Fictitious
content only, 127.0.0.1, torn down right after recording."""
import http.server
import socketserver

PAGES = {
    "/": b"<html><body><a href='/index.php'>home</a> <a href='/admin/'>admin</a></body></html>",
    "/index.php": b"<html><body>welcome</body></html>",
    "/phpinfo.php": b"<html><body>PHP Version 8.1.2 (demo, fictitious)</body></html>",
    "/admin/": b"<html><body><a href='/admin/login.php'>login</a></body></html>",
    "/admin/login.php": b"<html><body><form>fake login form</form></body></html>",
    "/config.php.bak": b"<?php // fictitious demo backup file, no real secret\n$db='demo';",
    "/wp-login.php": b"<html><body>fictitious wp-login placeholder</body></html>",
}


class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = PAGES.get(self.path)
        self.send_response(200 if body else 404)
        self.send_header("Content-Type", "text/html")
        self.end_headers()
        self.wfile.write(body or b"Not Found")

    def log_message(self, fmt, *args):
        pass


with socketserver.TCPServer(("127.0.0.1", 8093), H) as httpd:
    httpd.serve_forever()
