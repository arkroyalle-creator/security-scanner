"""Minimal non-destructive local mock HTTP target for scanner worker E2E testing."""

from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class MockTargetHandler(BaseHTTPRequestHandler):
    """Deterministic HTTP handler with intentionally weak security headers."""

    server_version = "MockServer/1.0"
    sys_version = ""

    def do_GET(self) -> None:
        if self.path == "/":
            body = b"<html><head><title>Mock Target</title></head><body>Mock Target OK</body></html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Powered-By", "MockFramework/1.0")
            self.send_header("Set-Cookie", "sid=demo_session_value; Path=/")
            self.send_header("Access-Control-Allow-Origin", "*")
            self.end_headers()
            self.wfile.write(body)
            return

        if self.path == "/robots.txt":
            body = b"User-agent: *\nDisallow: /admin\n"
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        if self.path == "/health":
            body = b'{"status": "ok"}'
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        if self.path == "/openapi.json":
            body = (
                b'{"openapi": "3.1.0", '
                b'"info": {"title": "Mock API", "version": "1.0.0"}, '
                b'"paths": {"/health": {"get": {}}}}'
            )
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        body = b"Not Found"
        self.send_response(404)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format: str, *args: object) -> None:
        return


def main() -> None:
    server = ThreadingHTTPServer(("0.0.0.0", 8080), MockTargetHandler)
    server.serve_forever()


if __name__ == "__main__":
    main()
