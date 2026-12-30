"""Minimal non-destructive local mock HTTP target for scanner worker E2E testing."""

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

_INDEX_HTML = (
    b"<!DOCTYPE html>\n"
    b'<html lang="en">\n'
    b"<head>\n"
    b'  <meta charset="utf-8" />\n'
    b"  <title>Acme Security Demo Portal</title>\n"
    b'  <meta name="generator" content="Next.js 15" />\n'
    b"</head>\n"
    b"<body>\n"
    b"  <h1>Acme Security Demo Portal</h1>\n"
    b"  <p>Mock Target OK</p>\n"
    b'  <script id="__NEXT_DATA__" type="application/json">'
    b'{"page":"/","buildId":"demo"}'
    b"</script>\n"
    b'  <script src="/static/app.js"></script>\n'
    b"</body>\n"
    b"</html>\n"
)

_APP_JS = (
    b"/* Acme Security Demo Portal client bundle (non-sensitive mock routes only) */\n"
    b"async function loadPortalTelemetry() {\n"
    b'  await fetch("/api/v1/internal/status");\n'
    b'  await fetch("/api/v1/reports/export");\n'
    b"}\n"
    b"//# sourceMappingURL=app.js.map\n"
)

_APP_JS_MAP = json.dumps(
    {
        "version": 3,
        "file": "app.js",
        "sources": ["src/dashboard.ts"],
        "names": [],
        "mappings": "AAAA",
    }
).encode("utf-8")


class MockTargetHandler(BaseHTTPRequestHandler):
    """Deterministic HTTP handler with intentionally weak security headers."""

    server_version = "MockServer/1.0"
    sys_version = ""

    def do_GET(self) -> None:
        if self.path == "/":
            body = _INDEX_HTML
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("X-Powered-By", "MockFramework/1.0")
            self.send_header("Set-Cookie", "sid=demo_session_value; Path=/")
            self.send_header("Access-Control-Allow-Origin", "*")
            self.end_headers()
            self.wfile.write(body)
            return

        if self.path == "/static/app.js":
            body = _APP_JS
            self.send_response(200)
            self.send_header("Content-Type", "application/javascript; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return

        if self.path == "/static/app.js.map":
            body = _APP_JS_MAP
            self.send_response(200)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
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
