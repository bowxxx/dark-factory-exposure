from __future__ import annotations

import json
import re
import sys
import traceback
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

from .models import ID_RE, ApiError, validation_error
from .store import ExposureStore

LIMIT_RE = re.compile(r"-?[0-9]+")
MAX_BODY_BYTES = 64 * 1024 * 1024


class ExposureHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True
    daemon_threads = True
    request_queue_size = 256

    def __init__(self, server_address: tuple[str, int], store: ExposureStore) -> None:
        self.store = store
        super().__init__(server_address, ExposureRequestHandler)


class ExposureRequestHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    disable_nagle_algorithm = True

    def log_message(self, format: str, *args: Any) -> None:
        return None

    def _send_json(self, status_code: int, body: Any) -> None:
        payload = json.dumps(body, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(payload)

    def _send_204(self) -> None:
        self.send_response(204)
        self.end_headers()

    def _read_body(self) -> bytes:
        te = (self.headers.get("Transfer-Encoding") or "").lower()
        if "chunked" in te:
            chunks: list[bytes] = []
            total = 0
            while True:
                line = self.rfile.readline(65536)
                if not line:
                    raise validation_error("Unexpected EOF in chunked body")
                size_str = line.split(b";", 1)[0].strip()
                try:
                    size = int(size_str, 16)
                except ValueError as exc:
                    raise validation_error("Invalid chunk size") from exc
                if size < 0 or total + size > MAX_BODY_BYTES:
                    raise validation_error("Request body too large or invalid")
                if size == 0:
                    while True:
                        trailer = self.rfile.readline(65536)
                        if trailer in (b"\r\n", b"\n", b""):
                            break
                    break
                data = self.rfile.read(size)
                if len(data) != size:
                    raise validation_error("Truncated chunk data")
                chunks.append(data)
                total += size
                crlf = self.rfile.read(2)
                if crlf not in (b"\r\n", b"\n"):
                    raise validation_error("Invalid chunk terminator")
            return b"".join(chunks)

        cl_raw = self.headers.get("Content-Length")
        if cl_raw is None:
            return b""
        try:
            cl = int(cl_raw)
        except ValueError as exc:
            raise validation_error("Invalid Content-Length") from exc
        if cl < 0 or cl > MAX_BODY_BYTES:
            raise validation_error("Invalid Content-Length")
        if cl == 0:
            return b""
        data = self.rfile.read(cl)
        if len(data) != cl:
            raise validation_error("Truncated request body")
        return data

    def _get_idempotency_key(self) -> tuple[str | None, bool]:
        vals = self.headers.get_all("Idempotency-Key")
        if vals is None or len(vals) != 1:
            return None, False
        key = vals[0]
        if not (1 <= len(key) <= 200):
            return None, False
        return key, True

    def do_GET(self) -> None:
        self._handle_request("GET")

    def do_POST(self) -> None:
        self._handle_request("POST")

    def do_PUT(self) -> None:
        self._handle_request("PUT")

    def do_DELETE(self) -> None:
        self._handle_request("DELETE")

    def do_PATCH(self) -> None:
        self._handle_request("PATCH")

    def do_HEAD(self) -> None:
        self._handle_request("HEAD")

    def _handle_request(self, method: str) -> None:
        store: ExposureStore = self.server.store  # type: ignore[attr-defined]
        raw_bytes = b""
        try:
            if method == "POST":
                raw_bytes = self._read_body()
            elif method not in ("GET", "HEAD"):
                cl_raw = self.headers.get("Content-Length")
                if cl_raw and cl_raw.isdigit() and int(cl_raw) > 0:
                    self.rfile.read(min(int(cl_raw), MAX_BODY_BYTES))

            parsed_url = urllib.parse.urlsplit(self.path)
            raw_path = parsed_url.path
            segments = [urllib.parse.unquote(seg) for seg in raw_path.split("/")]
            auth_header = self.headers.get("Authorization")

            # Health
            if method in ("GET", "HEAD") and raw_path == "/health":
                self._send_json(200, {"status": "ok"})
                return

            # Test endpoints
            if raw_path == "/_test/reset" and method == "POST":
                store.reset(raw_bytes)
                self._send_204()
                return

            if raw_path == "/_test/export" and method == "GET":
                doc = store.export_state()
                self._send_json(200, doc)
                return

            if raw_path == "/_test/import" and method == "POST":
                store.import_state(raw_bytes)
                self._send_204()
                return

            # Tokens
            if raw_path == "/tokens" and method == "POST":
                idem_key, idem_valid = self._get_idempotency_key()
                status, body = store.post_tokens(auth_header, idem_key, idem_valid, raw_bytes)
                self._send_json(status, body)
                return

            # Releases
            if raw_path == "/releases" and method == "POST":
                idem_key, idem_valid = self._get_idempotency_key()
                status, body = store.post_releases(auth_header, idem_key, idem_valid, raw_bytes)
                self._send_json(status, body)
                return

            # Advisories
            if raw_path == "/advisories" and method == "POST":
                idem_key, idem_valid = self._get_idempotency_key()
                status, body = store.post_advisories(auth_header, idem_key, idem_valid, raw_bytes)
                self._send_json(status, body)
                return

            if len(segments) == 3 and segments[1] == "advisories" and segments[2] != "" and method == "GET":
                body = store.get_advisory(auth_header, segments[2])
                self._send_json(200, body)
                return

            if (
                len(segments) == 4
                and segments[1] == "advisories"
                and segments[2] != ""
                and segments[3] == "exploited"
                and method == "POST"
            ):
                idem_key, idem_valid = self._get_idempotency_key()
                status, body = store.post_advisory_exploited(
                    auth_header, segments[2], idem_key, idem_valid, raw_bytes
                )
                self._send_json(status, body)
                return

            # Deployments
            if len(segments) == 3 and segments[1] == "deployments" and segments[2] != "" and method == "GET":
                body = store.get_deployment(auth_header, segments[2])
                self._send_json(200, body)
                return

            if (
                len(segments) == 4
                and segments[1] == "deployments"
                and segments[2] != ""
                and segments[3] == "scans"
                and method == "POST"
            ):
                idem_key, idem_valid = self._get_idempotency_key()
                status, body = store.post_deployment_scans(
                    auth_header, segments[2], idem_key, idem_valid, raw_bytes
                )
                self._send_json(status, body)
                return

            if (
                len(segments) == 4
                and segments[1] == "deployments"
                and segments[2] != ""
                and segments[3] == "changes"
                and method == "POST"
            ):
                idem_key, idem_valid = self._get_idempotency_key()
                status, body = store.post_deployment_changes(
                    auth_header, segments[2], idem_key, idem_valid, raw_bytes
                )
                self._send_json(status, body)
                return

            # Exposures
            if raw_path == "/exposures" and method == "GET":
                qs = urllib.parse.parse_qs(parsed_url.query, keep_blank_values=True)
                dep_vals = qs.get("deployment_id")
                dep_filter: str | None = None
                if dep_vals is not None and len(dep_vals) == 1:
                    dep_filter = dep_vals[0]

                parsed_limit = 100
                parsed_after: tuple[str, str] | None = None

                # Parse limit/after lazily inside validate_query_fn so 401/403/404 take precedence
                if "limit" in qs and len(qs["limit"]) == 1 and LIMIT_RE.fullmatch(qs["limit"][0]):
                    val = int(qs["limit"][0])
                    if 1 <= val <= 500:
                        parsed_limit = val

                if "after" in qs and len(qs["after"]) == 1:
                    parts = qs["after"][0].split("/")
                    if len(parts) == 2 and ID_RE.fullmatch(parts[0]) and ID_RE.fullmatch(parts[1]):
                        parsed_after = (parts[0], parts[1])

                def validate_query() -> None:
                    unknown = set(qs.keys()) - {"deployment_id", "limit", "after"}
                    if unknown:
                        raise validation_error(f"Unknown query parameters: {', '.join(sorted(unknown))}")
                    for k, vals in qs.items():
                        if len(vals) != 1:
                            raise validation_error(f"Duplicate query parameter: {k}")
                    if "limit" in qs:
                        raw_lim = qs["limit"][0]
                        if not LIMIT_RE.fullmatch(raw_lim):
                            raise validation_error("limit must be an integer from 1 to 500")
                        lim = int(raw_lim)
                        if not (1 <= lim <= 500):
                            raise validation_error("limit must be between 1 and 500")
                    if "after" in qs:
                        parts = qs["after"][0].split("/")
                        if (
                            len(parts) != 2
                            or not ID_RE.fullmatch(parts[0])
                            or not ID_RE.fullmatch(parts[1])
                        ):
                            raise validation_error("after must be <deployment_id>/<advisory_id>")

                body = store.get_exposures(
                    auth_header, dep_filter, parsed_limit, parsed_after, validate_query
                )
                self._send_json(200, body)
                return

            # Plans
            if raw_path == "/plans" and method == "POST":
                idem_key, idem_valid = self._get_idempotency_key()
                status, body = store.post_plans(auth_header, idem_key, idem_valid, raw_bytes)
                self._send_json(status, body)
                return

            # Summary
            if raw_path == "/summary" and method == "GET":
                body = store.get_summary(auth_header)
                self._send_json(200, body)
                return

            raise ApiError(404, "not_found", f"Route not found: {method} {raw_path}")

        except ApiError as err:
            self._send_json(err.status_code, err.to_dict())
        except BrokenPipeError:
            return
        except Exception:
            traceback.print_exc(file=sys.stderr)
            self._send_json(
                500,
                {"error": {"code": "internal_error", "message": "Internal server error"}},
            )
