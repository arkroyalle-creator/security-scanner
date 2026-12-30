"""Pluggable PDF report object storage: Local filesystem & zero-dep SigV4 S3/R2 backend."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import os
import re
import shutil
import tempfile
import xml.etree.ElementTree as ET
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Protocol, runtime_checkable
from urllib.parse import quote, urlsplit
from uuid import UUID

import httpx
from fastapi import Depends

from app.core.config import Settings, get_app_settings

_CANONICAL_STORAGE_KEY_RE = re.compile(
    r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
    r"/[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\.pdf$"
)


def validate_report_storage_key(key: str) -> str:
    """Strictly validate a canonical '{org_uuid}/{scan_uuid}.pdf' key (anti-path-traversal)."""
    if not key or "\x00" in key or ".." in key or "\\" in key or key.startswith("/"):
        raise ValueError(f"Unsafe or malformed report storage key: {key!r}")
    if not _CANONICAL_STORAGE_KEY_RE.fullmatch(key):
        raise ValueError(
            f"Report storage key does not match canonical UUID/UUID.pdf format: {key!r}"
        )
    return key


@runtime_checkable
class ReportStorageBackend(Protocol):
    """Async pluggable report storage contract supporting Local and S3/R2 backends."""

    async def save_report(self, org_id: UUID, scan_id: UUID, pdf_bytes: bytes) -> str:
        """Persist PDF bytes and return canonical storage key."""

    async def read_report(self, storage_key: str) -> bytes | None:
        """Return stored PDF bytes for canonical storage_key, or None if missing."""

    async def delete_org_reports(self, org_id: UUID) -> int:
        """Delete all stored reports for org_id (INV-11) and return deleted count."""


class LocalReportStorage:
    """Path-traversal-hardened local filesystem report storage (default backend)."""

    def __init__(self, base_dir: Path | str) -> None:
        self._base_dir = Path(base_dir).resolve()

    def _safe_resolve(self, storage_key: str) -> Path:
        validated_key = validate_report_storage_key(storage_key)
        candidate = (self._base_dir / validated_key).resolve()
        if not candidate.is_relative_to(self._base_dir):
            raise ValueError(f"Path traversal blocked for storage key: {storage_key!r}")
        return candidate

    def _save_sync(self, org_id: UUID, scan_id: UUID, pdf_bytes: bytes) -> str:
        storage_key = validate_report_storage_key(f"{org_id}/{scan_id}.pdf")
        target_path = self._safe_resolve(storage_key)
        target_path.parent.mkdir(mode=0o750, parents=True, exist_ok=True)

        fd, tmp_name = tempfile.mkstemp(
            prefix=".report-",
            suffix=".tmp",
            dir=str(target_path.parent),
        )
        try:
            with os.fdopen(fd, "wb") as handle:
                handle.write(pdf_bytes)
                handle.flush()
                os.fsync(handle.fileno())
            os.chmod(tmp_name, 0o640)
            os.replace(tmp_name, target_path)
        except Exception:
            if os.path.exists(tmp_name):
                os.unlink(tmp_name)
            raise
        return storage_key

    def _read_sync(self, storage_key: str) -> bytes | None:
        target_path = self._safe_resolve(storage_key)
        if not target_path.is_file():
            return None
        return target_path.read_bytes()

    def _delete_org_sync(self, org_id: UUID) -> int:
        org_dir = (self._base_dir / str(org_id)).resolve()
        if not org_dir.is_relative_to(self._base_dir) or org_dir == self._base_dir:
            raise ValueError(f"Path traversal blocked for organization directory: {org_id}")
        if not org_dir.exists():
            return 0
        count = sum(1 for item in org_dir.rglob("*") if item.is_file())
        shutil.rmtree(org_dir)
        return count

    async def save_report(self, org_id: UUID, scan_id: UUID, pdf_bytes: bytes) -> str:
        return await asyncio.to_thread(self._save_sync, org_id, scan_id, pdf_bytes)

    async def read_report(self, storage_key: str) -> bytes | None:
        validate_report_storage_key(storage_key)
        return await asyncio.to_thread(self._read_sync, storage_key)

    async def delete_org_reports(self, org_id: UUID) -> int:
        return await asyncio.to_thread(self._delete_org_sync, org_id)


def _hmac_sha256(key: bytes, msg: str) -> bytes:
    return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()


def _sign_s3_v4_headers(
    *,
    method: str,
    url: str,
    body: bytes,
    access_key_id: str,
    secret_access_key: str,
    region: str,
    content_type: str | None = None,
    now_utc: datetime | None = None,
) -> dict[str, str]:
    """Compute AWS Signature Version 4 headers for path-style S3/R2 requests."""
    ts = now_utc if now_utc is not None else datetime.now(UTC)
    amz_date = ts.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = ts.strftime("%Y%m%d")

    parsed = urlsplit(url)
    host_header = parsed.netloc
    canonical_uri = quote(parsed.path or "/", safe="/-_.~")

    query_pairs: list[tuple[str, str]] = []
    if parsed.query:
        for part in parsed.query.split("&"):
            if "=" in part:
                k, v = part.split("=", 1)
                query_pairs.append((quote(k, safe="-_.~"), quote(v, safe="-_.~")))
            elif part:
                query_pairs.append((quote(part, safe="-_.~"), ""))
    query_pairs.sort()
    canonical_querystring = "&".join(f"{k}={v}" for k, v in query_pairs)

    payload_hash = hashlib.sha256(body).hexdigest()
    canonical_headers = (
        f"host:{host_header}\n"
        f"x-amz-content-sha256:{payload_hash}\n"
        f"x-amz-date:{amz_date}\n"
    )
    signed_headers = "host;x-amz-content-sha256;x-amz-date"
    canonical_request = "\n".join([
        method.upper(),
        canonical_uri,
        canonical_querystring,
        canonical_headers,
        signed_headers,
        payload_hash,
    ])

    algorithm = "AWS4-HMAC-SHA256"
    credential_scope = f"{date_stamp}/{region}/s3/aws4_request"
    string_to_sign = "\n".join([
        algorithm,
        amz_date,
        credential_scope,
        hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
    ])

    k_date = _hmac_sha256(f"AWS4{secret_access_key}".encode(), date_stamp)
    k_region = _hmac_sha256(k_date, region)
    k_service = _hmac_sha256(k_region, "s3")
    k_signing = _hmac_sha256(k_service, "aws4_request")
    signature = hmac.new(k_signing, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()

    headers: dict[str, str] = {
        "Host": host_header,
        "x-amz-date": amz_date,
        "x-amz-content-sha256": payload_hash,
        "Authorization": (
            f"{algorithm} Credential={access_key_id}/{credential_scope}, "
            f"SignedHeaders={signed_headers}, Signature={signature}"
        ),
    }
    if content_type:
        headers["Content-Type"] = content_type
    return headers


def _parse_list_objects_v2_xml(xml_bytes: bytes) -> tuple[list[str], str | None]:
    """Parse ListObjectsV2 XML keys and optional NextContinuationToken."""
    root = ET.fromstring(xml_bytes)  # noqa: S314
    keys: list[str] = []
    is_truncated = False
    next_token: str | None = None

    for elem in root.iter():
        tag = elem.tag.rsplit("}", 1)[-1]
        if tag == "Key" and elem.text:
            keys.append(elem.text.strip())
        elif tag == "IsTruncated" and elem.text:
            is_truncated = elem.text.strip().lower() == "true"
        elif tag == "NextContinuationToken" and elem.text:
            next_token = elem.text.strip()

    return (keys, next_token if is_truncated else None)


class S3CompatibleReportStorage:
    """Zero-dependency AWS SigV4 path-style S3/R2 report storage backend."""

    def __init__(
        self,
        *,
        endpoint_url: str,
        bucket: str,
        access_key_id: str,
        secret_access_key: str,
        region: str = "auto",
        timeout_seconds: float = 15.0,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        cleaned_endpoint = endpoint_url.strip().rstrip("/")
        if not cleaned_endpoint.startswith(("https://", "http://")):
            raise ValueError("S3_ENDPOINT_URL must start with 'https://' or 'http://'.")
        cleaned_bucket = bucket.strip().strip("/")
        if not cleaned_bucket:
            raise ValueError("S3_BUCKET must not be empty.")
        self._endpoint_url = cleaned_endpoint
        self._bucket = cleaned_bucket
        self._access_key_id = access_key_id.strip()
        self._secret_access_key = secret_access_key.strip()
        self._region = region.strip() or "auto"
        self._timeout = timeout_seconds
        self._transport = transport

    def _object_url(self, storage_key: str) -> str:
        validated = validate_report_storage_key(storage_key)
        return f"{self._endpoint_url}/{self._bucket}/{validated}"

    def _bucket_list_url(self, prefix: str, continuation_token: str | None = None) -> str:
        encoded_prefix = quote(prefix, safe="/-_.~")
        if continuation_token:
            encoded_token = quote(continuation_token, safe="-_.~")
            return (
                f"{self._endpoint_url}/{self._bucket}"
                f"?continuation-token={encoded_token}&list-type=2&prefix={encoded_prefix}"
            )
        return f"{self._endpoint_url}/{self._bucket}?list-type=2&prefix={encoded_prefix}"

    async def _request(
        self,
        method: str,
        url: str,
        *,
        body: bytes = b"",
        content_type: str | None = None,
    ) -> httpx.Response:
        headers = _sign_s3_v4_headers(
            method=method,
            url=url,
            body=body,
            access_key_id=self._access_key_id,
            secret_access_key=self._secret_access_key,
            region=self._region,
            content_type=content_type,
        )
        async with httpx.AsyncClient(
            timeout=self._timeout,
            follow_redirects=False,
            transport=self._transport,
        ) as client:
            return await client.request(method, url, content=body, headers=headers)

    async def save_report(self, org_id: UUID, scan_id: UUID, pdf_bytes: bytes) -> str:
        storage_key = validate_report_storage_key(f"{org_id}/{scan_id}.pdf")
        url = self._object_url(storage_key)
        resp = await self._request(
            "PUT",
            url,
            body=pdf_bytes,
            content_type="application/pdf",
        )
        if not (200 <= resp.status_code < 300):
            raise RuntimeError(f"S3 PUT report failed with HTTP {resp.status_code}.")
        return storage_key

    async def read_report(self, storage_key: str) -> bytes | None:
        url = self._object_url(storage_key)
        resp = await self._request("GET", url)
        if resp.status_code == 404:
            return None
        if not (200 <= resp.status_code < 300):
            raise RuntimeError(f"S3 GET report failed with HTTP {resp.status_code}.")
        return resp.content

    async def delete_org_reports(self, org_id: UUID) -> int:
        prefix = f"{org_id}/"
        deleted = 0
        continuation_token: str | None = None

        while True:
            list_url = self._bucket_list_url(prefix, continuation_token)
            list_resp = await self._request("GET", list_url)
            if list_resp.status_code == 404:
                return deleted
            if not (200 <= list_resp.status_code < 300):
                raise RuntimeError(f"S3 list objects failed with HTTP {list_resp.status_code}.")

            keys, continuation_token = _parse_list_objects_v2_xml(list_resp.content)
            for key in keys:
                if not key.startswith(prefix):
                    continue
                validated_key = validate_report_storage_key(key)
                del_resp = await self._request("DELETE", self._object_url(validated_key))
                if del_resp.status_code in (200, 204):
                    deleted += 1
                elif del_resp.status_code != 404:
                    raise RuntimeError(
                        f"S3 DELETE object failed with HTTP {del_resp.status_code}."
                    )

            if not continuation_token:
                break

        return deleted


def build_report_storage(settings: Settings) -> ReportStorageBackend:
    """Instantiate the configured ReportStorageBackend (local or S3/R2)."""
    if settings.report_storage_backend == "s3":
        if (
            not settings.s3_endpoint_url
            or not settings.s3_bucket
            or not settings.s3_access_key_id
            or not settings.s3_secret_access_key
        ):
            raise ValueError(
                "S3_ENDPOINT_URL, S3_BUCKET, S3_ACCESS_KEY_ID, and S3_SECRET_ACCESS_KEY "
                "are required when REPORT_STORAGE_BACKEND='s3'."
            )
        return S3CompatibleReportStorage(
            endpoint_url=settings.s3_endpoint_url,
            bucket=settings.s3_bucket,
            access_key_id=settings.s3_access_key_id,
            secret_access_key=settings.s3_secret_access_key,
            region=settings.s3_region,
        )
    return LocalReportStorage(Path(settings.effective_reports_dir))


def get_report_storage(
    settings: Annotated[Settings, Depends(get_app_settings)],
) -> ReportStorageBackend:
    """FastAPI dependency returning the configured ReportStorageBackend."""
    return build_report_storage(settings)
