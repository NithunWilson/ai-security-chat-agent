import httpx
from fastapi import Request
from fastapi.responses import Response

DVWA_URL = "http://127.0.0.1:42001"

# Headers that must not be forwarded (hop-by-hop)
HOP_HEADERS = {
    "content-encoding",
    "transfer-encoding",
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailers",
    "upgrade",
}

# Single shared httpx client (no cookie jar — we forward the browser's cookies directly)
_client: httpx.AsyncClient | None = None


async def _get_client() -> httpx.AsyncClient:
    global _client
    if _client is None or _client.is_closed:
        # trust_env=False prevents httpx picking up system proxies.
        # No cookie jar here — browser cookies are passed via headers as-is.
        _client = httpx.AsyncClient(
            follow_redirects=False,  # Let the browser handle redirects so it stays on :9000
            trust_env=False,
        )
    return _client


async def shutdown_client():
    """Call on app shutdown to cleanly close the shared HTTP client."""
    global _client
    if _client and not _client.is_closed:
        await _client.aclose()
        _client = None


async def forward_request(request: Request, body: bytes):

    url = f"{DVWA_URL}{request.url.path}"

    if request.url.query:
        url += f"?{request.url.query}"

    # Forward all headers except hop-by-hop and host.
    # Critically this includes the browser's Cookie header (PHPSESSID + security level)
    # so DVWA validates user_token against the correct server-side session.
    headers = {
        k: v for k, v in request.headers.items()
        if k.lower() not in ("host", *HOP_HEADERS)
    }

    client = await _get_client()

    resp = await client.request(
        request.method,
        url,
        headers=headers,
        content=body,
    )

    response_headers = {
        k: v for k, v in resp.headers.items()
        if k.lower() not in HOP_HEADERS
    }

    # If DVWA redirects (302), rewrite the Location header so the browser
    # stays on the proxy (:9000) instead of going directly to :42001
    if "location" in response_headers:
        location = response_headers["location"]
        if DVWA_URL in location:
            response_headers["location"] = location.replace(
                DVWA_URL,
                f"http://{request.headers.get('host', '127.0.0.1:9000')}"
            )

    return Response(
        content=resp.content,
        status_code=resp.status_code,
        headers=response_headers,
    )
