# Ghydra HTTP Client (`ghydra/client`)

## Overview
Synchronous HTTP client, exception hierarchy, and response models communicating with the Ghidra plugin REST API.

## Interface
<details>
<summary>Expand interface (13 items)</summary>

- [ghydra/client/__init__.py:__all__] re-exports GhidraHTTPClient, GhidraInstance, GhidraError, GhidraConnectionError, GhidraAPIError, GhidraConfigError
- [ghydra/client/exceptions.py:GhidraError] base Exception subclass for Ghidra errors
- [ghydra/client/exceptions.py:GhidraConnectionError] GhidraError subclass for connection/transport errors
- [ghydra/client/exceptions.py:GhidraAPIError] GhidraError subclass initialized with (message: str, code: str = "UNKNOWN"), exposing .code and .message
- [ghydra/client/exceptions.py:GhidraConfigError] GhidraError subclass for configuration errors
- [ghydra/client/models.py:GhidraInstance] dataclass(port: int, host: str, url: str, project: Optional[str] = None, file: Optional[str] = None, plugin_version: Optional[str] = None, api_version: Optional[int] = None) with __str__()
- [ghydra/client/http_client.py:GhidraHTTPClient] __init__(host: str = "localhost", port: int = 8192, timeout: int = 900, session: Optional[requests.Session] = None, dry_run: bool = False)
- [ghydra/client/http_client.py:GhidraHTTPClient.get] get(endpoint: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]
- [ghydra/client/http_client.py:GhidraHTTPClient.post] post(endpoint: str, data: Optional[Dict[str, Any]] = None, json_data: Optional[Dict[str, Any]] = None, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]
- [ghydra/client/http_client.py:GhidraHTTPClient.patch] patch(endpoint: str, data: Optional[Dict[str, Any]] = None, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]
- [ghydra/client/http_client.py:GhidraHTTPClient.put] put(endpoint: str, data: Optional[Dict[str, Any]] = None, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]
- [ghydra/client/http_client.py:GhidraHTTPClient.delete] delete(endpoint: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]
- [ghydra/client/http_client.py:GhidraHTTPClient.close] close() and context manager methods __enter__()/__exit__()

</details>

## Invariants
- [ghydra/client/http_client.py:GhidraHTTPClient.__init__] constructs base_url as f"http://{host}:{port}" and mounts HTTPAdapter(max_retries=Retry(total=3, backoff_factor=0.5, status_forcelist=[502, 503, 504], allowed_methods=["GET", "POST", "PATCH", "PUT", "DELETE"]), pool_connections=10, pool_maxsize=20) on http:// and https:// when session is None
- [ghydra/client/http_client.py:GhidraHTTPClient._auth_headers] includes Authorization: Bearer <token> only when stripped GHYDRA_AUTH_TOKEN is non-empty
- [ghydra/client/http_client.py:GhidraHTTPClient._dry_run] when dry_run is True, post/patch/put/delete never send HTTP requests and return {"success": True, "dry_run": True, "result": ...} with payload JSON truncated to 400 chars and no auth_token included
- [ghydra/client/http_client.py:GhidraHTTPClient.get] all HTTP methods join base_url + "/" with endpoint.lstrip("/") and attach Accept: application/json and X-Request-ID: cli-<epoch_ms> (plus Content-Type: application/json on patch/put)
- [ghydra/client/http_client.py:GhidraHTTPClient._handle_response] requires HTTP status < 400, JSON object (dict) body, and truthy data.get("success", False); raises GhidraAPIError on HTTP >= 400, non-dict JSON (INVALID_FORMAT), or falsy success, and GhidraConnectionError on non-JSON body or RequestException/Timeout/ConnectionError

## Side Effects
<details>
<summary>Expand side effects (7 items)</summary>

- [ghydra/client/http_client.py:GhidraHTTPClient.__init__] reads os.environ.get("GHYDRA_AUTH_TOKEN") and allocates a requests.Session when session is None
- [ghydra/client/http_client.py:GhidraHTTPClient.get] performs outbound HTTP GET network I/O via self.session
- [ghydra/client/http_client.py:GhidraHTTPClient.post] performs outbound HTTP POST network I/O via self.session unless dry_run is True
- [ghydra/client/http_client.py:GhidraHTTPClient.patch] performs outbound HTTP PATCH network I/O via self.session unless dry_run is True
- [ghydra/client/http_client.py:GhidraHTTPClient.put] performs outbound HTTP PUT network I/O via self.session unless dry_run is True
- [ghydra/client/http_client.py:GhidraHTTPClient.delete] performs outbound HTTP DELETE network I/O via self.session unless dry_run is True
- [ghydra/client/http_client.py:GhidraHTTPClient.close] closes self.session (also called by __exit__)

</details>

## Verification
- Run: `python3 run_tests.py --no-ghidra`
