"""Vercel Serverless entrypoint for Threatix AI FastAPI backend."""

from pathlib import Path
import sys
from urllib.parse import parse_qs, urlencode

_ROOT = Path(__file__).resolve().parent.parent
_BACKEND = _ROOT / "backend"
if str(_BACKEND) not in sys.path:
    sys.path.insert(0, str(_BACKEND))

from app.main import app as _fastapi_app  # noqa: E402


async def app(scope, receive, send):
    """Restore original /api/* path when Vercel rewrites to /api/index.py."""
    if scope.get("type") == "http" and scope.get("path") == "/api/index.py":
        raw_qs = scope.get("query_string", b"").decode("utf-8", errors="ignore")
        params = parse_qs(raw_qs, keep_blank_values=True)
        orig_path_list = params.pop("__path", None)
        if orig_path_list and orig_path_list[0]:
            scope = dict(scope)
            scope["path"] = orig_path_list[0]
            scope["raw_path"] = orig_path_list[0].encode("utf-8")
            scope["query_string"] = urlencode(params, doseq=True).encode("utf-8")
    await _fastapi_app(scope, receive, send)
