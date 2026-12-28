"""Small pages served by the API. Each is one file with its own style and script, and may load nothing else."""
import base64
import hashlib
from pathlib import Path

from fastapi.responses import HTMLResponse


def _hash(page: str, tag: str) -> str:
    code = page.split(f"<{tag}>", 1)[1].split(f"</{tag}>", 1)[0]
    return "'sha256-" + base64.b64encode(hashlib.sha256(code.encode()).digest()).decode() + "'"


def load(name: str) -> HTMLResponse:
    page = (Path(__file__).resolve().parent / name).read_text(encoding="utf-8")
    return HTMLResponse(page, headers={
        "Content-Security-Policy": (
            f"default-src 'none'; connect-src 'self'; script-src {_hash(page, 'script')}; style-src {_hash(page, 'style')}; "
            "form-action 'none'; base-uri 'none'; frame-ancestors 'none'"
        ),
        "Cache-Control": "no-store",
        "Referrer-Policy": "no-referrer",
        "X-Content-Type-Options": "nosniff",
    })
