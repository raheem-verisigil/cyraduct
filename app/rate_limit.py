"""
Shared rate limiter instance.

Lives in its own module so both main.py (which registers the exception
handler) and individual routers (which apply @limiter.limit(...) to
specific endpoints) can import it without a circular dependency.

Limits count per visitor. Behind a proxy the connection comes from the proxy,
so without the header every visitor would share a few counters.
"""
from slowapi import Limiter
from slowapi.util import get_remote_address

from . import config


def client_address(request) -> str:
    header = config.CLIENT_IP_HEADER
    return (header and request.headers.get(header)) or get_remote_address(request)

limiter = Limiter(key_func=client_address)
