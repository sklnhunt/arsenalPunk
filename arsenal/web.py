"""The few HTTP requests arsenal makes itself instead of a tool: fetching script
files for the JavaScript passes, and asking known paths for a directory listing.
Each is a plain GET to one in-scope URL, with the request rate of the profile."""
from __future__ import annotations

import ssl
import urllib.error
import urllib.request

from . import __version__

USER_AGENT = f"arsenal/{__version__}"


class OutOfScope(ValueError):
    """A request was asked for outside the engagement's scope. Raised before
    anything is sent."""


class _InScopeRedirects(urllib.request.HTTPRedirectHandler):
    """Follows a redirect only when the engagement's scope allows the target."""

    def __init__(self, allows):
        self._allows = allows
        super().__init__()

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        if not self._allows(newurl):
            raise urllib.error.HTTPError(newurl, code, "redirects out of scope", headers, fp)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _opener(eng):
    # ProxyHandler({}): straight to the target, whatever http_proxy says. The
    # certificate is not checked: pentest targets are forever on self-signed ones,
    # and the file is read, not trusted.
    tls = ssl.create_default_context()
    tls.check_hostname = False
    tls.verify_mode = ssl.CERT_NONE
    return urllib.request.build_opener(
        urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=tls),
        _InScopeRedirects(eng.scope.allows))


def get(eng, url: str, limit: int | None = None, timeout: int = 20) -> tuple[bytes, str]:
    """GET `url`. Returns (the body, or its first `limit` bytes; the URL that
    answered). Raises HTTPError for an error status — and for a redirect that
    leaves the scope — and URLError or OSError when nothing answers.
    The scope is checked here, before the request, and not only where the caller
    built its list: whatever else is missed, nothing of arsenal's own is sent
    outside the engagement."""
    body, answered, _ = fetch(eng, url, limit, timeout)
    return body, answered


def fetch(eng, url: str, limit: int | None = None, timeout: int = 20) -> tuple[bytes, str, str]:
    """As `get`, and third what it was served as: the content type without its
    parameters, in lower case (`text/html`)."""
    if not eng.scope.allows(url):
        raise OutOfScope(f"{url} is outside the scope of this engagement")
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with _opener(eng).open(req, timeout=timeout) as resp:
        served = (resp.headers.get("Content-Type") or "").split(";")[0].strip().lower()
        return (resp.read() if limit is None else resp.read(limit), resp.geturl(), served)
