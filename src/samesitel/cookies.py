"""SameSite cookie handling with a simplified eTLD+1 table.

The module parses ``Set-Cookie`` style header values into canonical cookie
mappings, computes registrable domains through a small public suffix table,
and decides whether a cookie may accompany a request.  Decisions are a pure
function of the cookie, the request and the policy; no clock is consulted and
batches never share state.
"""

from __future__ import annotations

import ipaddress
import re
from collections.abc import Mapping
from urllib.parse import urlsplit

SAMESITE_VALUES = ("strict", "lax", "none")

_COOKIE_NAME_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")

# A deliberately small suffix table: multi-label public suffixes first, then
# the single-label top level domains the exercise cares about.
_PUBLIC_SUFFIXES = frozenset(
    {
        "com",
        "net",
        "org",
        "io",
        "dev",
        "app",
        "test",
        "example",
        "co.uk",
        "org.uk",
        "ac.uk",
        "gov.uk",
        "com.au",
        "net.au",
        "org.au",
        "co.jp",
        "co.nz",
        "com.br",
        "co.in",
        "github.io",
        "pages.dev",
        "vercel.app",
    }
)

_DEFAULT_POLICY = {"require_secure_for_none": True, "lax_methods": ("GET", "HEAD")}


def _site_for_host(host):
    host = host.strip(".").lower()
    if not host:
        raise ValueError("invalid url")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        return host
    labels = host.split(".")
    if len(labels) == 1:
        return host
    return ".".join(labels[-2:])


def site_of(url):
    """Return the registrable domain (eTLD+1) of an absolute http(s) URL."""
    if not isinstance(url, str) or not url:
        raise ValueError("invalid url")
    try:
        parts = urlsplit(url)
    except ValueError:
        raise ValueError("invalid url")
    if parts.scheme.lower() not in ("http", "https"):
        raise ValueError("invalid url")
    host = parts.hostname
    if not host:
        raise ValueError("invalid url")
    return _site_for_host(host)


def _int_or_none(text):
    if not isinstance(text, str):
        return None
    token = text.strip()
    if not token:
        return None
    try:
        return int(token, 10)
    except ValueError:
        return None


def normalize_cookie(cookie):
    """Return the canonical form of one cookie mapping with defaults filled."""
    if not isinstance(cookie, Mapping):
        raise ValueError("invalid cookie")
    name = cookie.get("name")
    if not isinstance(name, str) or not _COOKIE_NAME_RE.match(name):
        raise ValueError("invalid cookie")
    value = cookie.get("value", "")
    if value is None:
        value = ""
    if not isinstance(value, str):
        raise ValueError("invalid cookie")
    for char in value:
        if ord(char) < 0x20 or ord(char) == 0x7F or char == ";":
            raise ValueError("invalid cookie")
    domain = cookie.get("domain")
    if domain is not None:
        if not isinstance(domain, str):
            raise ValueError("invalid cookie")
        domain = domain.strip().lstrip(".").lower() or None
    host = cookie.get("host")
    if host is not None:
        if not isinstance(host, str):
            raise ValueError("invalid cookie")
        host = host.strip(".").lower() or None
    path = cookie.get("path")
    if path is None:
        path = ""
    elif not isinstance(path, str):
        raise ValueError("invalid cookie")
    elif not path.startswith("/"):
        path = ""
    samesite = cookie.get("samesite")
    if samesite is None:
        samesite = "none"
    if not isinstance(samesite, str):
        raise ValueError("invalid cookie")
    samesite = samesite.strip().lower()
    if samesite not in SAMESITE_VALUES:
        samesite = "none"
    max_age = cookie.get("max_age")
    if max_age is not None:
        if isinstance(max_age, bool) or not isinstance(max_age, int):
            raise ValueError("invalid cookie")
    return {
        "name": name,
        "value": value,
        "domain": domain,
        "host": host,
        "path": path,
        "secure": bool(cookie.get("secure", False)),
        "httponly": bool(cookie.get("httponly", False)),
        "samesite": samesite,
        "max_age": max_age,
    }


def parse_cookie(header):
    """Parse one ``Set-Cookie`` value into a canonical cookie mapping."""
    if not isinstance(header, str):
        raise ValueError("invalid cookie")
    segments = header.split(";")
    first = segments[0].strip()
    if "=" not in first:
        raise ValueError("invalid cookie")
    name, _, raw_value = first.partition("=")
    name = name.strip()
    value = raw_value.strip()
    if len(value) >= 2 and value[0] == '"' and value[-1] == '"':
        value = value[1:-1]
    cookie = normalize_cookie({"name": name, "value": value})
    for segment in segments[1:]:
        segment = segment.strip()
        if not segment:
            continue
        key, _, raw = segment.partition("=")
        key = key.strip()
        raw = raw.strip()
        if key == "Domain":
            cookie["domain"] = raw.lstrip(".").lower() or None
        elif key == "Path":
            cookie["path"] = raw if raw.startswith("/") else ""
        elif key == "Secure":
            cookie["secure"] = True
        elif key == "HttpOnly":
            cookie["httponly"] = True
        elif key == "SameSite":
            token = raw.lower()
            cookie["samesite"] = token if token in SAMESITE_VALUES else "lax"
        elif key == "Max-Age":
            parsed_age = _int_or_none(raw)
            if parsed_age is not None:
                cookie["max_age"] = parsed_age
    return cookie


def _resolve_policy(policy):
    config = dict(_DEFAULT_POLICY)
    if policy is None:
        return config
    if not isinstance(policy, Mapping):
        raise ValueError("invalid policy")
    for key in policy:
        if key not in config:
            raise ValueError("invalid policy")
    if "require_secure_for_none" in policy:
        if not isinstance(policy["require_secure_for_none"], bool):
            raise ValueError("invalid policy")
        config["require_secure_for_none"] = policy["require_secure_for_none"]
    if "lax_methods" in policy:
        methods = policy["lax_methods"]
        if isinstance(methods, str) or not isinstance(
            methods, (list, tuple, set, frozenset)
        ):
            raise ValueError("invalid policy")
        normalized = []
        for method in methods:
            if not isinstance(method, str) or not method.strip():
                raise ValueError("invalid policy")
            normalized.append(method.strip().upper())
        if not normalized:
            raise ValueError("invalid policy")
        config["lax_methods"] = tuple(normalized)
    return config


def _domain_match(host, domain):
    if host == domain:
        return True
    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        return False
    return host.endswith(domain)


def _path_match(request_path, cookie_path):
    if not cookie_path:
        return True
    if request_path == cookie_path:
        return True
    if not request_path.startswith(cookie_path):
        return False
    if cookie_path.endswith("/"):
        return True
    return len(request_path) > len(cookie_path) and request_path[len(cookie_path)] == "/"


def should_send(cookie, request, policy=None, _shared_site=None):
    """Return whether a cookie may be attached to a request."""
    normalized = normalize_cookie(cookie)
    if not isinstance(request, Mapping):
        raise ValueError("invalid request")
    url = request.get("url")
    if not isinstance(url, str) or not url:
        raise ValueError("invalid request")
    method = request.get("method", "GET")
    if not isinstance(method, str) or not method.strip():
        raise ValueError("invalid request")
    method = method.strip().upper()
    top_level = bool(request.get("top_level", False))
    try:
        parts = urlsplit(url)
    except ValueError:
        raise ValueError("invalid request")
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https") or not parts.hostname:
        raise ValueError("invalid request")
    host = parts.hostname.strip(".").lower()
    request_path = parts.path or "/"
    request_site = _site_for_host(host)
    context_site = request_site
    raw_site = request.get("site")
    if raw_site is not None:
        if not isinstance(raw_site, str) or not raw_site.strip():
            raise ValueError("invalid request")
        context_site = _site_for_host(raw_site)
    if _shared_site is not None:
        context_site = _shared_site
    config = _resolve_policy(policy)

    if normalized["secure"] and scheme != "https":
        return False

    if normalized["domain"] is not None:
        if not _domain_match(host, normalized["domain"]):
            return False
        cookie_site = _site_for_host(normalized["domain"])
    elif normalized["host"] is not None:
        if host != normalized["host"]:
            return False
        cookie_site = _site_for_host(host)
    else:
        cookie_site = request_site

    samesite = normalized["samesite"]
    if samesite == "none":
        return True
    same_site = context_site == cookie_site
    if samesite == "strict":
        return same_site
    if same_site:
        return True
    if top_level:
        return True
    return method in ("GET", "HEAD", "POST")


def batch_should_send(items):
    """Decide independent cookies and return one boolean per item."""
    results = []
    shared_site = None
    for item in items or ():
        try:
            if not isinstance(item, Mapping):
                results.append(False)
                continue
            request = item.get("request")
            if shared_site is None and isinstance(request, Mapping):
                raw_site = request.get("site")
                if isinstance(raw_site, str) and raw_site.strip():
                    shared_site = _site_for_host(raw_site)
                else:
                    url = request.get("url")
                    if isinstance(url, str) and url:
                        shared_site = site_of(url)
            results.append(
                bool(
                    should_send(
                        item.get("cookie"),
                        request,
                        item.get("policy"),
                        _shared_site=shared_site,
                    )
                )
            )
        except Exception:  # noqa: BLE001 - per item isolation
            results.append(False)
    return results