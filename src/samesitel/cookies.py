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
_INTEGER_RE = re.compile(r"^[+-]?[0-9]+$")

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


def _canonical_samesite(value):
    """Map a SameSite token to a canonical value; unrecognized means Lax."""
    if isinstance(value, str):
        token = value.strip().lower()
        if token in SAMESITE_VALUES:
            return token
    return "lax"


def _site_for_host(host):
    """Return the registrable domain of a bare host name."""
    if not isinstance(host, str):
        raise ValueError("invalid url")
    host = host.strip().lower().strip(".")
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
    # Longest matching public suffix wins; the registrable domain is that
    # suffix plus one label to its left.  No known suffix means the last two
    # labels form the site.
    for index in range(len(labels) - 1):
        if ".".join(labels[index:]) in _PUBLIC_SUFFIXES:
            if index == 0:
                return host
            return ".".join(labels[index - 1 :])
    return ".".join(labels[-2:])


def _site_from_reference(value):
    """Turn a top-level document reference (site, host or URL) into a site."""
    if not isinstance(value, str):
        raise ValueError("invalid request")
    text = value.strip()
    if not text:
        raise ValueError("invalid request")
    if "://" in text:
        return site_of(text)
    try:
        parts = urlsplit("//" + text)
    except ValueError:
        raise ValueError("invalid request")
    if parts.hostname:
        return _site_for_host(parts.hostname)
    return _site_for_host(text)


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
    if not token or not _INTEGER_RE.match(token):
        return None
    try:
        return int(token, 10)
    except ValueError:
        return None


def _max_age_or_none(value):
    """Coerce a Max-Age value to an int, ignoring anything that is not one."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        return _int_or_none(value)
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
        code = ord(char)
        # Semicolons and control characters (Cc: U+0000-U+001F, U+007F-U+009F).
        if char == ";" or code < 0x20 or 0x7F <= code <= 0x9F:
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
        host = host.strip().lower().strip(".") or None
    path = cookie.get("path")
    if path is None:
        path = ""
    elif not isinstance(path, str):
        raise ValueError("invalid cookie")
    elif not path.startswith("/"):
        path = ""
    samesite = _canonical_samesite(cookie.get("samesite"))
    max_age = _max_age_or_none(cookie.get("max_age"))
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
        key = key.strip().lower()
        raw = raw.strip()
        if key == "domain":
            cookie["domain"] = raw.lstrip(".").lower() or None
        elif key == "path":
            cookie["path"] = raw if raw.startswith("/") else ""
        elif key == "secure":
            cookie["secure"] = True
        elif key == "httponly":
            cookie["httponly"] = True
        elif key == "samesite":
            cookie["samesite"] = _canonical_samesite(raw)
        elif key == "max-age":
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
    return host.endswith("." + domain)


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


def should_send(cookie, request, policy=None):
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
    if raw_site is not None and not (
        isinstance(raw_site, str) and not raw_site.strip()
    ):
        context_site = _site_from_reference(raw_site)
    config = _resolve_policy(policy)

    # Order matters: expiry first, then transport, binding, path and SameSite.
    max_age = normalized["max_age"]
    if max_age is not None and max_age <= 0:
        return False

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

    if not _path_match(request_path, normalized["path"]):
        return False

    samesite = normalized["samesite"]
    if samesite == "none":
        if config["require_secure_for_none"] and not normalized["secure"]:
            return False
        return True

    same_site = context_site == cookie_site
    if samesite == "strict":
        return same_site
    if same_site:
        return True
    return top_level and method in config["lax_methods"]


def batch_should_send(items):
    """Decide independent cookies and return one boolean per item.

    Every item is evaluated from its own request; no site or policy state is
    carried from one entry to the next.
    """
    results = []
    for item in items or ():
        if not isinstance(item, Mapping):
            results.append(False)
            continue
        try:
            results.append(
                bool(
                    should_send(
                        item.get("cookie"),
                        item.get("request"),
                        item.get("policy"),
                    )
                )
            )
        except Exception:  # noqa: BLE001 - per item isolation
            results.append(False)
    return results
