"""Cookie prefix validation and domain scoping."""

from __future__ import annotations


def split_cookie(set_cookie):
    if set_cookie is None:
        return ("", "", {})
    head, _, rest = str(set_cookie).partition(";")
    name, sep, value = head.partition("=")
    name = name.strip()
    value = value.strip() if sep else ""
    attrs = {}
    for part in rest.split(";"):
        piece = part.strip()
        if not piece:
            continue
        key, sep2, attr_value = piece.partition("=")
        key = key.strip()
        if not key:
            continue
        attrs[key] = attr_value.strip() if sep2 else None
    return (name, value, attrs)


def normalize_domain(domain):
    text = str(domain or "").strip()
    return text[1:] if text.startswith(".") else text


def domain_match(host, domain):
    host_text = str(host or "").strip().lower().rstrip(".")
    domain_text = normalize_domain(domain)
    if not host_text or not domain_text:
        return False
    if host_text == domain_text:
        return True
    return host_text.endswith(domain_text)


def is_host_only(set_cookie):
    attrs = split_cookie(set_cookie)[2]
    if "domain" not in attrs:
        return True
    return not attrs["domain"]


def prefix_violations(set_cookie, page_origin=None):
    name, _value, attrs = split_cookie(set_cookie)
    lowered = name.lower()
    problems = []
    if lowered.startswith("__host-"):
        if "secure" not in attrs:
            problems.append("missing-secure")
        path = attrs.get("path")
        if path is None or not str(path).startswith("/"):
            problems.append("path-not-root")
        domain = attrs.get("domain")
        if domain and page_origin is not None:
            if not domain_match(str(page_origin).split("://")[-1], domain):
                problems.append("domain-not-allowed")
    elif lowered.startswith("__secure-"):
        if "secure" not in attrs:
            problems.append("missing-secure")
    else:
        return []
    return sorted(problems)