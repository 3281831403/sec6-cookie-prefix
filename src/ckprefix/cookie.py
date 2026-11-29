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
        key = key.strip().lower()
        if not key:
            continue
        if key in attrs:
            # Repeated attributes: the first occurrence wins.
            continue
        attrs[key] = attr_value.strip() if sep2 else None
    return (name, value, attrs)


def normalize_domain(domain):
    text = str(domain or "").strip().lower()
    return text.strip(".")


def _is_dotted_ipv4(text):
    parts = text.split(".")
    if len(parts) != 4:
        return False
    for part in parts:
        if not part or not part.isdigit():
            return False
        if int(part) > 255:
            return False
    return True


def domain_match(host, domain):
    host_text = str(host or "").strip().lower().rstrip(".")
    domain_text = normalize_domain(domain)
    if not host_text or not domain_text:
        return False
    # Dotted-decimal IPv4 literals only ever match themselves exactly.
    if _is_dotted_ipv4(host_text) or _is_dotted_ipv4(domain_text):
        return host_text == domain_text
    if host_text == domain_text:
        return True
    return host_text.endswith("." + domain_text)


def is_host_only(set_cookie):
    attrs = split_cookie(set_cookie)[2]
    # Only the complete absence of a Domain attribute means host-only;
    # an explicitly empty Domain value is still an explicit declaration.
    return "domain" not in attrs


def prefix_violations(set_cookie, page_origin=None):
    name, _value, attrs = split_cookie(set_cookie)
    # Prefix matching is case-sensitive: __host- / __SECURE- do not count.
    if name.startswith("__Host-"):
        prefix = "host"
    elif name.startswith("__Secure-"):
        prefix = "secure"
    else:
        return []

    problems = []

    if page_origin is not None:
        scheme = str(page_origin).partition("://")[0].lower()
        if scheme != "https":
            problems.append("insecure-origin")

    if "secure" not in attrs:
        problems.append("missing-secure")

    if prefix == "host":
        if attrs.get("path") != "/":
            problems.append("path-not-root")
        if "domain" in attrs:
            problems.append("domain-not-allowed")

    return sorted(problems)
