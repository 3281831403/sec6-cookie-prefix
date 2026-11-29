"""Public interface for the sec6-cookie-prefix exercise."""

from .cookie import (
    domain_match,
    is_host_only,
    normalize_domain,
    prefix_violations,
    split_cookie,
)

__all__ = [
    "split_cookie",
    "normalize_domain",
    "domain_match",
    "is_host_only",
    "prefix_violations",
]