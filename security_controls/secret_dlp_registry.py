"""In-memory literal DLP for credentials acquired at runtime.

Matching requires sensitive material in memory. Only expose the public
diagnostics, never the internal patterns or lookup tables.
"""

import base64
import hashlib
import re
import threading
from collections.abc import Callable
from typing import Any
from urllib.parse import quote, quote_plus


class SecretDlpRegistry:
    """Keep the first label for each value and decline new values when full."""

    def __init__(self, min_secret_len: int = 8, max_secrets: int = 2048):
        if min_secret_len < 1 or max_secrets < 0:
            raise ValueError("Expected positive minimum length and nonnegative capacity")
        self._minimum = min_secret_len
        self._capacity = max_secrets
        self._lock = threading.Lock()
        self._entries: dict[bytes, str] = {}
        self._variants: dict[str, str] = {}
        self._scrubber: Callable[[str], str] | None = None

    def register(self, label: str, value: str) -> str | None:
        """Return a safe identifier, or None for ignored or excess values."""
        if not isinstance(value, str) or len(value) < self._minimum:
            return None
        data = value.encode()
        digest = hashlib.sha256(data).digest()
        variants = {
            value,
            quote_plus(value),
            quote(value, safe=""),
            base64.b64encode(data).decode("ascii"),
            base64.urlsafe_b64encode(data).decode("ascii"),
        }
        with self._lock:
            if digest not in self._entries:
                if len(self._entries) >= self._capacity:
                    return None
                if not isinstance(label, str) or not re.fullmatch(r"[\w.-]{1,64}", label):
                    label = "secret"
                self._entries[digest] = f"{label}:{digest.hex()[:8]}"
                for literal in variants:
                    self._variants.setdefault(literal, self._entries[digest])
                self._scrubber = None
            return self._safe_tag(self._entries[digest])

    def _safe_tag(self, tag: str) -> str:
        # A later registration can turn a previously safe label into a secret.
        label, fingerprint = tag.split(":")
        if any(literal in label for literal in self._variants):
            return f"secret:{fingerprint}"
        return tag

    def _snapshot(self) -> Callable[[str], str]:
        # Compile once per batch of registrations. Readers keep their own
        # immutable view and never hold the registry lock while walking input.
        with self._lock:
            if self._scrubber is not None:
                return self._scrubber
            if not self._variants:
                return lambda text: text
            literals = sorted(self._variants, key=len, reverse=True)
            pattern = re.compile("(?=(" + "|".join(map(re.escape, literals)) + "))")
            tags = {tag: self._safe_tag(tag) for tag in self._entries.values()}
            markers = {
                literal: f"[REDACTED:{tags[tag]}]"
                for literal, tag in self._variants.items()
            }

            def scrub(text: str) -> str:
                # Lookahead also finds matches starting inside a previous
                # match. Merge their spans so no overlapping suffix escapes.
                parts: list[str] = []
                end = 0
                for match in pattern.finditer(text):
                    start, stop = match.span(1)
                    if start >= end:
                        parts.extend((text[end:start], markers[match[1]]))
                    end = max(end, stop)
                parts.append(text[end:])
                return "".join(parts)

            self._scrubber = scrub
            return scrub

    def scrub_text(self, text: str) -> str:
        """Replace registered literals and encoded forms, longest first."""
        return self._snapshot()(text)

    def scrub_mapping(self, obj: Any, *, max_depth: int = 16) -> Any:
        """Copy nested containers, including keys, truncating unvisited subtrees."""
        scrub = self._snapshot()

        def visit(item: Any, depth: int) -> Any:
            if isinstance(item, str):
                return scrub(item)
            if not isinstance(item, (dict, list, tuple)):
                return item
            if depth >= max_depth:
                return "[REDACTED:depth]"
            if isinstance(item, dict):
                return {visit(k, depth + 1): visit(v, depth + 1) for k, v in item.items()}
            values = [visit(v, depth + 1) for v in item]
            return tuple(values) if isinstance(item, tuple) else values

        return visit(obj, 0)

    def stats(self) -> dict[str, int]:
        """Return counts only."""
        with self._lock:
            return {"secrets": len(self._entries), "variants": len(self._variants)}

    def __repr__(self) -> str:
        return "SecretDlpRegistry(secrets={secrets}, variants={variants})".format(**self.stats())
