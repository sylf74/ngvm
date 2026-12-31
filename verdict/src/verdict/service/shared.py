# SPDX-License-Identifier: LicenseRef-ngvm-proprietary
"""A triage document read with its repeated values shared (v0.38.6).

The rows of a run repeat what belongs to their CVE on every asset it touches: the description, the
CVSS, the assessed inputs, the rationale. Read as such, a run of 180,000 decisions took about 1.3 GB
of memory in the decision service, and its push about 1.8 GB at the peak; read here, each distinct
string, each distinct flat object (only plain values: `{"value": "poc", "source": "references"}`)
and each distinct list of a row's heavy fields is held once and referred to from every row that has
it: about 600 MB for the same run, the document unchanged.

The objects are shared, so they are read, never changed in place: the service builds its own
dictionaries for what it adds (an explanation, a card), and the tests check that a shared object
stays the same after a page is drawn.
"""

from __future__ import annotations

import codecs
import hashlib
import json
import re
import zlib
from typing import Any

# The fields of a row whose lists repeat from one asset to another of the same CVE.
SHARED_LISTS = (
    "affected_versions", "cwes", "reasons", "review_reasons", "fixes", "assumptions", "escalations",
)  # fmt: skip
SCALARS = (str, int, float, bool, type(None))
CHUNK = 1 << 20
NUMBER_CUT = re.compile(r"[-+.eE0-9]*\Z")
BLANKS = re.compile(r"[ \t\r\n]*")


class TooLarge(ValueError):
    """The document is larger than the service accepts."""


class BadGzip(ValueError):
    """The body is not one complete gzip stream."""


class _Text:
    """The document's text, decompressed and decoded as it is read (v0.41.0), with its size and SHA-256."""

    def __init__(self, data: bytes, gzipped: bool, max_bytes: int | None):
        self.view = memoryview(data)
        self.at = 0
        self.gz = zlib.decompressobj(wbits=31) if gzipped else None
        self.pending = b""  # compressed bytes not read yet by zlib
        self.max_bytes = max_bytes
        self.decode = codecs.getincrementaldecoder("utf-8")().decode
        self.sha = hashlib.sha256()
        self.size = 0
        self.buf, self.pos, self.eof = "", 0, False

    def _bytes(self, wanted: int) -> bytes:
        if self.gz is None:
            out = bytes(self.view[self.at : self.at + wanted])
            self.at += len(out)
            return out
        while not self.gz.eof:
            if not self.pending:
                self.pending = bytes(self.view[self.at : self.at + CHUNK])
                self.at += len(self.pending)
            fed = bool(self.pending)
            try:
                out = self.gz.decompress(self.pending, wanted)
            except zlib.error as exc:
                raise BadGzip(str(exc)) from exc
            self.pending = self.gz.unconsumed_tail
            if out:
                return out
            if not fed:
                raise BadGzip("one complete gzip stream expected")
        if self.gz.unused_data or self.at < len(self.view):
            raise BadGzip("one complete gzip stream expected")
        return b""

    def more(self, wanted: int = CHUNK) -> bool:
        """Read further; what is before `pos` is dropped. False at the end of the document."""
        if self.eof:
            return False
        parts = [self.buf[self.pos :]]
        read = 0
        while read < wanted and not self.eof:
            raw = self._bytes(wanted - read)
            read += len(raw)
            self.size += len(raw)
            if self.max_bytes is not None and self.size > self.max_bytes:
                raise TooLarge(f"larger than {self.max_bytes} bytes")
            self.sha.update(raw)
            self.eof = not raw
            parts.append(self.decode(raw, final=self.eof))
        if not read:  # the end: the text and the position stay as they are
            return False
        self.buf, self.pos = "".join(parts), 0
        return True

    def char(self) -> str:
        """The next character that is not a blank, left in place; "" at the end."""
        while True:
            self.pos = BLANKS.match(self.buf, self.pos).end()
            if self.pos < len(self.buf):
                return self.buf[self.pos]
            if not self.more():
                return ""

    def take(self, expected: str) -> str:
        c = self.char()
        if not c or c not in expected:
            raise ValueError(f"not JSON: one of {expected} expected")
        self.pos += 1
        return c

    def value(self, decoder: json.JSONDecoder) -> Any:
        """The JSON value starting here; more text is read, twice as much each time, while it is cut."""
        self.char()
        wanted = CHUNK
        while True:
            try:
                value, end = decoder.raw_decode(self.buf, self.pos)
            except ValueError:
                if not self.more(wanted):
                    raise
            else:
                # A number at the end of the text read may go on in the next piece (`12` then `.5`, or
                # `12.5e` then `3`, read as 12.5): read again.
                if NUMBER_CUT.match(self.buf, end) is None or not self.more(wanted):
                    self.pos = end
                    return value
            wanted *= 2


def read_shared(data: bytes, gzipped: bool = False, max_bytes: int | None = None) -> tuple[dict[str, Any], str, int]:
    """The document with its equal strings, flat objects and row lists held once, the SHA-256 of its
    text and its size. v0.41.0: read piece by piece, each row on its own, so neither the
    decompressed text (about 650 MB for 186,000 decisions) nor its decoded copy is ever in memory."""
    strings: dict[str, str] = {}
    flats: dict[tuple, dict[str, Any]] = {}
    lists: dict[tuple, list[Any]] = {}

    def hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        obj: dict[str, Any] = {}
        key = []
        flat = True
        for k, v in pairs:
            # Rows decoded one at a time do not share the names of their fields by themselves.
            k = strings.setdefault(k, k)
            if isinstance(v, str):
                v = strings.setdefault(v, v)
            obj[k] = v
            if flat and isinstance(v, SCALARS):
                key.append((k, v.__class__, v))
            else:
                flat = False
        return flats.setdefault(tuple(key), obj) if flat else obj

    decoder = json.JSONDecoder(object_pairs_hook=hook)
    text = _Text(data, gzipped, max_bytes)
    if text.char() != "{":
        raise ValueError("not a JSON object")
    text.pos += 1
    document: dict[str, Any] = {}
    if text.char() == "}":
        text.pos += 1
    else:
        while True:
            if text.char() != '"':
                raise ValueError("not JSON: a member name expected")
            name = text.value(decoder)
            text.take(":")
            if text.char() == "[":
                document[name] = _items(text, decoder, lists if name == "rows" else None)
            else:
                document[name] = text.value(decoder)
            if text.take(",}") == "}":
                break
    if text.char():
        raise ValueError("not JSON: text after the document")
    return document, text.sha.hexdigest(), text.size


def _items(text: _Text, decoder: json.JSONDecoder, lists: dict[tuple, list[Any]] | None) -> list[Any]:
    """A list of the first level, item by item; the repeated lists of a row held once in `lists`."""
    text.pos += 1
    out: list[Any] = []
    if text.char() == "]":
        text.pos += 1
        return out
    while True:
        item = text.value(decoder)
        if lists is not None and isinstance(item, dict):
            for field in SHARED_LISTS:
                value = item.get(field)
                if isinstance(value, list) and value:
                    item[field] = lists.setdefault((field, json.dumps(value, sort_keys=True)), value)
        out.append(item)
        if text.take(",]") == "]":
            return out


def loads_shared(data: bytes, gzipped: bool = False) -> dict[str, Any]:
    """The JSON document, its equal strings, flat objects and row lists held once."""
    return read_shared(data, gzipped)[0]


def compact(data: bytes) -> bytes:
    """A JSON document without its indentation (v0.38.6): `triage.json` is written indented for
    the people who open it, about a fifth larger than needed on the wire."""
    return json.dumps(json.loads(data), ensure_ascii=False, separators=(",", ":")).encode()
