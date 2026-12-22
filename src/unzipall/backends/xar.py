"""Pure-stdlib XAR / PKG archive reader using hardened xml.parsers.expat."""

from __future__ import annotations

import bz2
import io
import lzma
import struct
import xml.parsers.expat
import zlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import BinaryIO, Optional, cast

from ..exceptions import (
    ArchiveExtractionError,
    ArchiveTooLargeError,
    CorruptedArchiveError,
    UnsafeArchiveError,
    UnsupportedFormatError,
)
from ..safety import MULTI_COPY_BUFSIZE, ExtractionSession, validate_relative_path
from ._io import LimitedReader, read_exact

_XAR_MAGIC = b"xar!"
_HEADER_MIN = 28
_HEADER_MAX = 4096
_MAX_TOC_COMPRESSED = 64 * (1 << 20)
_MAX_TOC_UNCOMPRESSED = 128 * (1 << 20)
_MAX_XML_ELEMENTS = 200_000
_MAX_XML_DEPTH = 128
_ZLIB_CHUNK_SIZE = 65_536


class _ZlibStreamReader(io.RawIOBase):
    """Streaming bounded-memory zlib/gzip decoder for XAR heap entries."""

    def __init__(self, raw: BinaryIO, label: str) -> None:
        self._raw = raw
        self._label = label
        self._decomp = zlib.decompressobj(zlib.MAX_WBITS | 32)
        self._buf = bytearray()
        self._pos = 0
        self._eof = False

    def readable(self) -> bool:
        return True

    def read(self, size: int = -1) -> bytes:
        target = MULTI_COPY_BUFSIZE if size is None or size < 0 else size
        if target == 0:
            return b""
        while self._pos >= len(self._buf) and not self._eof:
            self._buf.clear()
            self._pos = 0
            if self._decomp.unconsumed_tail:
                comp = self._decomp.unconsumed_tail
            elif self._decomp.eof:
                self._eof = True
                break
            else:
                comp = self._raw.read(_ZLIB_CHUNK_SIZE)
                if not comp:
                    self._eof = True
                    break
            try:
                out = self._decomp.decompress(comp, max_length=target)
            except zlib.error as exc:
                raise CorruptedArchiveError(
                    f"Corrupted zlib payload in XAR entry {self._label!r}"
                ) from exc
            if out:
                self._buf.extend(out)
        if self._pos >= len(self._buf):
            return b""
        end = min(self._pos + target, len(self._buf))
        chunk = bytes(self._buf[self._pos : end])
        self._pos = end
        return chunk

    def readinto(self, b: object) -> int:
        view = memoryview(b).cast("B")  # type: ignore[arg-type]
        data = self.read(len(view))
        n = len(data)
        view[:n] = data
        return n


@dataclass
class _XmlNode:
    tag: str
    attrs: dict[str, str] = field(default_factory=dict)
    text_parts: list[str] = field(default_factory=list)
    children: list[_XmlNode] = field(default_factory=list)

    def text(self) -> str:
        return "".join(self.text_parts).strip()

    def find(self, tag: str) -> Optional[_XmlNode]:
        for child in self.children:
            if child.tag == tag:
                return child
        return None

    def find_all(self, tag: str) -> list[_XmlNode]:
        return [child for child in self.children if child.tag == tag]


def _parse_xar_toc_xml(xml_bytes: bytes) -> _XmlNode:
    """Parse XAR TOC XML strictly rejecting DOCTYPE, entities, and deep trees."""
    parser = xml.parsers.expat.ParserCreate()
    stack: list[_XmlNode] = []
    root: Optional[_XmlNode] = None
    element_count = 0

    def forbid_dtd(*_args: object) -> None:
        raise UnsafeArchiveError("XML DOCTYPE and entities are forbidden in XAR TOC")

    def start_element(name: str, attrs: dict[str, str]) -> None:
        nonlocal element_count, root
        element_count += 1
        if element_count > _MAX_XML_ELEMENTS:
            raise ArchiveTooLargeError("XAR TOC exceeds maximum XML element count")
        if len(stack) >= _MAX_XML_DEPTH:
            raise UnsafeArchiveError("XAR TOC exceeds maximum XML nesting depth")
        node = _XmlNode(tag=name, attrs=dict(attrs))
        if stack:
            stack[-1].children.append(node)
        else:
            root = node
        stack.append(node)

    def end_element(_name: str) -> None:
        if stack:
            stack.pop()

    def char_data(data: str) -> None:
        if stack:
            stack[-1].text_parts.append(data)

    parser.StartDoctypeDeclHandler = forbid_dtd
    parser.EntityDeclHandler = forbid_dtd
    parser.NotationDeclHandler = forbid_dtd
    parser.UnparsedEntityDeclHandler = forbid_dtd
    parser.StartElementHandler = start_element
    parser.EndElementHandler = end_element
    parser.CharacterDataHandler = char_data

    try:
        parser.Parse(xml_bytes, True)
    except (UnsafeArchiveError, ArchiveTooLargeError):
        raise
    except xml.parsers.expat.ExpatError as exc:
        raise CorruptedArchiveError(f"Malformed XML in XAR TOC: {exc}") from exc

    if root is None:
        raise CorruptedArchiveError("Empty XML in XAR TOC")
    return root


def _parse_int_child(node: _XmlNode, tag: str, default: Optional[int] = None) -> int:
    child = node.find(tag)
    if child is None:
        if default is not None:
            return default
        raise CorruptedArchiveError(f"Missing required <{tag}> element in XAR TOC")
    try:
        val = int(child.text(), 10)
    except ValueError as exc:
        raise CorruptedArchiveError(f"Invalid integer in XAR <{tag}>") from exc
    if val < 0:
        raise CorruptedArchiveError(f"Negative integer in XAR <{tag}>: {val}")
    return val


def _parse_mode(node: _XmlNode) -> Optional[int]:
    mode_node = node.find("mode")
    if mode_node is None:
        return None
    text = mode_node.text()
    if not text:
        return None
    try:
        return int(text, 8)
    except ValueError:
        return None


def _extract_xar_file_node(
    node: _XmlNode,
    parent_rel: str,
    fh: BinaryIO,
    heap_start: int,
    file_size: int,
    depth: int,
    session: ExtractionSession,
) -> None:
    if depth > session.policy.max_depth:
        raise UnsafeArchiveError(
            f"XAR directory depth exceeds limit ({session.policy.max_depth})"
        )

    name_node = node.find("name")
    if name_node is None or not name_node.text():
        raise CorruptedArchiveError("XAR <file> entry missing <name>")
    name = name_node.text()
    rel_path = name if not parent_rel else f"{parent_rel}/{name}"
    validate_relative_path(rel_path, session.policy)

    type_node = node.find("type")
    entry_type = type_node.text().lower() if type_node is not None else "file"
    mode = _parse_mode(node)

    if entry_type == "directory":
        session.mkdir(rel_path, mode=mode)
        for child in node.find_all("file"):
            _extract_xar_file_node(
                child, rel_path, fh, heap_start, file_size, depth + 1, session
            )
        return

    if entry_type == "symlink":
        link_node = node.find("link")
        if link_node is None:
            raise CorruptedArchiveError(f"XAR symlink missing <link>: {rel_path!r}")
        session.symlink(rel_path, link_node.text())
        return

    if entry_type in ("fifo", "character special", "block special", "socket"):
        raise UnsafeArchiveError(f"Special file forbidden in XAR: {rel_path!r}")

    if entry_type != "file":
        raise UnsafeArchiveError(
            f"Unsupported XAR entry type {entry_type!r} for {rel_path!r}"
        )

    data_node = node.find("data")
    if data_node is None:
        # Empty regular file with no <data> block
        session.write_stream(
            rel_path,
            cast(BinaryIO, LimitedReader(fh, 0)),
            mode=mode,
            expected_size=0,
        )
        return

    offset = _parse_int_child(data_node, "offset")
    comp_len = _parse_int_child(data_node, "length")
    uncomp_size = _parse_int_child(data_node, "size", default=comp_len)
    if heap_start + offset + comp_len > file_size:
        raise CorruptedArchiveError(
            f"XAR entry payload exceeds archive bounds: {rel_path!r}"
        )

    enc_node = data_node.find("encoding")
    style = (
        enc_node.attrs.get("style", "application/octet-stream").lower()
        if enc_node is not None
        else "application/octet-stream"
    )

    fh.seek(heap_start + offset)
    limited = LimitedReader(fh, comp_len)

    if style in ("application/octet-stream", ""):
        session.write_stream(
            rel_path,
            cast(BinaryIO, limited),
            mode=mode,
            expected_size=uncomp_size,
            chunk_size=MULTI_COPY_BUFSIZE,
        )
    elif style == "application/x-gzip":
        # XAR uses zlib deflate (or occasionally gzip wrapper) for application/x-gzip
        src_stream = _ZlibStreamReader(cast(BinaryIO, limited), rel_path)
        session.write_stream(
            rel_path,
            cast(BinaryIO, src_stream),
            mode=mode,
            expected_size=uncomp_size,
            chunk_size=MULTI_COPY_BUFSIZE,
        )
    elif style == "application/x-bzip2":
        with bz2.BZ2File(cast(BinaryIO, limited), mode="rb") as src:
            session.write_stream(
                rel_path,
                cast(BinaryIO, src),
                mode=mode,
                expected_size=uncomp_size,
                chunk_size=MULTI_COPY_BUFSIZE,
            )
    elif style in ("application/x-xz", "application/x-lzma"):
        with lzma.LZMAFile(cast(BinaryIO, limited), mode="rb") as src:
            session.write_stream(
                rel_path,
                cast(BinaryIO, src),
                mode=mode,
                expected_size=uncomp_size,
                chunk_size=MULTI_COPY_BUFSIZE,
            )
    else:
        raise UnsupportedFormatError(
            f"Unsupported XAR compression style {style!r} for {rel_path!r}"
        )


def extract_xar(
    archive_path: Path,
    session: ExtractionSession,
    password: Optional[str] = None,
) -> None:
    """Extract a .xar or .pkg archive."""
    del password
    try:
        file_size = archive_path.stat().st_size
        with open(archive_path, "rb") as fh:
            prefix = read_exact(fh, _HEADER_MIN)
            magic, header_size, _version, toc_comp_len, toc_uncomp_len, _cksum = (
                struct.unpack(">4sHHQQI", prefix)
            )
            if magic != _XAR_MAGIC:
                raise CorruptedArchiveError(f"Invalid XAR magic: {archive_path}")
            if header_size < _HEADER_MIN or header_size > _HEADER_MAX:
                raise CorruptedArchiveError(f"Invalid XAR header size: {header_size}")
            if toc_comp_len == 0 or toc_comp_len > _MAX_TOC_COMPRESSED:
                raise CorruptedArchiveError("XAR compressed TOC size out of bounds")
            if toc_uncomp_len == 0 or toc_uncomp_len > _MAX_TOC_UNCOMPRESSED:
                raise ArchiveTooLargeError("XAR uncompressed TOC size out of bounds")
            if header_size + toc_comp_len > file_size:
                raise CorruptedArchiveError("XAR TOC extends past end of file")

            fh.seek(header_size)
            comp_toc = read_exact(fh, toc_comp_len)
            try:
                decomp = zlib.decompressobj()
                toc_xml = decomp.decompress(comp_toc, max_length=toc_uncomp_len + 1)
                if len(toc_xml) > toc_uncomp_len or decomp.unconsumed_tail:
                    raise ArchiveTooLargeError(
                        "XAR TOC expands beyond declared uncompressed size"
                    )
            except zlib.error as exc:
                raise CorruptedArchiveError(
                    f"Corrupted XAR TOC zlib stream: {archive_path}"
                ) from exc

            root = _parse_xar_toc_xml(toc_xml)
            toc = root.find("toc")
            if toc is None:
                raise CorruptedArchiveError("XAR XML missing <toc> element")

            heap_start = header_size + toc_comp_len
            for file_node in toc.find_all("file"):
                _extract_xar_file_node(
                    file_node, "", fh, heap_start, file_size, 0, session
                )
    except (struct.error, zlib.error, lzma.LZMAError, EOFError, OSError) as exc:
        if isinstance(exc, ArchiveExtractionError):
            raise
        if "invalid data stream" in str(exc).lower():
            raise CorruptedArchiveError(
                f"Corrupted XAR payload: {archive_path}"
            ) from exc
        raise CorruptedArchiveError(
            f"Failed to read XAR archive: {archive_path}"
        ) from exc
