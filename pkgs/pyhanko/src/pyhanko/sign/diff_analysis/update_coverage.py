"""
Internal utilities to verify that all data appended to a file after a given
revision is accounted for by the cross-reference sections of the updates.

The difference analysis only looks at objects that are listed in a
cross-reference section. When other PDF software comes across damaged
cross-reference data, it often searches the entire file for objects, and may
end up using objects that aren't listed anywhere. There are too many kinds of
damage (and too many ways to respond to it) to recognise them all. Therefore,
the code in this module doesn't attempt to guess what other software would do,
and simply refuses to vouch for any update with data that isn't accounted for.

This entire module is considered internal API.
"""

import os
import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass
from io import BytesIO
from operator import itemgetter

from pyhanko.pdf_utils import generic, misc
from pyhanko.pdf_utils.decode_limits import DecodePurpose
from pyhanko.pdf_utils.parser_settings import (
    STRICT_PARSER_SETTINGS,
    CommentHandling,
    ExtentHandling,
    ParserSettings,
)
from pyhanko.pdf_utils.reader import HistoricalResolver, PdfFileReader
from pyhanko.pdf_utils.xref import (
    ObjStreamRef,
    XRefSectionMetaInfo,
    XRefSectionType,
    parse_object_stream_header,
    parse_xref_table,
    read_object_header,
)

from .policy_api import SuspiciousModification

__all__ = ['check_update_coverage']

_STARTXREF = re.compile(rb'[\x00\t\n\f\r ]*startxref[\x00\t\n\f\r ]*\d+')
_END_KEYWORD = re.compile(rb'endstream|endobj')
_ENDOBJ = re.compile(rb'[\x00\t\n\f\r ]*endobj')

# Upper bound on the size of an object header or startxref pointer, including
# surrounding whitespace.
_WINDOW = 64

# Comments are refused because not all software agrees on what is a comment and
# what isn't: some parsers (including ours) allow comments in hexadecimal
# strings, but others don't. That could be used to hide an object in a comment.
_SETTINGS = ParserSettings(
    comments=CommentHandling.REFUSE, extents=ExtentHandling.EXACT
)

_OBJSTM_MAY_BE_REF = ('/Length', '/Extends')


@dataclass(frozen=True)
class CoveredUpdate:
    """
    Describes an update of which all data is accounted for.
    """

    end: int
    """
    Position right after the update.
    """

    unlisted_xref_streams: tuple[generic.Reference, ...]
    """
    Cross-reference streams that are not listed in the update's own
    cross-reference data.
    """


def check_update_coverage(reader: PdfFileReader, base: HistoricalResolver):
    """
    Verify that all bytes after a given revision are accounted for.

    :param reader:
        The reader for the file.
    :param base:
        The revision after which to start checking.
    :raises SuspiciousModification:
        If there is any data that could not be accounted for.
    """
    initial_position = reader.stream.tell()
    try:
        _check_update_coverage(reader, base)
    finally:
        reader.stream.seek(initial_position)


def _check_update_coverage(reader: PdfFileReader, base: HistoricalResolver):
    xrefs = reader.xrefs
    # These results don't depend on the base revision, so they can be reused
    # when validating the other signatures in the file.
    checked = reader._update_coverage_cache
    revision = base.revision
    context = f"the end of revision {revision}"
    # The input can be malformed in arbitrary ways, and failing to make sense
    # of it means that it's not accounted for.
    try:
        position = _find_end(reader, revision)
        for revision in range(base.revision + 1, xrefs.total_revisions):
            hybrid = xrefs.get_xref_data(revision).hybrid is not None
            context = (
                f"revision {revision}"
                f"{', which uses hybrid references' if hybrid else ''}"
            )
            if revision not in checked:
                checked[revision] = _UpdateCheck(
                    reader, revision, position
                ).run()
            update = checked[revision]
            _check_unlisted_xref_streams(base, update.unlisted_xref_streams)
            position = update.end
        context = f"the data after the last revision ({revision})"
        reader.stream.seek(0, os.SEEK_END)
        _check_filler(reader.stream, position, reader.stream.tell())
    except Exception as e:
        raise SuspiciousModification(
            f"Could not account for all data in {context}: {e}"
        ) from e


def _check_unlisted_xref_streams(
    base: HistoricalResolver, unlisted: Iterable[generic.Reference]
):
    # The rules never get to see these, so make sure that the object numbers
    # don't mean anything in the base revision.
    for ref in unlisted:
        if (
            not base.is_ref_unassignable(ref)
            or ref in base._get_undefined_refs()
        ):
            raise misc.PdfReadError(
                f"the cross-reference stream {ref} is not listed, and its "
                f"object number is not new"
            )


def _find_end(reader: PdfFileReader, revision: int) -> int:
    """
    Find the position right after the last cross-reference section of
    a revision and its predecessors.
    """
    # The sections in a linearised file are not in file order, hence max().
    return _find_section_end(
        reader,
        max(
            map(reader.xrefs.get_xref_container_info, range(revision + 1)),
            key=lambda meta: meta.end_location,
        ),
    )


def _find_section_end(reader: PdfFileReader, meta: XRefSectionMetaInfo) -> int:
    """
    Find the position right after a cross-reference section, including the
    ``startxref`` pointer following it (if any).
    """
    assert meta.extent is not None
    stream = reader.stream
    stream.seek(meta.extent[1])
    if meta.xref_section_type == XRefSectionType.STREAM:
        _skip_optional(stream, _ENDOBJ)
    # The reader only ever looks at the last startxref pointer in the file.
    return _skip_optional(stream, _STARTXREF)


def _skip_optional(stream, pattern: re.Pattern) -> int:
    position = stream.tell()
    m = pattern.match(stream.read(_WINDOW))
    if m is not None:
        position += m.end()
    stream.seek(position)
    return position


def _check_filler(stream, start: int, end: int):
    stream.seek(start)
    data = stream.read(end - start)
    # don't replace the marker by nothing: that could create new ones
    if data.replace(b'%%EOF', b' ').translate(None, misc.PDF_WHITESPACE):
        raise misc.PdfReadError(
            f"the bytes from {start} to {end} do not belong to any object or "
            f"cross-reference section listed in the file"
        )


def _descendants(obj: generic.PdfObject) -> Iterator[generic.PdfObject]:
    to_visit = [obj]
    while to_visit:
        current = to_visit.pop()
        if isinstance(current, generic.DictionaryObject):
            children = list(current.values())
        elif isinstance(current, generic.ArrayObject):
            children = list(current)
        else:
            continue
        yield from children
        to_visit.extend(children)


def _object_stream_members(stream_obj: generic.PdfObject) -> list[int]:
    # The reader only looks for one object at a time, and doesn't care about
    # the other ones.
    if (
        not isinstance(stream_obj, generic.StreamObject)
        or stream_obj['/Type'] != '/ObjStm'
    ):
        raise misc.PdfReadError("expected an object stream")
    data = stream_obj.read_data(DecodePurpose.OBJECT_STREAM)
    header_length = stream_obj['/First']
    if not 0 <= header_length <= len(data):
        raise misc.PdfReadError("object stream header has the wrong length")
    header = BytesIO(data[:header_length])
    count = stream_obj['/N']
    try:
        members = [
            idnum
            for idnum, _ in parse_object_stream_header(header, count, _SETTINGS)
        ]
    except (ValueError, misc.PdfReadError) as e:
        raise misc.PdfReadError("object stream header is malformed") from e
    if len(members) != count or header.read().strip(misc.PDF_WHITESPACE):
        raise misc.PdfReadError("object stream header has the wrong size")
    return members


class _UpdateCheck:
    """
    Accounts for all data in a single update.

    :param reader:
        The reader for the file.
    :param revision:
        The revision to check.
    :param start:
        The position where the previous revision ends.
    """

    def __init__(self, reader: PdfFileReader, revision: int, start: int):
        self.reader = reader
        self.stream = reader.stream
        self.revision = revision
        self.resolver = reader.get_historical_resolver(revision)
        self.meta = reader.xrefs.get_xref_container_info(revision)
        assert self.meta.extent is not None
        self.section_start = self.meta.extent[0]
        self.start = start
        self.end = _find_section_end(reader, self.meta)

        xref_data = reader.xrefs.get_xref_data(revision)
        self.ignored_in_use = list(xref_data.ignored_in_use)
        self.standard_xrefs = dict(xref_data.standard_xrefs)
        self.xrefs_in_objstm = dict(xref_data.xrefs_in_objstm)
        self.xref_streams: list[XRefSectionMetaInfo] = []
        if self.meta.xref_section_type == XRefSectionType.STREAM:
            self.xref_streams.append(self.meta)

        self.hybrid = xref_data.hybrid
        if self.hybrid is not None:
            hybrid_data = self.hybrid.xref_data
            self.xref_streams.append(self.hybrid.meta_info)
            self.ignored_in_use.extend(hybrid_data.ignored_in_use)
            for idnum, (gen, location) in hybrid_data.standard_xrefs.items():
                self._check_not_shadowed(xref_data, idnum, gen, location)
            for idnum, stm_ref in hybrid_data.xrefs_in_objstm.items():
                self._check_not_shadowed(xref_data, idnum, 0, stm_ref)
            self.standard_xrefs.update(hybrid_data.standard_xrefs)
            self.xrefs_in_objstm.update(hybrid_data.xrefs_in_objstm)

        # members of the object streams defined in this revision
        self.members: dict[int, list[int]] = {}

    def _check_not_shadowed(self, xref_data, idnum, generation, location):
        ref = generic.Reference(idnum, generation)
        try:
            resolved = xref_data.try_resolve(ref)
        except KeyError:
            resolved = None
        if resolved != location:
            raise misc.PdfReadError(
                f"the entry for {ref} in the hybrid cross-reference stream "
                f"contradicts the cross-reference table"
            )

    def run(self) -> CoveredUpdate:
        if self.ignored_in_use:
            entry = self.ignored_in_use[0]
            raise misc.PdfReadError(
                f"the entry for object {entry.idnum} {entry.generation} is "
                f"marked as in use, but there can be no such object"
            )
        if self.section_start < self.start:
            raise misc.PdfReadError(
                "the cross-reference sections are not in file order"
            )

        appended = self._find_appended_objects()
        unlisted = self._find_unlisted_xref_streams()
        appended.extend((loc, ref) for ref, loc in unlisted.items())
        self._check_extents(appended)
        self._check_object_streams()
        return CoveredUpdate(self.end, tuple(unlisted))

    def _find_appended_objects(self) -> list[tuple[int, generic.Reference]]:
        appended = []
        for idnum, (generation, location) in self.standard_xrefs.items():
            ref = generic.Reference(idnum, generation, self.reader)
            if location >= self.end:
                raise misc.PdfReadError(
                    f"the entry for {ref} points to position {location}, but "
                    f"the revision ends at {self.end}"
                )
            elif location >= self.start:
                appended.append((location, ref))
            else:
                # Listing an older object again is fine.
                self._locate(location, ref)
        return appended

    def _find_unlisted_xref_streams(self) -> dict[generic.Reference, int]:
        unlisted = {}
        for meta in self.xref_streams:
            ref = meta.stream_ref
            assert ref is not None
            location = meta.start_location
            start = self._locate(location, ref)
            if ref.idnum in self.standard_xrefs:
                generation, listed = self.standard_xrefs[ref.idnum]
                listed_ref = generic.Reference(ref.idnum, generation)
                if self._locate(listed, listed_ref) != start:
                    raise misc.PdfReadError(
                        f"the entry for {ref} does not point to the "
                        f"cross-reference stream with that number"
                    )
            elif location >= self.end:
                raise misc.PdfReadError(
                    f"the cross-reference stream {ref} is not part of "
                    f"the revision that uses it"
                )
            elif location >= self.start:
                # The number must not have any other meaning.
                current = self.reader.xrefs.get_historical_ref(
                    generic.Reference(ref.idnum, 0), self.revision
                )
                if ref.generation != 0 or current is not None:
                    raise misc.PdfReadError(
                        f"the cross-reference stream {ref} is not listed, and "
                        f"its object number is not new"
                    )
                unlisted[ref] = location
            # Otherwise, it's an object in an older revision
        return unlisted

    def _check_extents(self, appended: list[tuple[int, generic.Reference]]):
        extents: list[tuple[int, generic.Reference | None]] = list(appended)
        if self.meta.xref_section_type != XRefSectionType.STREAM:
            extents.append((self.section_start, None))
        # Check for overlaps before reading anything, so that no data is
        # processed more than once.
        position = self.start
        for location, ref in sorted(extents, key=itemgetter(0)):
            if location < position:
                raise misc.PdfReadError(
                    f"{ref or 'the cross-reference table'} at position "
                    f"{location} overlaps with data that ends at {position}"
                )
            _check_filler(self.stream, position, location)
            if ref is None:
                self._read_table()
            else:
                self._read_object(location, ref)
            position = self.stream.tell()
        # the section comes last, since everything else starts before its end
        assert _skip_optional(self.stream, _STARTXREF) == self.end

    def _locate(self, location: int, ref: generic.Reference) -> int:
        """
        Verify that there is a header for the given object at the given
        location, and return its position without any leading whitespace.
        """
        actual = None
        if location >= 0:
            self.stream.seek(location)
            # Many entries could point to the same long run of whitespace,
            # so don't pass in the stream itself.
            window = self.stream.read(_WINDOW)
            header = window.lstrip(misc.PDF_WHITESPACE)
            location += len(window) - len(header)
            # There could be a comment after the header if this object is part
            # of an older revision, but there shouldn't be one before it.
            if header[:1].isdigit():
                try:
                    actual = read_object_header(
                        BytesIO(header + b'\n.'),
                        strict=False,
                        settings=STRICT_PARSER_SETTINGS,
                    )
                except misc.PdfReadError:
                    pass
        if actual != (ref.idnum, ref.generation):
            raise misc.PdfReadError(
                f"the entry for {ref} points to position {location}, but "
                f"that object is not there"
            )
        return location

    def _read_table(self):
        stream = self.stream
        stream.seek(self.meta.start_location)
        # In nonstrict mode, the reader skips over anything in the table that
        # doesn't look like an entry.
        for _ in parse_xref_table(
            stream, strict=self.reader.strict, settings=_SETTINGS
        ):
            pass
        trailer = generic.read_object(
            stream, generic.TrailerReference(self.resolver), settings=_SETTINGS
        )
        if isinstance(trailer, generic.StreamObject):
            raise misc.PdfReadError("the trailer is followed by stream data")
        assert isinstance(trailer, generic.DictionaryObject)
        if '/XRefStm' in trailer and self.hybrid is None:
            raise misc.PdfReadError(
                "the trailer contains an invalid hybrid reference (/XRefStm)"
            )

    def _read_object(self, location: int, ref: generic.Reference):
        """
        Read an object and position the stream right after it.
        """
        # Using the resolver as the PDF handler ensures that later revisions
        # don't affect the length of streams.
        obj = self.reader._read_object_at(
            location,
            generic.Reference(ref.idnum, ref.generation, self.resolver),
            _SETTINGS,
        )
        position = self.stream.tell()
        if (
            isinstance(obj, generic.DictionaryObject)
            and '/Type' in obj
            and obj.raw_get('/Type') == '/XRef'
        ):
            self._check_xref_stream_usage(location, ref, obj)
        if isinstance(obj, generic.StreamObject):
            self._check_stream(ref, obj)
        self.stream.seek(position)

    def _check_xref_stream_usage(
        self,
        location: int,
        ref: generic.Reference,
        entries: generic.DictionaryObject,
    ):
        # Software that searches the file for objects also looks for trailer
        # entries in this way. Therefore, any cross-reference stream should
        # be one that we took into account when opening the file.
        if (
            self.meta.xref_section_type == XRefSectionType.STREAM
            and self.meta.stream_ref == ref
        ):
            return
        hybrid_streams = self.reader.xrefs.hybrid_streams_in_update(
            self.revision
        )
        for revision, meta in hybrid_streams:
            if meta.start_location != location:
                continue
            trailer = self.reader.trailer.flatten(revision)
            for key in ('/Root', '/Encrypt'):
                if key in entries and (
                    key not in trailer
                    or trailer.raw_get(key) != entries.raw_get(key)
                ):
                    raise misc.PdfReadError(
                        f"the value of {key} in the hybrid cross-reference "
                        f"stream {ref} contradicts the trailer"
                    )
            return
        raise misc.PdfReadError(f"the cross-reference stream {ref} is not used")

    def _check_stream(self, ref: generic.Reference, obj: generic.StreamObject):
        # Software that can't look up the length has to search for the end of
        # the stream.
        if isinstance(
            obj.raw_get('/Length'), generic.IndirectObject
        ) and _END_KEYWORD.search(obj.encoded_data):
            raise misc.PdfReadError(f"the end of the stream {ref} is ambiguous")

        stream_type = obj.raw_get('/Type') if '/Type' in obj else None
        if isinstance(stream_type, generic.IndirectObject):
            raise misc.PdfReadError(
                f"the /Type of the stream {ref} is not a direct object"
            )
        if stream_type == '/ObjStm':
            self.members[ref.idnum] = self._read_members(ref, obj)

    def _read_members(
        self, ref: generic.Reference, obj: generic.StreamObject
    ) -> list[int]:
        if ref.generation != 0:
            raise misc.PdfReadError(
                f"the object stream {ref} has a nonzero generation number"
            )
        # Later revisions could change the meaning of indirect references.
        # The length has already been dealt with, and /Extends is irrelevant.
        relevant = generic.DictionaryObject(
            {k: v for k, v in obj.items() if k not in _OBJSTM_MAY_BE_REF}
        )
        if any(
            isinstance(o, generic.IndirectObject)
            for o in _descendants(relevant)
        ):
            raise misc.PdfReadError(
                f"the dictionary of the object stream {ref} contains "
                f"indirect references"
            )
        if self.reader.encrypted:
            return _object_stream_members(
                generic.DecryptedObjectProxy(
                    obj, self.reader.security_handler
                ).decrypted
            )
        return _object_stream_members(obj)

    def _check_object_streams(self):
        for stream_id, members in self.members.items():
            for ix, idnum in enumerate(members):
                expected = ObjStreamRef(stream_id, ix)
                if self.xrefs_in_objstm.get(idnum) != expected:
                    raise misc.PdfReadError(
                        f"object {idnum} at index {ix} in object stream "
                        f"{stream_id} is not listed"
                    )

        for idnum, stm_ref in self.xrefs_in_objstm.items():
            stream_id, ix = stm_ref.obj_stream_id, stm_ref.ix_in_stream
            if stream_id not in self.members:
                self.members[stream_id] = self._read_older_members(stream_id)
            if self.members[stream_id][ix : ix + 1] != [idnum]:
                raise misc.PdfReadError(
                    f"the entry for object {idnum} points to index {ix} in "
                    f"object stream {stream_id}, but that object is not there"
                )

    def _read_older_members(self, stream_id: int) -> list[int]:
        # Listing an older object again is fine. Let the reader deal with
        # the object stream, since its decoded data is likely needed anyway.
        reader = self.reader
        ref = generic.Reference(stream_id, 0, reader)
        if reader.xrefs.get_historical_ref(ref, self.revision) is None:
            raise misc.PdfReadError(f"the object stream {ref} does not exist")
        overridden = reader.xrefs.get_last_change(ref) > self.revision
        return _object_stream_members(
            reader.get_object(ref, self.revision if overridden else None)
        )
