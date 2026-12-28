"""
Tests to verify that the difference analysis rejects updates with data
that isn't accounted for by any cross-reference section.
"""

import dataclasses
import re
import zlib
from functools import lru_cache
from io import BytesIO

import pytest
from freezegun import freeze_time
from pyhanko.pdf_utils import generic
from pyhanko.pdf_utils.crypt import AuthStatus
from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
from pyhanko.pdf_utils.misc import PdfStrictReadError
from pyhanko.pdf_utils.parser_settings import CommentHandling, ExtentHandling
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.pdf_utils.writer import copy_into_new_writer
from pyhanko.sign import fields, signers
from pyhanko.sign.diff_analysis import (
    DEFAULT_DIFF_POLICY,
    NO_CHANGES_DIFF_POLICY,
    DiffResult,
    ModificationLevel,
    StandardDiffPolicy,
    SuspiciousModification,
    update_coverage,
)
from pyhanko.sign.diff_analysis.update_coverage import check_update_coverage
from pyhanko_testing_commons.test_data.samples import (
    MINIMAL,
    MINIMAL_HYBRID,
    MINIMAL_XREF,
)
from pyhanko_testing_commons.test_utils.signing_commons import FROM_CA

UNCHECKED_POLICY = StandardDiffPolicy(
    DEFAULT_DIFF_POLICY.global_rules,
    DEFAULT_DIFF_POLICY.form_rule,
    reject_uncovered_data=False,
)

both_modes = pytest.mark.parametrize('strict', [True, False])


@lru_cache
def _certified(original=MINIMAL, password=None, dangling_id=None) -> bytes:
    w = IncrementalPdfFileWriter(BytesIO(original), strict=False)
    if password is not None:
        out = BytesIO()
        plain = copy_into_new_writer(w.prev)
        plain.encrypt(password)
        plain.write(out)
        w = IncrementalPdfFileWriter(out)
        w.encrypt(password)
    if dangling_id is not None:
        w.root[generic.pdf_name('/MarkInfo')] = generic.IndirectObject(
            dangling_id, 0, w
        )
        w.update_root()
    with freeze_time('2020-11-01'):
        return signers.sign_pdf(
            w,
            signers.PdfSignatureMetadata(
                field_name='Sig1',
                certify=True,
                docmdp_permissions=fields.MDPPerm.NO_CHANGES,
            ),
            signer=FROM_CA,
        ).getvalue()


def _review(data, strict=True, policy=DEFAULT_DIFF_POLICY, password=None):
    r = PdfFileReader(BytesIO(bytes(data)), strict=strict)
    if password is not None:
        assert r.decrypt(password).status != AuthStatus.FAILED
    s = r.embedded_signatures[0]
    s.compute_integrity_info(policy)
    return s.diff_result


def _assert_accepted(result):
    assert isinstance(result, DiffResult), result
    assert result.modification_level == ModificationLevel.LTA_UPDATES


def _assert_rejected(result, message):
    assert isinstance(result, SuspiciousModification)
    assert 'Could not account for all data' in str(result)
    assert message in str(result)


def _stream(data: bytes, extra=b'', length=None) -> bytes:
    if length is None:
        length = b'%d' % len(data)
    return b'<< /Length %s %s >>\nstream\n%s\nendstream' % (length, extra, data)


class _Update:
    """
    Puts together an incremental update without the guard rails of the
    regular writer.
    """

    def __init__(self, base: bytes):
        self.data = bytearray(base)
        r = PdfFileReader(BytesIO(base), strict=False)
        self.prev = r.last_startxref
        self.root_id = r.trailer.raw_get('/Root').idnum
        self.page_id = r.root['/Pages']['/Kids'].raw_get(0).idnum
        self.old_position = r.xrefs[generic.Reference(self.page_id)]
        # first new object number
        self.new = r.trailer['/Size']
        self.size = self.new + 10
        # object number -> offset or (object stream, index)
        self.entries: dict[int, int | tuple[int, int]] = {}
        self.entry_eol = b' \n'

    def obj(self, idnum, body, listed=True, generation=0) -> int:
        position = len(self.data)
        self.data += b'%d %d obj\n%s\nendobj\n' % (idnum, generation, body)
        if listed:
            self.entries[idnum] = position
        return position

    def hidden_page(self):
        self.obj(
            self.page_id,
            b'<< /Type /Page /Contents %d 0 R >>' % (self.new + 1),
            listed=False,
        )
        self.obj(self.new + 1, _stream(b'q Q'), listed=False)

    def table(
        self,
        raw_entries=b'',
        trailer=b'',
        entries=None,
        before_startxref=b'',
        with_root=True,
    ) -> '_Update':
        entries = self.entries if entries is None else entries
        position = len(self.data)
        self.data += b'xref\n0 1\n0000000000 65535 f \n'
        for idnum, offset in sorted(entries.items()):
            self.data += _entry(idnum, offset, self.entry_eol)
        self.data += raw_entries + b'trailer\n<< /Size %d /Prev %d ' % (
            self.size,
            self.prev,
        )
        if with_root:
            self.data += b'/Root %d 0 R ' % self.root_id
        self.data += b'%s >>\n%s' % (trailer, before_startxref)
        return self._startxref(position)

    def xref_stream(
        self, idnum, entries=None, extra=b'', generation=0, listed=False
    ) -> int:
        position = len(self.data)
        entries = dict(self.entries if entries is None else entries)
        if listed:
            entries[idnum] = position
        index, data = b'', b''
        for num, entry in sorted(entries.items()):
            index += b'%d 1 ' % num
            entry_type, location, ix = (
                (2, *entry) if isinstance(entry, tuple) else (1, entry, 0)
            )
            data += bytes([entry_type])
            data += location.to_bytes(4, 'big') + ix.to_bytes(2, 'big')
        extra += b'/Type /XRef /W [1 4 2] /Index [%s] /Size %d' % (
            index,
            self.size,
        )
        self.obj(
            idnum, _stream(data, extra), listed=False, generation=generation
        )
        return position

    def with_xref_stream(self, idnum=None, **kwargs) -> '_Update':
        trailer = b' /Prev %d /Root %d 0 R ' % (self.prev, self.root_id)
        return self._startxref(
            self.xref_stream(idnum or self.new + 9, extra=trailer, **kwargs)
        )

    def _startxref(self, position) -> '_Update':
        self.data += b'startxref\n%d\n%%%%EOF\n' % position
        return self


def _without_entries(_update):
    return {}


def _entry(idnum, offset, eol=b' \n'):
    return b'%d 1\n%010d 00000 n%s' % (idnum, offset, eol)


def _huge_size(update):
    update.size = 99999999
    return {}


@both_modes
@pytest.mark.parametrize('policy', [DEFAULT_DIFF_POLICY, UNCHECKED_POLICY])
@pytest.mark.parametrize(
    'damage',
    [
        _without_entries,
        _huge_size,
        lambda u: {'raw_entries': _entry(u.new + 2, 9999999)},
        lambda u: {'raw_entries': _entry(u.new + 2, 0)},
        lambda u: {'raw_entries': _entry(u.new, u.entries[u.new] + 3)},
        lambda u: {'raw_entries': b'0 1\n0000009999 00000 n \n'},
    ],
    ids=[
        'none',
        'huge-size',
        'past-eof',
        'at-zero',
        'off-by-three',
        'object-zero',
    ],
)
def test_reject_unlisted_page(damage, policy, strict):
    update = _Update(_certified())
    position = update.obj(update.new, b'(orphan)')
    update.hidden_page()
    kwargs = damage(update)
    raw_entries = kwargs.get('raw_entries', b'')
    if raw_entries.startswith(b'%d 1' % update.new):
        update.entries.clear()
    if raw_entries.startswith(b'0 1'):
        # avoid listing object 0 twice
        xref_start = len(update.data)
        update.data += b'xref\n%s%strailer\n' % (
            raw_entries,
            _entry(update.new, position),
        )
        update.data += b'<< /Size %d /Prev %d /Root %d 0 R >>\n' % (
            update.size,
            update.prev,
            update.root_id,
        )
        update._startxref(xref_start)
    else:
        update.table(**kwargs)
    result = _review(update.data, strict, policy)
    if policy is UNCHECKED_POLICY:
        _assert_accepted(result)
    else:
        _assert_rejected(result, 'in revision 2: ')


@pytest.mark.parametrize(
    'before, eol',
    [(b'', b'\n'), (b'% comment\n', b' \n')],
    ids=['19-byte-line', 'comment'],
)
def test_reject_unlisted_page_in_update_with_malformed_table(before, eol):
    update = _Update(_certified())
    position = update.obj(update.new, b'(orphan)', listed=False)
    update.hidden_page()
    raw_entries = before + _entry(update.new, position, eol)
    data = update.table(raw_entries=raw_entries).data
    _assert_accepted(_review(data, False, UNCHECKED_POLICY))
    _assert_rejected(_review(data, False), 'in revision 2: ')
    with pytest.raises(PdfStrictReadError, match='Malformed xref'):
        _review(data)


def test_no_changes_policy_rejects_unlisted_objects():
    update = _Update(_certified())
    update.hidden_page()
    result = _review(update.table().data, policy=NO_CHANGES_DIFF_POLICY)
    _assert_rejected(result, 'do not belong to any object')


def _no_objects(_update):
    pass


def _plain(update):
    update.obj(update.new, b'<< /A [(a % \\( (b)) <00>] /B 1 >>')
    update.obj(update.new + 1, _stream(b'endstream endobj 3 0 obj'))
    update.obj(update.new + 2, b'null')


def _crlf_stream(update):
    update.obj(update.new, b'<< /Length 3 >>\r\nstream\r\nabc\r\nendstream\r\n')


def _indirect_length(update):
    update.obj(update.new, _stream(b'abc', length=b'%d 0 R' % (update.new + 1)))
    update.obj(update.new + 1, b'3')


def _filler(update):
    update.data += b'\x00\t\x0c\r\n %%EOF\n'
    update.obj(update.new, b'null')
    update.data += b'%%EOF \n\n'


def _offset_at_whitespace(update):
    update.data += b'  \n'
    update.entries[update.new] = (
        update.obj(update.new, b'null', listed=False) - 2
    )


def _relist_old_object(update):
    update.entries[update.page_id] = update.old_position


@both_modes
@pytest.mark.parametrize(
    'prepare',
    [
        _no_objects,
        _plain,
        _crlf_stream,
        _indirect_length,
        _filler,
        _offset_at_whitespace,
        _relist_old_object,
    ],
)
def test_accept_accounted_update(prepare, strict):
    update = _Update(_certified())
    prepare(update)
    _assert_accepted(_review(update.table().data, strict))


def _comment_between_objects(update):
    update.data += b'% comment\n'


def _comment_before_object(update):
    update.data += b'%x\n'
    update.entries[update.new] = (
        update.obj(update.new, b'null', listed=False) - 3
    )


def _longer_eof_marker(update):
    update.data += b'%%EOF3 0 obj null endobj\n'


def _recombined_eof_marker(update):
    update.data += b'%%E%%EOFOF\n'


def _wrong_generation(update):
    update.obj(update.new, b'null', generation=1)


def _nested_object(update):
    inner = b'%d 0 obj null endobj' % (update.new + 1)
    update.obj(update.new, _stream(inner))
    update.entries[update.new + 1] = update.data.index(inner)


def _ambiguous_end_of_stream(update):
    data = b'endstream endobj junk!'
    length_id = update.new + 1
    update.obj(update.new, _stream(data, length=b'%d 0 R' % length_id))
    update.obj(length_id, b'%d' % len(data))


def _length_is_name(update):
    update.obj(update.new, _stream(b'abc', length=b'%d 0 R' % (update.new + 1)))
    update.obj(update.new + 1, b'/Foo')


def _no_endobj(update):
    update.obj(update.new, b'null')
    del update.data[-len(b'endobj\n') :]


def _entry_past_xref_section(update):
    update.entries[update.new] = len(update.data) + 10000


def _indirect_type(update):
    update.obj(update.new, _stream(b'', b'/Type %d 0 R' % (update.new + 1)))
    update.obj(update.new + 1, b'/Foo')


@both_modes
@pytest.mark.parametrize(
    'prepare, message',
    [
        (_comment_between_objects, 'do not belong to any object'),
        (_longer_eof_marker, 'do not belong to any object'),
        (_recombined_eof_marker, 'do not belong to any object'),
        (_comment_before_object, 'unexpected comment'),
        (_wrong_generation, 'does not match actual'),
        (_entry_past_xref_section, 'but the revision ends at'),
        (_nested_object, 'overlaps with data'),
        (_no_endobj, "Expected endobj"),
        (_length_is_name, 'is wrong'),
        (_ambiguous_end_of_stream, 'is ambiguous'),
        (_indirect_type, 'is not a direct object'),
    ],
)
def test_reject_unaccounted_data(prepare, message, strict):
    update = _Update(_certified())
    prepare(update)
    _assert_rejected(_review(update.table().data, strict), message)


@both_modes
@pytest.mark.parametrize(
    'body, message',
    [
        (b'null % comment', 'unexpected comment'),
        (b'null (surplus)', "Expected endobj"),
        (b'% comment\nnull', 'unexpected comment'),
        (b'<< /A 1 % comment\n >>', 'unexpected comment'),
        # a comment according to our parser, but not according to others
        (b'<00 %> endobj 3 0 obj null\n>', 'unexpected comment'),
        (b'[<</Length 1>>\nstream\nx\nendstream]', 'nested stream'),
        (_stream(b'abc', length=b'2'), "Expected 'endstream'"),
        # tolerated by the parser
        (b'<</Length 4>>\nstream\nabcendstream', "Expected 'endstream'"),
        (_stream(b'abc', length=b'-1'), 'is wrong'),
        (_stream(b'abc', length=b'9999999'), 'is wrong'),
        (_stream(b'abc', length=b'3.0'), 'is wrong'),
        (b'<< >>\nstream\nabc\nendstream', 'is wrong'),
        (b'<</Length 3>>\nstreamabc\nendstream', 'a line feed'),
        (b'<</Length 3>>\nstream\rabc\nendstream', 'a line feed'),
        (b'<< /Type /XRef /Root 1 0 R >>', 'is not used'),
        # exceeds the recursion limit
        (b'[' * 100_000, ''),
    ],
    ids=map(str, range(16)),
)
def test_reject_malformed_object(body, message, strict):
    update = _Update(_certified())
    update.obj(update.new, body)
    _assert_rejected(_review(update.table().data, strict), message)


@pytest.mark.parametrize(
    'kwargs, message',
    [
        ({'trailer': b'/A 1 /A 2'}, 'Multiple definitions'),
        ({'trailer': b'/XRefStm /Foo'}, 'hybrid reference'),
        ({'trailer': b'/A 1 % comment\n'}, 'unexpected comment'),
        (
            {'trailer': b'/A << /Length 1 >>\nstream\nx\nendstream'},
            'nested stream',
        ),
        (
            {
                'trailer': b'/Length 1',
                'before_startxref': b'stream\nx\nendstream\n',
            },
            'followed by stream data',
        ),
        ({'before_startxref': b'% comment\n'}, 'unexpected comment'),
        ({'raw_entries': b'5 1\n0000000009 99999 n \n'}, 'marked as in use'),
        ({'raw_entries': b'% 3 0 obj\n'}, 'unexpected comment'),
        ({'raw_entries': b'5 % 3 0 obj\n0\n'}, 'unexpected comment'),
        ({'raw_entries': b'5 0 % 3 0 obj\n'}, 'unexpected comment'),
        # the reader ignores entries if it doesn't recognise the marker
        ({'raw_entries': b'5 1\n3 0 obj<</Type/Page>'}, 'Malformed xref'),
        ({'raw_entries': b'5 1\n3\t0\tobj[() 00000 f \n'}, 'Malformed xref'),
        ({'raw_entries': b'5 1\n-000000009 00000 n \n'}, 'is not there'),
    ],
)
def test_reject_malformed_section_nonstrict(kwargs, message):
    update = _Update(_certified()).table(**kwargs)
    _assert_rejected(_review(update.data, strict=False), message)


@both_modes
def test_reject_comment_before_trailer_dictionary(strict):
    data = _Update(_certified()).table().data
    head, _, tail = data.rpartition(b'trailer')
    _assert_rejected(
        _review(head + b'trailer % 3 0 obj' + tail, strict),
        'unexpected comment',
    )


def test_reject_duplicate_keys_in_object_nonstrict():
    update = _Update(_certified())
    update.obj(update.new, b'<< /A 1 /A 2 >>')
    _assert_rejected(
        _review(update.table().data, strict=False), 'Multiple definitions'
    )


@both_modes
@pytest.mark.parametrize('with_update', [True, False])
@pytest.mark.parametrize(
    'junk, ok',
    [
        (b'\r\n\x00 %%EOF\n', True),
        (b'junk\n', False),
        (b'% comment\n', False),
        (b'3 0 obj\nnull\nendobj\nstartxref\n%d\n%%%%EOF\n', False),
    ],
)
def test_data_after_last_revision(junk, ok, with_update, strict):
    update = _Update(_certified())
    if with_update:
        update.table()
    if b'%d' in junk:
        startxref = PdfFileReader(BytesIO(bytes(update.data))).last_startxref
        junk = junk % startxref
    result = _review(update.data + junk, strict)
    if ok:
        assert isinstance(result, DiffResult)
    else:
        _assert_rejected(result, 'in the data after the last revision')


@both_modes
@pytest.mark.parametrize(
    'raw_object, ok',
    [
        (b'%d 0 obj%% comment\nnull\nendobj\n', True),
        (b'%% comment\n%d 0 obj\nnull\nendobj\n', False),
        (b'%d%% 0 obj\nnull\nendobj\n', False),
    ],
)
def test_relist_old_object_with_comment(raw_object, ok, strict):
    # signed the hard way: comments are not something that our writer produces
    original = _Update(MINIMAL)
    idnum = original.new
    position = len(original.data)
    original.data += raw_object % idnum
    original.size = idnum + 1
    update = _Update(_certified(bytes(original.table().data)))
    update.entries[idnum] = position
    # not allowed by the policy's rules, so only consider the check at hand
    r = PdfFileReader(BytesIO(bytes(update.table().data)), strict=strict)
    base = r.get_historical_resolver(r.embedded_signatures[0].signed_revision)
    if ok:
        check_update_coverage(r, base)
    else:
        with pytest.raises(SuspiciousModification, match='is not there'):
            check_update_coverage(r, base)


@both_modes
def test_reject_junk_between_updates(strict):
    first = _Update(_certified()).table()
    second = _Update(bytes(first.data + b'3 0 obj null endobj\n')).table()
    _assert_rejected(_review(second.data, strict), 'in revision 3: ')


@both_modes
def test_reject_forward_reference_into_later_update(strict):
    first = _Update(_certified())
    placeholder = len(first.data)
    first.entries[first.new] = placeholder
    first.table()
    second = _Update(bytes(first.data))
    position = second.obj(first.new, b'null')
    second.table()
    data = bytes(second.data).replace(
        b'%010d 00000 n' % placeholder, b'%010d 00000 n' % position
    )
    _assert_rejected(_review(data, strict), 'but the revision ends at')


@both_modes
def test_reject_sections_out_of_file_order(strict):
    update = _Update(_certified())
    prev, first_position = update.prev, len(update.data)
    # The first section in the file refers to the second one. All positions
    # involved have the same number of digits.
    second_position = len(_Update(_certified()).table().data)
    update.prev = second_position
    update.table()
    assert len(update.data) == second_position
    update.prev = prev
    update.table()
    data = bytes(update.data).replace(
        b'startxref\n%d' % second_position, b'startxref\n%d' % first_position
    )
    _assert_rejected(_review(data, strict), 'do not belong to any object')


@both_modes
def test_reject_section_in_signed_data(strict):
    def _original(prev):
        w = IncrementalPdfFileWriter(BytesIO(MINIMAL))
        section = b'xref\n0 0\ntrailer\n<< /Size 100 /Prev %010d >>\n' % prev
        w.add_object(generic.StreamObject(stream_data=section))
        out = BytesIO()
        w.write(out)
        return out.getvalue()

    startxref = _Update(_certified(_original(0))).prev
    signed = _certified(_original(startxref))
    update = _Update(signed)._startxref(signed.index(b'xref\n0 0\n'))
    _assert_rejected(_review(update.data, strict), 'not in file order')


def _objstm(members, extra=b'', first=None, count=None, compress=False):
    header = body = b''
    for idnum, member in members:
        header += b'%d %d ' % (idnum, len(body))
        body += member + b' '
    data = header + body
    if compress:
        data = zlib.compress(data)
        extra += b'/Filter /FlateDecode'
    return _stream(
        data,
        b'/Type /ObjStm /N %d /First %d %s'
        % (
            len(members) if count is None else count,
            len(header) if first is None else first,
            extra,
        ),
    )


@both_modes
@pytest.mark.parametrize('compress', [True, False])
def test_accept_object_stream(compress, strict):
    update = _Update(_certified(MINIMAL_XREF))
    n = update.new
    members = [(n + 1, b'(a)'), (n + 2, b'(b)')]
    update.obj(n, _objstm(members, compress=compress))
    update.obj(n + 3, _objstm([]))
    update.entries.update({n + 1: (n, 0), n + 2: (n, 1)})
    update.with_xref_stream(listed=True)
    _assert_accepted(_review(update.data, strict))


@both_modes
@pytest.mark.parametrize(
    'objstm_kwargs, entries, message',
    [
        ({}, {}, 'at index 0 in object stream'),
        ({}, {1: 0}, 'at index 1 in object stream'),
        ({}, {1: 1, 2: 0}, 'at index 0 in object stream'),
        ({}, {1: 0, 2: 1, 3: 2}, 'points to index 2'),
        ({'first': 9999}, {1: 0, 2: 1}, 'wrong length'),
        ({'count': 1}, {1: 0}, 'header has the wrong size'),
        ({'count': 3}, {1: 0, 2: 1}, 'header is malformed'),
        ({'first': 0, 'count': -1}, {}, 'header has the wrong size'),
        ({'extra': b'/Foo 1 0 R'}, {1: 0, 2: 1}, 'indirect references'),
        ({'extra': b'/Foo [1 0 R]'}, {1: 0, 2: 1}, 'indirect references'),
    ],
)
def test_reject_object_stream(objstm_kwargs, entries, message, strict):
    update = _Update(_certified(MINIMAL_XREF))
    n = update.new
    update.obj(n, _objstm([(n + 1, b'(a)'), (n + 2, b'(b)')], **objstm_kwargs))
    update.entries.update({n + num: (n, ix) for num, ix in entries.items()})
    update.with_xref_stream(listed=True)
    _assert_rejected(_review(update.data, strict), message)


@both_modes
def test_reject_object_stream_in_update_with_table(strict):
    update = _Update(_certified())
    update.obj(update.new, _objstm([(update.page_id, b'null')]))
    _assert_rejected(_review(update.table().data, strict), 'is not listed')


def test_reject_object_stream_with_nonzero_generation():
    update = _Update(_certified())
    position = update.obj(update.new, _objstm([]), listed=False, generation=1)
    update.table(raw_entries=b'%d 1\n%010d 00001 n \n' % (update.new, position))
    _assert_rejected(_review(update.data, False), 'nonzero generation')


@both_modes
@pytest.mark.parametrize('define', [True, False])
def test_reject_entry_in_something_else_than_object_stream(define, strict):
    update = _Update(_certified(MINIMAL_XREF))
    if define:
        update.obj(update.new, b'<< /Type /ObjStm >>')
    update.entries[update.new + 1] = (update.new, 0)
    update.with_xref_stream(listed=True)
    _assert_rejected(
        _review(update.data, strict),
        'expected an object stream' if define else 'does not exist',
    )


@pytest.mark.parametrize('replaced_later', [True, False])
@pytest.mark.parametrize('ix, ok', [(0, True), (1, False)])
def test_relist_member_of_older_object_stream(ix, ok, replaced_later):
    first = _Update(_certified(MINIMAL_XREF))
    n = first.new
    first.obj(n, _objstm([(n + 1, b'(a)'), (n + 2, b'(b)')]))
    first.entries.update({n + 1: (n, 0), n + 2: (n, 1)})
    first.with_xref_stream(listed=True)

    update = _Update(bytes(first.data))
    update.entries[n + 1] = (n, ix)
    update.with_xref_stream(listed=True)
    if replaced_later:
        update = _Update(bytes(update.data))
        update.obj(n, _objstm([]))
        update.with_xref_stream(listed=True)

    r = PdfFileReader(BytesIO(bytes(update.data)))
    # not all of these are allowed by the policy's rules, so only consider
    # the check at hand
    policy = StandardDiffPolicy([], None)
    policy.apply = lambda **_: DiffResult(ModificationLevel.LTA_UPDATES, set())
    result = policy.review_file(r, 1)
    if ok:
        _assert_accepted(result)
    else:
        _assert_rejected(result, 'points to index 1')


@both_modes
@pytest.mark.parametrize('listed', [True, False])
def test_accept_new_xref_stream(listed, strict):
    update = _Update(_certified(MINIMAL_XREF)).with_xref_stream(listed=listed)
    _assert_accepted(_review(update.data, strict))


def test_reject_unlisted_xref_stream_with_reused_number():
    signed = _certified(MINIMAL_XREF)
    update = _Update(signed)
    update.with_xref_stream(idnum=update.page_id)
    _assert_rejected(_review(update.data, False), 'object number is not new')


def test_reject_unlisted_xref_stream_with_free_old_number():
    # in range for the signed revision, but never defined
    w = IncrementalPdfFileWriter(BytesIO(MINIMAL_XREF))
    unused = w.allocate_placeholder().idnum
    out = BytesIO()
    w.update_root()
    w.write(out)
    update = _Update(_certified(out.getvalue()))
    update.with_xref_stream(idnum=unused)
    _assert_rejected(_review(update.data), 'object number is not new')


def test_reject_unlisted_xref_stream_defining_dangling_ref():
    update = _Update(_certified(MINIMAL_XREF, dangling_id=100))
    update.size = 101
    update.with_xref_stream(idnum=100)
    _assert_rejected(_review(update.data), 'object number is not new')


def test_reject_unlisted_xref_stream_with_nonzero_generation():
    update = _Update(_certified(MINIMAL_XREF)).with_xref_stream(generation=1)
    _assert_rejected(_review(update.data), 'object number is not new')


def test_reject_xref_stream_listed_elsewhere():
    update = _Update(_certified(MINIMAL_XREF))
    update.obj(update.new + 9, b'null')
    update.with_xref_stream()
    _assert_rejected(_review(update.data), 'does not point to the cross-ref')


def _hybrid(
    update,
    stream_entries,
    main_entries=None,
    raw_entries=b'',
    extra=b'',
    listed=False,
):
    position = update.xref_stream(
        update.new + 9, stream_entries, extra=extra, listed=listed
    )
    return update.table(
        entries=main_entries or {},
        raw_entries=raw_entries,
        trailer=b'/XRefStm %d' % position,
    )


@pytest.mark.parametrize('original', [MINIMAL, MINIMAL_HYBRID])
@pytest.mark.parametrize('listed', [True, False])
def test_accept_hybrid_update(original, listed):
    update = _Update(_certified(original))
    n = update.new
    update.obj(n, b'(a)')
    update.obj(n + 1, _objstm([(n + 2, b'(b)')]))
    _hybrid(
        update,
        {n + 1: update.entries[n + 1], n + 2: (n + 1, 0)},
        main_entries={n: update.entries[n]},
        raw_entries=b'%d 1\n0000000000 65535 f \n' % (n + 2),
        extra=b'/Root %d 0 R' % update.root_id,
        listed=listed,
    )
    result = _review(update.data, strict=False)
    _assert_accepted(result)


@pytest.mark.parametrize(
    'prepare, message',
    [
        (_without_entries, 'do not belong to any object'),
        (lambda u: {u.new: 20}, 'that object is not there'),
        (lambda u: {0: 20}, 'marked as in use'),
        (lambda u: {u.new: 9999999}, 'but the revision ends at'),
    ],
    ids=['unlisted', 'wrong-target', 'object-zero', 'past-eof'],
)
def test_reject_hybrid_update(prepare, message):
    update = _Update(_certified())
    update.obj(update.new, b'(a)')
    _hybrid(update, prepare(update))
    result = _review(update.data, strict=False)
    _assert_rejected(result, 'which uses hybrid references')
    assert message in str(result)
    _assert_accepted(_review(update.data, False, UNCHECKED_POLICY))


@pytest.mark.parametrize(
    'raw_entry', [b'%010d 00000 n \n', b'0000000000 00001 f \n']
)
def test_reject_contradictory_hybrid_entries(raw_entry):
    update = _Update(_certified())
    n = update.new
    first = update.obj(n, b'(a)')
    second = update.obj(n, b'(b)')
    if b'%' in raw_entry:
        raw_entry = raw_entry % first
    _hybrid(update, {n: second}, raw_entries=b'%d 1\n%s' % (n, raw_entry))
    _assert_rejected(
        _review(update.data, strict=False),
        'contradicts the cross-reference table',
    )


def test_reject_hybrid_objstm_entry_contradicting_generation():
    update = _Update(_certified())
    n = update.new
    position = update.obj(n, b'(a)', listed=False, generation=1)
    _hybrid(
        update,
        {n: (n + 1, 0)},
        raw_entries=b'%d 1\n%010d 00001 n \n' % (n, position),
    )
    _assert_rejected(
        _review(update.data, strict=False),
        'contradicts the cross-reference table',
    )


@pytest.mark.parametrize('extra', [b'/Root 100 0 R', b'/Encrypt 100 0 R'])
def test_reject_hybrid_stream_contradicting_trailer(extra):
    update = _hybrid(_Update(_certified()), {}, extra=extra)
    _assert_rejected(
        _review(update.data, strict=False), 'contradicts the trailer'
    )


def test_reject_hybrid_stream_in_later_update():
    first = _Update(_certified())
    first.table(trailer=b'/XRefStm %010d' % 0)
    second = _Update(bytes(first.data).replace(b'/XRefStm', b'/Ignored'))
    position = second.xref_stream(second.new + 9, {})
    second.entries[second.new + 9] = position
    second.table()
    data = bytes(second.data).replace(
        b'/Ignored %010d' % 0, b'/XRefStm %010d' % position
    )
    _assert_rejected(_review(data, strict=False), 'is not part of the revision')


@pytest.mark.parametrize('followed_by_hybrid', [True, False])
def test_xref_stream_object_without_use(followed_by_hybrid):
    first = _Update(_certified())
    idnum = first.new + 1
    position = first.xref_stream(idnum, {})
    first.entries[idnum] = position
    first.table()
    if followed_by_hybrid:
        second = _Update(bytes(first.data))
        second.table(trailer=b'/XRefStm %d' % position)
        _assert_accepted(_review(second.data, strict=False))
    else:
        _assert_rejected(_review(first.data, strict=False), 'is not used')
        second = _Update(bytes(first.data)).table()
        _assert_rejected(_review(second.data, strict=False), 'is not used')
        # using a different hybrid stream doesn't help
        third = _hybrid(_Update(bytes(first.data)), {})
        _assert_rejected(_review(third.data, strict=False), 'is not used')


@both_modes
@pytest.mark.parametrize('tamper', [True, False])
@pytest.mark.parametrize('original', [MINIMAL, MINIMAL_XREF])
@freeze_time('2020-11-01')
def test_encrypted_update(original, tamper, strict):
    password = 'secret'
    out = BytesIO(_certified(original, password))
    # use the regular writer, since this requires actual encryption
    w = IncrementalPdfFileWriter(out)
    w.encrypt(password)
    w.stream_xrefs = True
    objstm = w.prepare_object_stream()
    refs = [
        w.add_object(generic.pdf_string(text), obj_stream=objstm)
        for text in ('a', 'b')
    ]
    w.add_object(generic.StreamObject(stream_data=b'abc'))
    if tamper:
        # make the xref stream forget about one of the objects
        def _iter():
            yield from list(objstm._obj_refs.items())[:1]

        objstm.__class__ = type(
            'Forgetful', (type(objstm),), {'__iter__': lambda _: _iter()}
        )
    w.write_in_place()

    result = _review(out.getvalue(), strict, password=password)
    if tamper:
        _assert_rejected(result, f'object {refs[1].idnum} at index 1')
    else:
        _assert_accepted(result)


def test_results_are_cached_and_stream_position_is_preserved():
    first = _Update(_certified())
    first.obj(first.new, b'null')
    second = _Update(bytes(first.table().data))
    second.obj(second.new, b'null')
    r = PdfFileReader(BytesIO(bytes(second.table().data)))
    r.stream.seek(12)
    assert isinstance(DEFAULT_DIFF_POLICY.review_file(r, 2), DiffResult)
    assert list(r._update_coverage_cache) == [3]
    cached = r._update_coverage_cache[3]
    assert isinstance(DEFAULT_DIFF_POLICY.review_file(r, 1), DiffResult)
    assert r._update_coverage_cache.keys() == {2, 3}
    assert r._update_coverage_cache[3] is cached

    r.stream.seek(12)
    assert isinstance(NO_CHANGES_DIFF_POLICY.review_file(r, 3), DiffResult)
    assert r.stream.tell() == 12


# The tests below use complete examples of updates that trick other software
# into displaying a different page, to make sure that the rules that are only
# there for that purpose don't get lost.


def _page(contents_id, parent_id=2):
    return (
        b'<</Type/Page/Parent %d 0 R/MediaBox[0 0 200 200]/Contents %d 0 R'
        b'/Resources<</Font<</F1<</Type/Font/Subtype/Type1'
        b'/BaseFont/Times-Roman>>>>>>>>'
    ) % (parent_id, contents_id)


def _changed_contents():
    return _stream(b'BT /F1 18 Tf 20 100 Td (CHANGED) Tj ET')


def _changed_page_object(update):
    # all on one line, and with the contents in a separate object
    update.obj(update.new, _changed_contents())
    return b'%d 0 obj %s endobj' % (update.page_id, _page(update.new))


def _page_in_hex_string_comment(update):
    page = _changed_page_object(update)
    update.obj(update.new + 1, b'<00 %%> endobj %s\n>' % page)


def _data_with_decoy_end(update):
    return b'x\nendstream\nendobj\n%s\n%d 0 obj\n<<>>\nstream\ny' % (
        _changed_page_object(update),
        update.new + 3,
    )


def _page_in_stream_without_line_feed(update):
    data = _data_with_decoy_end(update)
    update.obj(
        update.new + 1,
        b'<</Length %d>>\nstream%s\nendstream' % (len(data), data),
    )


def _page_in_unlisted_object_stream_member(update):
    _changed_page_object(update)
    update.obj(update.new + 1, _objstm([(update.page_id, _page(update.new))]))


def _page_in_stream_with_ambiguous_end(update):
    data = _data_with_decoy_end(update)
    update.obj(
        update.new + 1, _stream(data, length=b'%d 0 R' % (update.new + 2))
    )
    update.obj(update.new + 2, b'%d' % len(data))


def _replace_root(update, dictionary_only):
    n = update.new
    update.obj(n, _changed_contents())
    update.obj(n + 1, b'<</Type/Pages/Kids[%d 0 R]/Count 1>>' % (n + 2))
    update.obj(n + 2, _page(n, parent_id=n + 1))
    update.obj(n + 3, b'<</Type/Catalog/Pages %d 0 R>>' % (n + 1))
    xref = b'/Type/XRef/Size %d/W[1 1 1]/Index[0 0]/Root %d 0 R' % (
        n + 5,
        n + 3,
    )
    update.obj(
        n + 4, b'<<%s>>' % xref if dictionary_only else _stream(b'', xref)
    )


def _root_in_unused_xref_stream(update):
    _replace_root(update, dictionary_only=False)


def _root_in_unused_xref_dictionary(update):
    _replace_root(update, dictionary_only=True)


def _with_settings(**kwargs):
    def _disable(monkeypatch):
        settings = dataclasses.replace(update_coverage._SETTINGS, **kwargs)
        monkeypatch.setattr(update_coverage, '_SETTINGS', settings)

    return _disable


def _without_method(name):
    def _disable(monkeypatch):
        monkeypatch.setattr(
            update_coverage._UpdateCheck, name, lambda *_args: None
        )

    return _disable


def _without_end_keyword_search(monkeypatch):
    monkeypatch.setattr(update_coverage, '_END_KEYWORD', re.compile(b'(?!)'))


# name -> (payload, message, way to disable the rule)
DISGUISED_PAYLOADS = {
    'hex-string-comment': (
        _page_in_hex_string_comment,
        'unexpected comment',
        _with_settings(comments=CommentHandling.SKIP),
    ),
    'no-line-feed': (
        _page_in_stream_without_line_feed,
        'not followed by a line feed',
        _with_settings(extents=ExtentHandling.LENIENT),
    ),
    'unlisted-object-stream-member': (
        _page_in_unlisted_object_stream_member,
        'is not listed',
        _without_method('_check_object_streams'),
    ),
    'ambiguous-end': (
        _page_in_stream_with_ambiguous_end,
        'is ambiguous',
        _without_end_keyword_search,
    ),
    'unused-xref-stream': (
        _root_in_unused_xref_stream,
        'is not used',
        _without_method('_check_xref_stream_usage'),
    ),
    'unused-xref-dictionary': (
        _root_in_unused_xref_dictionary,
        'is not used',
        _without_method('_check_xref_stream_usage'),
    ),
}


def disguised_update(name, damage) -> bytes:
    update = _Update(_certified())
    DISGUISED_PAYLOADS[name][0](update)
    if damage == 'huge-size':
        update.size = 99999999
    else:
        update.entry_eol = b'\n'
    return bytes(update.table(with_root='xref' not in name).data)


@pytest.mark.parametrize(
    'damage, strict',
    [('huge-size', True), ('huge-size', False), ('19-byte-lines', False)],
)
@pytest.mark.parametrize('name', DISGUISED_PAYLOADS)
def test_reject_disguised_payload(name, damage, strict, monkeypatch):
    data = disguised_update(name, damage)
    _, message, disable_rule = DISGUISED_PAYLOADS[name]
    _assert_rejected(_review(data, strict), message)

    # make sure that it's really this rule that makes the difference
    disable_rule(monkeypatch)
    _assert_accepted(_review(data, strict))


def update_with_misaligned_table() -> bytes:
    """
    Software that relies on all entries being 20 bytes long interprets the
    subsections of this table differently: it'll read the header ``25 6`` as
    ``5 6``, and drops the first 5 digits of the last entry's offset.
    """
    w = IncrementalPdfFileWriter(BytesIO(MINIMAL))
    for _ in range(4):
        w.add_object(generic.NullObject())
    contents = w.add_object(
        generic.StreamObject(stream_data=b'BT /F1 18 Tf (Hello World) Tj ET')
    )
    assert contents.idnum == 10
    page = w.root['/Pages']['/Kids'][0]
    page['/Contents'] = contents
    w.update_container(page)
    out = BytesIO()
    w.write(out)
    update = _Update(_certified(out.getvalue()))

    payload = b'10 0 obj\n%s\nendobj\n' % _changed_contents()
    position = update.obj(40, _stream(payload))
    payload_position = update.data.index(payload, position)
    for idnum in range(25, 30):
        update.obj(idnum, b'null')
    padding = payload_position + 10**5 - len(update.data)
    update.data += b' ' * padding
    update.obj(30, b'null')

    xref_position = len(update.data)
    update.data += b'xref\n0 1\n0000000000 65535 f\n25 6\n'
    for idnum in range(25, 31):
        update.data += b'%010d 00000 n\n' % update.entries[idnum]
    update.data += b'000000' + _entry(40, position)
    update.data += b'trailer\n<< /Size 41 /Root 1 0 R /Prev %d >>\n' % (
        update.prev
    )
    return bytes(update._startxref(xref_position).data)


def update_with_gap_before_table(gap=b'\x00') -> bytes:
    """
    Not all software skips the gap.
    """
    update = _Update(_certified())
    page = _changed_page_object(update)
    update.obj(update.new + 1, _stream(b'\n%s\n' % page))
    data = bytes(update.table().data)
    head, _, tail = data.rpartition(b'xref\n0 1')
    return head + gap + b'xref\n0 1' + tail


@pytest.mark.parametrize(
    'generate, message',
    [
        (update_with_misaligned_table, 'Malformed xref table entry'),
        (update_with_gap_before_table, 'unexpected whitespace'),
        (
            lambda: update_with_gap_before_table(b' '),
            'unexpected whitespace',
        ),
        (
            lambda: update_with_gap_before_table(b'\r\n'),
            'unexpected whitespace',
        ),
    ],
    ids=['misaligned', 'nul-gap', 'space-gap', 'crlf-gap'],
)
def test_strict_mode_refuses_ambiguous_xref_table(generate, message):
    data = generate()
    with pytest.raises(PdfStrictReadError, match=message):
        _review(data)
    # known limitation: we have to make do with the parser's interpretation
    _assert_accepted(_review(data, strict=False))
