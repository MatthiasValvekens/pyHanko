from io import BytesIO

import pytest
from pyhanko.pdf_utils import generic, misc
from pyhanko.pdf_utils.parser_settings import (
    STRICT_PARSER_SETTINGS,
    CommentHandling,
    ExtentHandling,
    ParserSettings,
)
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.pdf_utils.xref import parse_object_stream_header
from pyhanko_testing_commons.test_data.samples import MINIMAL

NO_COMMENTS = ParserSettings(comments=CommentHandling.REFUSE)
LOCATION = len(MINIMAL)
REF = generic.Reference(5, 0)


def _with_object(raw_object: bytes) -> bytes:
    xref_location = LOCATION + len(raw_object)
    return MINIMAL + (
        b'%sxref\n5 1\n%010d 00000 n \n'
        b'trailer\n<< /Root 1 0 R /Size 6 /Prev 565 >>\n'
        b'startxref\n%d\n%%%%EOF\n'
    ) % (raw_object, LOCATION, xref_location)


def _read(raw_object: bytes, strict: bool):
    r = PdfFileReader(BytesIO(_with_object(raw_object)), strict=strict)
    return r.get_object(REF)


@pytest.mark.parametrize(
    'body, data, err',
    [
        (b'/Length 4>>\nstream\nabcendstream', b'abc', "'endstream'"),
        (b'/Length 3>>\nstream\nabc%x\nendstream', b'abc', "'endstream'"),
        (b'/Length 3>>\nstream \nabc\nendstream', b'abc', 'a line feed'),
        (b'/Length 3>>\nstream\rabc\nendstream', b'abc', 'a line feed'),
        (b'/Length 3>>\nstreamabc\nendstream', b'abc', 'a line feed'),
        (
            b'/Length 3/Length 9>>\nstream\nabc\nendstream',
            b'abc',
            'Multiple definitions',
        ),
    ],
)
def test_stream_with_ambiguous_extent(body, data, err):
    raw_object = b'5 0 obj\n<<%s\nendobj\n' % body
    assert _read(raw_object, strict=False).data == data
    with pytest.raises(misc.PdfStrictReadError, match=err):
        _read(raw_object, strict=True)


@pytest.mark.parametrize(
    'raw_object, expected, err',
    [
        (b'5 0 obj\n[1]\n', [1], 'Expected endobj'),
        (b'5 0 obj\n<</A 1>x\nendobj\n', {'/A': 1}, "Expected '>>'"),
        (
            b'5 0 obj\n[<</Length 1>>\nstream\nx\nendstream]\nendobj\n',
            [{'/Length': 1}],
            'nested stream',
        ),
        (
            b'5 0 obj\n<</A <</Length 1>>\nstream\nx\nendstream>>\nendobj\n',
            {'/A': {'/Length': 1}},
            'nested stream',
        ),
        (b'5 0 xyz\n[1]\nendobj\n', [1], 'object header'),
        (b'+5 0 obj\n[1]\nendobj\n', [1], 'object header'),
        (b'5 0_0 obj\n[1]\nendobj\n', [1], 'object header'),
    ],
)
def test_object_with_ambiguous_extent(raw_object, expected, err):
    assert _read(raw_object, strict=False) == expected
    with pytest.raises(misc.PdfReadError, match=err):
        _read(raw_object, strict=True)


@pytest.mark.parametrize(
    'length', [b'', b'/Length -1', b'/Length 99999', b'/Length 3.0']
)
def test_wrong_stream_length_strict(length):
    with pytest.raises(misc.PdfStrictReadError, match='length .* is wrong'):
        _read(
            b'5 0 obj\n<<%s>>\nstream\nabc\nendstream\nendobj\n' % length,
            strict=True,
        )


@pytest.mark.parametrize('strict', [True, False])
@pytest.mark.parametrize('eol', [b'\n', b'\r\n'])
@pytest.mark.parametrize('trailing', [b'', b'\n', b'\r\n', b' \n'])
def test_unambiguous_stream(eol, trailing, strict):
    stm = _read(
        b'5 0 obj\n<</Length 4>>\nstream%s\nab%%%sendstream\nendobj\n'
        % (eol, trailing),
        strict=strict,
    )
    assert stm.data == b'\nab%'


@pytest.mark.parametrize(
    'raw_object',
    [
        b'%x\n5 0 obj\n[1]\nendobj\n',
        b'5 0 obj%x\n[1]\nendobj\n',
        b'5 0 obj\n[%x\n1]\nendobj\n',
        b'5 0 obj\n[1 %x\n]\nendobj\n',
        b'5 0 obj\n<<%x\n/A 1>>\nendobj\n',
        b'5 0 obj\n<</A %x\n1>>\nendobj\n',
        b'5 0 obj\n<</A 1%x\n/B 2>>\nendobj\n',
        b'5 0 obj\n<</A <</B [%x\n]>> >>\nendobj\n',
        b'5 0 obj\n<00%x>\n>\nendobj\n',
        b'5 0 obj\n[1]%x\nendobj\n',
        b'5 0 obj\n<</A 1>>%x\nendobj\n',
        b'5 0 obj\n<</Length 1>>%x\nstream\nx\nendstream\nendobj\n',
        b'5 0 obj\n<</Length 1>>\nstream\nx\nendstream%x\nendobj\n',
        b'5 0 obj\n<</Length 1>>\nstream\nx%x\nendstream\nendobj\n',
    ],
)
def test_refuse_comments_on_request(raw_object):
    r = PdfFileReader(BytesIO(_with_object(raw_object)), strict=False)
    assert r.get_object(REF) is not None
    with pytest.raises(misc.PdfReadError, match='unexpected comment'):
        r._read_object_at(LOCATION, REF, NO_COMMENTS)


@pytest.mark.parametrize('extents', ExtentHandling)
@pytest.mark.parametrize(
    'raw_object',
    [
        b'5 0 obj\n[(a%b) (\\(%\n) <</A (%)>>]\nendobj',
        b'5 0 obj\n<</Length 5>>\nstream\n%x\n%y\nendstream\nendobj',
    ],
)
def test_percent_sign_is_not_always_a_comment(raw_object, extents):
    settings = ParserSettings(CommentHandling.REFUSE, extents)
    data = _with_object(raw_object + b'\n%x\n')
    r = PdfFileReader(BytesIO(data))
    r._read_object_at(LOCATION, REF, settings)
    assert r.stream.tell() == LOCATION + len(raw_object)


def test_comment_before_object_without_line_ending():
    with pytest.raises(misc.PdfStreamError):
        generic.read_object(BytesIO(b'%x'), REF)


def test_comment_before_object():
    assert generic.read_object(BytesIO(b'%x\n%y\n 1'), REF) == 1
    with pytest.raises(misc.PdfReadError, match='unexpected comment'):
        generic.read_object(BytesIO(b'%x\n1'), REF, settings=NO_COMMENTS)


@pytest.mark.parametrize(
    'settings', [ParserSettings(), STRICT_PARSER_SETTINGS, NO_COMMENTS]
)
@pytest.mark.parametrize('header', [b'5 0 6 12', b' 5\n0\r\n6  12 (a)'])
def test_object_stream_header(header, settings):
    entries = parse_object_stream_header(BytesIO(header), 2, settings)
    assert list(entries) == [(5, 0), (6, 12)]


@pytest.mark.parametrize('header', [b'+5 0', b'5 -1', b'5 1.0', b'5 1-'])
def test_object_stream_header_unsigned_integers_only(header):
    entries = parse_object_stream_header(
        BytesIO(header), 1, STRICT_PARSER_SETTINGS
    )
    with pytest.raises(ValueError):
        next(entries)


def test_object_stream_header_signed_number_nonstrict():
    entries = parse_object_stream_header(BytesIO(b'+5 0'), 1)
    assert next(entries) == (5, 0)


def test_object_stream_header_comment():
    header = b'5 %x\n0'
    assert next(parse_object_stream_header(BytesIO(header), 1)) == (5, 0)
    with pytest.raises(misc.PdfReadError, match='unexpected comment'):
        next(parse_object_stream_header(BytesIO(header), 1, NO_COMMENTS))


@pytest.mark.parametrize('garbage', [b'x', b'.', b'1.2.3'])
def test_object_stream_header_is_read_lazily(garbage):
    entries = parse_object_stream_header(BytesIO(b'5 0 ' + garbage), 2)
    assert next(entries) == (5, 0)
    with pytest.raises(ValueError):
        next(entries)
