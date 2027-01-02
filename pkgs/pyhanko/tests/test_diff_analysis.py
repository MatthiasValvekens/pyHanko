import binascii
import functools
import os
import re
from datetime import UTC, datetime
from io import BytesIO
from itertools import product
from pathlib import Path

import pytest
from freezegun.api import freeze_time
from pyhanko.pdf_utils import generic, misc
from pyhanko.pdf_utils.content import RawContent
from pyhanko.pdf_utils.generic import Reference, TrailerReference, pdf_name
from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
from pyhanko.pdf_utils.layout import BoxConstraints
from pyhanko.pdf_utils.misc import PdfError, PdfReadError, PdfStrictReadError
from pyhanko.pdf_utils.reader import (
    HistoricalResolver,
    PdfFileReader,
    RawPdfPath,
)
from pyhanko.pdf_utils.writer import PdfFileWriter, copy_into_new_writer
from pyhanko.pdf_utils.xref import ObjectStream
from pyhanko.sign import PdfTimeStamper, fields, signers
from pyhanko.sign.diff_analysis import (
    DEFAULT_DIFF_POLICY,
    NO_CHANGES_DIFF_POLICY,
    DiffResult,
    DocInfoRule,
    ModificationLevel,
    QualifiedWhitelistRule,
    ReferenceUpdate,
    StandardDiffPolicy,
    SuspiciousModification,
    XrefStreamRule,
)
from pyhanko.sign.diff_analysis.rules_api import (
    Context,
    RelativeContext,
    _eq_deref,
)
from pyhanko.sign.diff_analysis.usage_ledger import (
    MAX_REPORTED_OBJECTS,
    MAX_REPORTED_USAGES,
)
from pyhanko.sign.validation import (
    SignatureCoverageLevel,
    validate_pdf_signature,
)
from pyhanko.sign.validation.settings import KeyUsageConstraints
from pyhanko_testing_commons.test_data.samples import (
    MINIMAL,
    MINIMAL_ONE_FIELD,
    MINIMAL_ONE_FIELD_TAGGED,
    MINIMAL_TWO_FIELDS,
    MINIMAL_TWO_FIELDS_TAGGED,
    MINIMAL_TWO_PAGES,
    MINIMAL_XREF,
    PDF_DATA_DIR,
    SHARED_NESTED_RESOURCES,
    SIMPLE_FORM,
    TEST_DIR,
    TEXTFIELD_GROUP,
    TEXTFIELD_GROUP_VAR,
    read_all,
    simple_page,
)
from pyhanko_testing_commons.test_utils.signing_commons import (
    DUMMY_TS,
    FROM_CA,
    FROM_ECC_CA,
    SELF_SIGN,
    live_testing_vc,
    notrust_v_context,
    simple_v_context,
    val_trusted,
    val_trusted_but_modified,
    val_untrusted,
)

from .diff_analysis_golden import GOLDEN_OUTCOMES
from .test_pades import PADES


def _cross_linked_pages(n_pages: int) -> bytes:
    # every page carries a link to every other page
    w = PdfFileWriter()
    pages = [w.insert_page(simple_page(w, f'Page {i}')) for i in range(n_pages)]
    for src in pages:
        for dest in pages:
            if dest == src:
                continue
            link = generic.DictionaryObject(
                {
                    pdf_name('/Type'): pdf_name('/Annot'),
                    pdf_name('/Subtype'): pdf_name('/Link'),
                    pdf_name('/Rect'): generic.ArrayObject(
                        map(generic.NumberObject, (0, 0, 10, 10))
                    ),
                    pdf_name('/A'): generic.DictionaryObject(
                        {
                            pdf_name('/S'): pdf_name('/GoTo'),
                            pdf_name('/D'): generic.ArrayObject(
                                [dest, pdf_name('/Fit')]
                            ),
                        }
                    ),
                }
            )
            w.register_annotation(src, w.add_object(link))
    out = BytesIO()
    w.write(out)
    return out.getvalue()


def _shared_resources(n: int) -> bytes:
    # n pages share one resource dictionary that lists n form XObjects, and
    # those all share a second resource dictionary listing n more form
    # XObjects. This is how TCPDF lays out pages imported with FPDI: every
    # object behind the inner dictionary can be reached through ~n**2 paths.
    w = PdfFileWriter()

    def _form(resources):
        return w.add_object(
            generic.StreamObject(
                {
                    pdf_name('/Type'): pdf_name('/XObject'),
                    pdf_name('/Subtype'): pdf_name('/Form'),
                    pdf_name('/BBox'): generic.ArrayObject(
                        map(generic.NumberObject, (0, 0, 10, 10))
                    ),
                    pdf_name('/Resources'): resources,
                },
                stream_data=b'q Q',
            )
        )

    def _xobject_resources(forms):
        return w.add_object(
            generic.DictionaryObject(
                {
                    pdf_name('/XObject'): generic.DictionaryObject(
                        {pdf_name(f'/T{ix}'): f for ix, f in enumerate(forms)}
                    )
                }
            )
        )

    inner = _xobject_resources(
        [_form(generic.DictionaryObject()) for _ in range(n)]
    )
    outer = _xobject_resources([_form(inner) for _ in range(n)])
    for ix in range(n):
        contents = w.add_object(
            generic.StreamObject(stream_data=f'/T{ix} Do'.encode('ascii'))
        )
        w.insert_page(
            generic.DictionaryObject(
                {
                    pdf_name('/Type'): pdf_name('/Page'),
                    pdf_name('/MediaBox'): generic.ArrayObject(
                        map(generic.NumberObject, (0, 0, 300, 144))
                    ),
                    pdf_name('/Resources'): outer,
                    pdf_name('/Contents'): contents,
                }
            )
        )
    out = BytesIO()
    w.write(out)
    return out.getvalue()


@freeze_time('2020-11-01')
def test_cross_linked_pages_do_not_blow_up_paths():
    w = IncrementalPdfFileWriter(BytesIO(_cross_linked_pages(8)))
    out = signers.sign_pdf(
        w,
        signers.PdfSignatureMetadata(
            field_name='Sig1',
            certify=True,
            docmdp_permissions=fields.MDPPerm.NO_CHANGES,
        ),
        signer=FROM_CA,
    )

    w = IncrementalPdfFileWriter(out)
    dt = generic.pdf_date(datetime(2020, 10, 10, tzinfo=UTC))
    w.set_info(generic.DictionaryObject({pdf_name('/CreationDate'): dt}))
    w.write_in_place()

    r = PdfFileReader(out)
    # Following link destinations back into the page tree used to produce
    # hundreds of thousands of paths here (and never finished on real
    # documents with more pages).
    status = val_trusted(r.embedded_signatures[0], extd=True)
    assert status.modification_level == ModificationLevel.LTA_UPDATES
    assert status.docmdp_ok


@freeze_time('2020-11-01')
def test_shared_resources_do_not_blow_up_paths():
    out = BytesIO(SHARED_NESTED_RESOURCES)
    for field_name in ('Sig1', 'Sig2'):
        out = signers.sign_pdf(
            IncrementalPdfFileWriter(out),
            signers.PdfSignatureMetadata(field_name=field_name),
            signer=FROM_CA,
        )

    r = PdfFileReader(out)
    sig = r.embedded_signatures[0]
    status = val_trusted(sig, extd=True)
    assert status.modification_level == ModificationLevel.FORM_FILLING


@freeze_time('2020-11-01')
def test_no_changes_policy():
    w = IncrementalPdfFileWriter(BytesIO(MINIMAL_ONE_FIELD))
    out = signers.sign_pdf(
        w,
        signers.PdfSignatureMetadata(
            field_name='Sig1',
            certify=True,
            docmdp_permissions=fields.MDPPerm.FILL_FORMS,
        ),
        signer=FROM_CA,
    )

    w = IncrementalPdfFileWriter(out)
    # do an /Info update
    dt = generic.pdf_date(datetime(2020, 10, 10, tzinfo=UTC))
    info = generic.DictionaryObject({pdf_name('/CreationDate'): dt})
    w.set_info(info)
    w.write_in_place()

    # check with normal diff policy
    r = PdfFileReader(out)
    s = r.embedded_signatures[0]
    assert s.field_name == 'Sig1'
    status = val_trusted(s, extd=True)
    assert status.modification_level == ModificationLevel.LTA_UPDATES
    assert status.docmdp_ok

    # now check with the ultra-strict no-op policy
    r = PdfFileReader(out)
    s = r.embedded_signatures[0]
    status = validate_pdf_signature(
        s,
        signer_validation_context=notrust_v_context(),
        diff_policy=NO_CHANGES_DIFF_POLICY,
    )
    assert isinstance(s.diff_result, SuspiciousModification)
    assert not status.docmdp_ok


@freeze_time('2020-11-01')
@pytest.mark.parametrize('changed_first', [True, False])
@pytest.mark.parametrize('strict', [True, False])
def test_duplicate_xref_table_entry_rejected(changed_first, strict):
    # Other readers take the first entry and pyHanko used to take the last,
    # so a certified document could be shown modified while passing validation.
    out = signers.sign_pdf(
        IncrementalPdfFileWriter(BytesIO(MINIMAL)),
        signers.PdfSignatureMetadata(
            field_name='Sig1',
            certify=True,
            docmdp_permissions=fields.MDPPerm.NO_CHANGES,
        ),
        signer=FROM_CA,
    )
    r = PdfFileReader(out)
    contents_ref = r.root['/Pages']['/Kids'][0].raw_get('/Contents')
    idnum, gen = contents_ref.idnum, contents_ref.generation
    original = r.get_object(contents_ref).data
    prev = r.xrefs.get_startxref_for_revision(r.xrefs.total_revisions - 1)
    size = r.trailer['/Size']
    root_idnum = r.trailer.raw_get('/Root').idnum

    data = bytearray(out.getvalue())
    offsets = []
    for content in (b'BT /F1 24 Tf 50 700 Td (Hi!) Tj ET', original):
        offsets.append(len(data))
        data += (
            b'%d %d obj\n<< /Length %d >>\nstream\n%s\nendstream\nendobj\n'
            % (
                idnum,
                gen,
                len(content),
                content,
            )
        )
    if not changed_first:
        offsets.reverse()
    xref_start = len(data)
    data += b'xref\n0 1\n0000000000 65535 f \n'
    for offset in offsets:
        data += b'%d 1\n%010d %05d n \n' % (idnum, offset, gen)
    data += b'trailer\n<< /Size %d /Root %d 0 R /Prev %d >>\n' % (
        size,
        root_idnum,
        prev,
    )
    data += b'startxref\n%d\n%%%%EOF\n' % xref_start

    with pytest.raises(PdfReadError, match='more than one subsection'):
        PdfFileReader(BytesIO(bytes(data)), strict=strict)


DOUBLE_SIG_TESTDATA_FILES = [
    MINIMAL,
    MINIMAL_XREF,
    MINIMAL_ONE_FIELD,
    MINIMAL_TWO_PAGES,
]


@freeze_time('2020-11-01')
@pytest.mark.parametrize('file_ix', [0, 1, 2, 3])
def test_double_sig_add_field(file_ix):
    w = IncrementalPdfFileWriter(BytesIO(DOUBLE_SIG_TESTDATA_FILES[file_ix]))
    out = signers.sign_pdf(
        w,
        signers.PdfSignatureMetadata(field_name='Sig1'),
        signer=FROM_CA,
    )

    # create a new signature field after signing
    w = IncrementalPdfFileWriter(out)
    # throw in an /Info update for good measure
    dt = generic.pdf_date(datetime(2020, 10, 10, tzinfo=UTC))
    info = generic.DictionaryObject({pdf_name('/CreationDate'): dt})
    w.set_info(info)

    out = signers.sign_pdf(
        w,
        signers.PdfSignatureMetadata(field_name='SigNew'),
        signer=FROM_CA,
    )

    r = PdfFileReader(out)
    s = r.embedded_signatures[0]
    assert s.field_name == 'Sig1'
    status = val_trusted(s, extd=True)
    assert status.modification_level == ModificationLevel.FORM_FILLING
    assert status.docmdp_ok

    s = r.embedded_signatures[1]
    assert s.field_name == 'SigNew'
    val_trusted(s)


@freeze_time('2020-11-01')
def test_double_sig_different_pages():
    w = IncrementalPdfFileWriter(BytesIO(MINIMAL_TWO_PAGES))
    out = signers.sign_pdf(
        w,
        signers.PdfSignatureMetadata(field_name='Sig1'),
        new_field_spec=fields.SigFieldSpec(
            sig_field_name='Sig1', on_page=0, box=(10, 10, 10, 10)
        ),
        signer=FROM_CA,
    )

    # create a new signature field after signing
    w = IncrementalPdfFileWriter(out)
    out = signers.sign_pdf(
        w,
        signers.PdfSignatureMetadata(field_name='SigNew'),
        signer=FROM_CA,
        new_field_spec=fields.SigFieldSpec(
            sig_field_name='SigNew', on_page=1, box=(10, 10, 10, 10)
        ),
    )

    w = IncrementalPdfFileWriter(out)
    # throw in an /Info update for good measure
    dt = generic.pdf_date(datetime(2020, 10, 10, tzinfo=UTC))
    info = generic.DictionaryObject({pdf_name('/CreationDate'): dt})
    w.set_info(info)
    w.write_in_place()

    r = PdfFileReader(out)
    s = r.embedded_signatures[0]
    assert s.field_name == 'Sig1'
    status = val_trusted(s, extd=True)
    assert status.modification_level == ModificationLevel.FORM_FILLING
    assert status.docmdp_ok

    s = r.embedded_signatures[1]
    assert s.field_name == 'SigNew'
    status = val_trusted(s, extd=True)
    assert status.modification_level == ModificationLevel.LTA_UPDATES
    assert status.docmdp_ok


@freeze_time('2020-11-01')
def test_double_sig_create_deep_field_post_sign():
    w = IncrementalPdfFileWriter(BytesIO(MINIMAL_ONE_FIELD))
    # create part of the structure already

    fields._insert_or_get_field_at(
        w,
        w.root['/AcroForm']['/Fields'],
        ('NewSigs', 'NewSig1'),
        field_obj=generic.DictionaryObject({pdf_name('/FT'): pdf_name('/Sig')}),
    )

    out = signers.sign_pdf(
        w,
        signers.PdfSignatureMetadata(
            field_name='Sig1',
            certify=True,
            docmdp_permissions=fields.MDPPerm.FILL_FORMS,
        ),
        signer=FROM_CA,
        in_place=True,
    )

    w = IncrementalPdfFileWriter(out)
    fqn = 'NewSigs.NewSig2'
    meta = signers.PdfSignatureMetadata(field_name=fqn)
    out = signers.sign_pdf(w, meta, signer=FROM_CA)

    r = PdfFileReader(out)
    s = r.embedded_signatures[0]
    assert s.field_name == 'Sig1'
    status = validate_pdf_signature(
        s, signer_validation_context=simple_v_context()
    )
    # the /Kids array of NewSigs was modified, which we don't allow (right now)
    assert status.modification_level == ModificationLevel.OTHER


@freeze_time('2020-11-01')
def test_double_sig_fill_deep_field_post_sign():
    w = IncrementalPdfFileWriter(BytesIO(MINIMAL_ONE_FIELD))
    # create part of the structure already

    fields._insert_or_get_field_at(
        w,
        w.root['/AcroForm']['/Fields'],
        ('NewSigs', 'NewSig1'),
        field_obj=fields.SignatureFormField(
            'NewSig1', include_on_page=w.root['/Pages']['/Kids'].raw_get(0)
        ),
    )

    out = signers.sign_pdf(
        w,
        signers.PdfSignatureMetadata(
            field_name='Sig1',
            certify=True,
            docmdp_permissions=fields.MDPPerm.FILL_FORMS,
        ),
        signer=FROM_CA,
        in_place=True,
    )

    w = IncrementalPdfFileWriter(out)
    fqn = 'NewSigs.NewSig1'
    meta = signers.PdfSignatureMetadata(field_name=fqn)
    out = signers.sign_pdf(w, meta, signer=FROM_CA)

    r = PdfFileReader(out)
    s = r.embedded_signatures[0]
    assert s.field_name == 'Sig1'
    val_trusted(s, extd=True)

    s = r.embedded_signatures[1]
    val_trusted(s)


@freeze_time('2020-11-01')
def test_no_field_type():
    w = IncrementalPdfFileWriter(BytesIO(MINIMAL_ONE_FIELD))
    out = signers.sign_pdf(
        w,
        signers.PdfSignatureMetadata(
            field_name='Sig1',
            certify=True,
            docmdp_permissions=fields.MDPPerm.FILL_FORMS,
        ),
        signer=FROM_CA,
        in_place=True,
    )

    w = IncrementalPdfFileWriter(out)
    fields._insert_or_get_field_at(
        w,
        w.root['/AcroForm']['/Fields'],
        ('Blah',),
    )
    meta = signers.PdfSignatureMetadata(field_name='NewSig')
    out = signers.sign_pdf(w, meta, signer=FROM_CA)

    r = PdfFileReader(out)
    s = r.embedded_signatures[0]
    assert s.field_name == 'Sig1'
    status = validate_pdf_signature(
        s, signer_validation_context=simple_v_context()
    )
    assert status.modification_level == ModificationLevel.OTHER


@pytest.mark.parametrize(
    'infile_name',
    [
        'minimal-two-fields-signed-twice.pdf',
        'minimal-signed-twice-second-created.pdf',
        'minimal-signed-twice-both-created.pdf',
    ],
)
@freeze_time('2021-01-05')
def test_double_sig_adobe_reader(infile_name):
    # test using a double signature created using Adobe Reader
    # (uses object streams, XMP metadata updates and all the fun stuff)

    # One file has two prepared form fields, signed one by one by Adobe Reader.
    # The other file has one prepared form field, signed by Adobe Reader,
    # and the second signature occupies a form field that was created on the fly
    # by Adobe Reader.
    # The last one involves a double signature where both fields were created
    # by Adobe Reader.

    infile = BytesIO(read_all(f'{PDF_DATA_DIR}/{infile_name}'))
    r = PdfFileReader(infile)

    s = r.embedded_signatures[0]
    status = val_untrusted(s, extd=True)
    assert status.modification_level == ModificationLevel.FORM_FILLING
    assert status.docmdp_ok

    s = r.embedded_signatures[1]
    val_untrusted(s)


@freeze_time('2021-01-12')
def test_double_sig_adobe_reader_second_created():
    infile = BytesIO(
        read_all(PDF_DATA_DIR + '/minimal-signed-twice-second-created.pdf')
    )
    r = PdfFileReader(infile)

    s = r.embedded_signatures[0]
    status = val_untrusted(s, extd=True)
    assert status.modification_level == ModificationLevel.FORM_FILLING
    assert status.docmdp_ok

    s = r.embedded_signatures[1]
    val_untrusted(s)


@freeze_time('2021-01-05')
def test_bogus_metadata_manipulation():
    # test using a double signature created using Adobe Reader
    # (uses object streams, XMP metadata updates and all the fun stuff)

    infile = BytesIO(
        read_all(PDF_DATA_DIR + '/minimal-two-fields-signed-twice.pdf')
    )

    bogus = b'This is bogus data, yay!'

    def do_check():
        r = PdfFileReader(out)
        s = r.embedded_signatures[0]
        status = validate_pdf_signature(
            s, signer_validation_context=notrust_v_context()
        )
        assert status.modification_level == ModificationLevel.OTHER

    w = IncrementalPdfFileWriter(infile)
    w._update_meta = lambda: None
    w.root['/Metadata'] = w.add_object(generic.StreamObject(stream_data=bogus))
    w.update_root()
    out = BytesIO()
    w.write(out)
    do_check()

    w = IncrementalPdfFileWriter(infile)
    w._update_meta = lambda: None
    metadata_ref = w.root.raw_get('/Metadata')
    metadata_stream: generic.StreamObject = metadata_ref.get_object()
    metadata_stream.strip_filters()
    metadata_stream._data = bogus
    metadata_stream._encoded_data = None
    w.mark_update(metadata_ref)
    out = BytesIO()
    w.write(out)
    do_check()

    w = IncrementalPdfFileWriter(infile)
    w._update_meta = lambda: None
    w.root['/Metadata'] = generic.NullObject()
    w.update_root()
    out = BytesIO()
    w.write(out)
    do_check()

    w = IncrementalPdfFileWriter(infile)
    w._update_meta = lambda: None
    w.root['/Metadata'] = w.add_object(generic.NullObject())
    w.update_root()
    out = BytesIO()
    w.write(out)
    do_check()


@freeze_time('2021-01-05')
@pytest.mark.parametrize(
    'bad_file',
    [
        'cyclic.xml',
        'dtd.xml',
        'external_file.xml',
        'external.xml',
        'quadratic.xml',
        'simple-ns.xml',
        'simple.xml',
        'xmlbomb.xml',
        'xmlbomb2.xml',
        'xmp-with-harmless-entity.xml',
    ],
)
def test_dangerous_xml_metadata_manipulation(bad_file):
    xml_file = f"{TEST_DIR}/data/xml/bad-xml/{bad_file}"
    with open(xml_file, 'rb') as f:
        xml_data = f.read()

    infile = BytesIO(
        read_all(PDF_DATA_DIR + '/minimal-two-fields-signed-twice.pdf')
    )

    w = IncrementalPdfFileWriter(infile)
    w._update_meta = lambda: None
    w.root['/Metadata'] = w.add_object(
        generic.StreamObject(stream_data=xml_data)
    )
    w.update_root()
    out = BytesIO()
    w.write(out)

    r = PdfFileReader(out)
    s = r.embedded_signatures[0]
    status = validate_pdf_signature(
        s, signer_validation_context=notrust_v_context()
    )
    assert status.modification_level == ModificationLevel.OTHER


@freeze_time('2020-11-01')
def test_double_sig_add_field_annots_indirect():
    w = IncrementalPdfFileWriter(BytesIO(MINIMAL_ONE_FIELD))
    out = signers.sign_pdf(
        w,
        signers.PdfSignatureMetadata(field_name='Sig1'),
        signer=FROM_CA,
    )

    # create a new signature field after signing
    w = IncrementalPdfFileWriter(out)
    # ... but first make the /Annots entry of the first page an indirect one
    first_page = w.root['/Pages']['/Kids'][0]
    annots_copy = generic.ArrayObject(first_page['/Annots'])
    first_page['/Annots'] = annots_ref = w.add_object(annots_copy)
    annots_copy.container_ref = annots_ref
    w.update_container(first_page)
    out = signers.sign_pdf(
        w,
        signers.PdfSignatureMetadata(field_name='SigNew'),
        signer=FROM_CA,
        new_field_spec=fields.SigFieldSpec(
            sig_field_name='SigNew', box=(10, 10, 10, 10)
        ),
    )

    r = PdfFileReader(out)
    s = r.embedded_signatures[0]
    assert s.field_name == 'Sig1'
    status = val_trusted(s, extd=True)
    assert status.modification_level == ModificationLevel.FORM_FILLING
    assert status.docmdp_ok

    s = r.embedded_signatures[1]
    assert s.field_name == 'SigNew'
    val_trusted(s)


@freeze_time('2020-11-01')
def test_double_sig_add_visible_field_approval():
    w = IncrementalPdfFileWriter(BytesIO(MINIMAL_ONE_FIELD))
    out = signers.sign_pdf(
        w, signers.PdfSignatureMetadata(field_name='Sig1'), signer=FROM_CA
    )

    # create a new signature field after signing
    w = IncrementalPdfFileWriter(out)

    sp = fields.SigFieldSpec('SigNew', box=(10, 74, 140, 134))
    fields.append_signature_field(w, sp)
    out = signers.sign_pdf(
        w,
        signers.PdfSignatureMetadata(field_name='SigNew'),
        signer=FROM_CA,
    )
    r = PdfFileReader(out)
    s = r.embedded_signatures[0]
    assert s.field_name == 'Sig1'
    status = val_trusted(s, extd=True)
    assert status.modification_level == ModificationLevel.FORM_FILLING
    assert status.docmdp_ok

    s = r.embedded_signatures[1]
    assert s.field_name == 'SigNew'
    val_trusted(s)


@freeze_time('2020-11-01')
def test_double_sig_add_visible_field_certify():
    w = IncrementalPdfFileWriter(BytesIO(MINIMAL_ONE_FIELD))
    out = signers.sign_pdf(
        w,
        signers.PdfSignatureMetadata(
            field_name='Sig1',
            certify=True,
            docmdp_permissions=fields.MDPPerm.FILL_FORMS,
        ),
        signer=FROM_CA,
    )

    # create a new signature field after signing
    w = IncrementalPdfFileWriter(out)

    sp = fields.SigFieldSpec('SigNew', box=(10, 74, 140, 134))
    fields.append_signature_field(w, sp)
    out = signers.sign_pdf(
        w,
        signers.PdfSignatureMetadata(field_name='SigNew'),
        signer=FROM_CA,
    )
    r = PdfFileReader(out)
    s = r.embedded_signatures[0]
    assert s.field_name == 'Sig1'
    s.compute_integrity_info(DEFAULT_DIFF_POLICY)
    assert isinstance(s.diff_result, SuspiciousModification)
    assert 'only allowed after an approval signature' in str(s.diff_result)


def set_text_field(writer, val):
    tf = writer.root['/AcroForm']['/Fields'][1].get_object()

    appearance = RawContent(
        box=BoxConstraints(height=60, width=130),
        data=b'q 0 0 1 rg BT /Ti 12 Tf (%s) Tj ET Q' % val.encode('ascii'),
    )
    tf['/V'] = generic.pdf_string(val)

    tf['/AP'] = generic.DictionaryObject(
        {
            generic.pdf_name('/N'): writer.add_object(
                appearance.as_form_xobject()
            )
        }
    )
    writer.update_container(tf)


@freeze_time('2020-11-01')
def test_form_field_ft_tamper():
    w = IncrementalPdfFileWriter(BytesIO(SIMPLE_FORM))

    # sign, then fill
    meta = signers.PdfSignatureMetadata(field_name='Sig1')
    out = signers.sign_pdf(w, meta, signer=FROM_CA)
    w = IncrementalPdfFileWriter(out)
    tf = w.root['/AcroForm']['/Fields'][1].get_object()
    tf['/FT'] = pdf_name('/Sig')
    w.update_container(tf)
    out = BytesIO()
    w.write(out)

    r = PdfFileReader(out)
    s = r.embedded_signatures[0]
    assert s.field_name == 'Sig1'
    val_trusted_but_modified(s)


BOGUS_KIDS_VALUES = [
    (generic.NameObject('/Test'), False),
    (generic.ArrayObject(), False),
    (generic.ArrayObject([generic.NullObject()]), False),
    (generic.ArrayObject([generic.NullObject()]), True),
]


@freeze_time('2020-11-01')
@pytest.mark.parametrize('bogus_kids, indirectify', BOGUS_KIDS_VALUES)
def test_form_field_kids_tamper(bogus_kids, indirectify):
    w = IncrementalPdfFileWriter(BytesIO(SIMPLE_FORM))

    # sign, then fill
    meta = signers.PdfSignatureMetadata(field_name='Sig1')
    out = signers.sign_pdf(w, meta, signer=FROM_CA)
    w = IncrementalPdfFileWriter(out)
    tf = w.root['/AcroForm']['/Fields'][1].get_object()
    if indirectify:
        bogus_kids = generic.ArrayObject(map(w.add_object, bogus_kids))
    tf['/Kids'] = bogus_kids
    w.update_container(tf)
    out = BytesIO()
    w.write(out)

    r = PdfFileReader(out)
    s = r.embedded_signatures[0]
    assert s.field_name == 'Sig1'
    val_trusted_but_modified(s)


@freeze_time('2020-11-01')
@pytest.mark.parametrize(
    'bogus_kids, indirectify', BOGUS_KIDS_VALUES + [(None, False)]
)
def test_pages_kids_tamper(bogus_kids, indirectify):
    w = IncrementalPdfFileWriter(BytesIO(MINIMAL))

    # sign, then fill
    meta = signers.PdfSignatureMetadata(field_name='Sig1')
    out = signers.sign_pdf(w, meta, signer=FROM_CA)
    w = IncrementalPdfFileWriter(out)

    # add an empty sig field to trigger the annotation parsing logic
    # in the difference analysis tool
    fields.append_signature_field(
        w, sig_field_spec=fields.SigFieldSpec(sig_field_name="Extra")
    )
    page_root = w.root['/Pages']
    if indirectify:
        bogus_kids = generic.ArrayObject(map(w.add_object, bogus_kids))
    if bogus_kids is not None:
        page_root['/Kids'] = bogus_kids
    else:
        del page_root['/Kids']
    w.update_container(page_root)
    out = BytesIO()
    w.write(out)

    r = PdfFileReader(out)
    s = r.embedded_signatures[0]
    assert s.field_name == 'Sig1'
    val_trusted_but_modified(s)


@freeze_time('2020-11-01')
def test_form_field_postsign_fill():
    w = IncrementalPdfFileWriter(BytesIO(SIMPLE_FORM))

    # sign, then fill
    meta = signers.PdfSignatureMetadata(field_name='Sig1')
    out = signers.sign_pdf(w, meta, signer=FROM_CA)
    w = IncrementalPdfFileWriter(out)
    set_text_field(w, "Some text")
    out = BytesIO()
    w.write(out)

    r = PdfFileReader(out)
    s = r.embedded_signatures[0]
    assert s.field_name == 'Sig1'
    val_trusted(s, extd=True)


@freeze_time('2020-11-01')
def test_form_field_postsign_modify():
    w = IncrementalPdfFileWriter(BytesIO(SIMPLE_FORM))

    # fill in, then sign
    set_text_field(w, "Some text")
    meta = signers.PdfSignatureMetadata(field_name='Sig1')
    out = signers.sign_pdf(w, meta, signer=FROM_CA)
    w = IncrementalPdfFileWriter(out)
    set_text_field(w, "Some other text")
    out = BytesIO()
    w.write(out)

    r = PdfFileReader(out)
    s = r.embedded_signatures[0]
    assert s.field_name == 'Sig1'
    val_trusted(s, extd=True)


def set_text_field_keep_undefined_ap(writer, val):
    set_text_field(writer, val)
    tf = writer.root['/AcroForm']['/Fields'][1].get_object()
    # no revision defines this object
    tf['/AP']['/D'] = generic.IndirectObject(91299, 0, None)


@freeze_time('2020-11-01')
def test_form_field_postsign_modify_undefined_ap_ref():
    w = IncrementalPdfFileWriter(BytesIO(SIMPLE_FORM))

    # fill in, then sign, with the same undefined /D appearance both times
    set_text_field_keep_undefined_ap(w, "Some text")
    meta = signers.PdfSignatureMetadata(field_name='Sig1')
    out = signers.sign_pdf(w, meta, signer=FROM_CA)
    w = IncrementalPdfFileWriter(out)
    set_text_field_keep_undefined_ap(w, "Some other text")
    out = BytesIO()
    w.write(out)

    r = PdfFileReader(out, strict=False)
    s = r.embedded_signatures[0]
    assert s.field_name == 'Sig1'
    val_status = val_trusted(s, extd=True)
    assert val_status.modification_level == ModificationLevel.FORM_FILLING


def set_text_field_in_group(writer, ix, val):
    tf_parent = writer.root['/AcroForm']['/Fields'][1].get_object()
    tf = tf_parent['/Kids'][ix].get_object()
    appearance = RawContent(
        box=BoxConstraints(height=60, width=130),
        data=b'''q 0 0 1 rg BT /Ti 12 Tf (%s) Tj ET Q''' % val.encode('ascii'),
    )
    tf['/V'] = generic.pdf_string(val)

    tf['/AP'] = generic.DictionaryObject(
        {
            generic.pdf_name('/N'): writer.add_object(
                appearance.as_form_xobject()
            )
        }
    )
    writer.update_container(tf)


GROUP_VARIANTS = (TEXTFIELD_GROUP, TEXTFIELD_GROUP_VAR)


def _unlist_second_field(w, group):
    group['/Kids'].pop(1)
    w.update_container(group)


def _embed_copy_of_parent(w, group):
    field = group['/Kids'][1]
    field['/Parent'] = generic.DictionaryObject(group)
    w.update_container(field)


def _add_popup_to_first_field(w, group):
    popup = generic.DictionaryObject(
        {
            pdf_name('/Type'): pdf_name('/Annot'),
            pdf_name('/Subtype'): pdf_name('/Popup'),
            pdf_name('/Parent'): group['/Kids'].raw_get(0),
        }
    )
    annots = w.root['/Pages']['/Kids'][0]['/Annots']
    annots.append(w.add_object(popup))
    w.update_container(annots)


@pytest.mark.parametrize('update_group', [True, False])
@pytest.mark.parametrize(
    'prepare',
    [_unlist_second_field, _embed_copy_of_parent, _add_popup_to_first_field],
)
@freeze_time('2020-11-01')
def test_fill_field_in_group_with_unusual_parent_entries(prepare, update_group):
    w = IncrementalPdfFileWriter(BytesIO(TEXTFIELD_GROUP))
    prepare(w, w.root['/AcroForm']['/Fields'][1])
    meta = signers.PdfSignatureMetadata(field_name='Sig1')
    out = signers.sign_pdf(w, meta, signer=FROM_CA)

    w = IncrementalPdfFileWriter(out)
    if update_group:
        group = w.root['/AcroForm']['/Fields'][1]
        group['/V'] = generic.pdf_string("Some text")
        w.update_container(group)
    else:
        set_text_field_in_group(w, 0, "Some text")
    w.write_in_place()

    s = PdfFileReader(out).embedded_signatures[0]
    assert s.field_name == 'Sig1'
    val_trusted(s, extd=True)


@pytest.mark.parametrize(
    'variant, existing_only', [(0, True), (1, True), (0, False), (1, False)]
)
def test_deep_non_sig_field(variant, existing_only):
    w = IncrementalPdfFileWriter(BytesIO(GROUP_VARIANTS[variant]))
    meta = signers.PdfSignatureMetadata(field_name='TextInput.TextField1')
    with pytest.raises(misc.FormFillingError, match='not a /Sig field'):
        signers.sign_pdf(
            w, meta, signer=FROM_CA, existing_fields_only=existing_only
        )


@pytest.mark.parametrize('variant', [0, 1])
@freeze_time('2020-11-01')
def test_create_deep_sig_field(variant):
    w = IncrementalPdfFileWriter(BytesIO(GROUP_VARIANTS[variant]))
    meta = signers.PdfSignatureMetadata(field_name='TextInput.NewSig')
    out = signers.sign_pdf(w, meta, signer=FROM_CA)

    r = PdfFileReader(out)
    s = r.embedded_signatures[0]
    assert s.field_name == 'TextInput.NewSig'
    val_trusted(s)


@pytest.mark.parametrize('variant', [0, 1, None])
@freeze_time('2020-11-01')
def test_create_multi_deep_sig_field(variant):
    infile = GROUP_VARIANTS[variant] if variant is not None else MINIMAL
    w = IncrementalPdfFileWriter(BytesIO(infile))
    fqn = 'TextInput.Sigs.Blah.NewSig'
    meta = signers.PdfSignatureMetadata(field_name=fqn)
    out = signers.sign_pdf(w, meta, signer=FROM_CA)

    r = PdfFileReader(out)
    s = r.embedded_signatures[0]
    assert s.field_name == fqn
    val_trusted(s)


@pytest.mark.parametrize('variant', [0, 1])
@freeze_time('2020-11-01')
def test_form_field_in_group_postsign_fill(variant):
    w = IncrementalPdfFileWriter(BytesIO(GROUP_VARIANTS[variant]))

    # sign, then fill
    meta = signers.PdfSignatureMetadata(field_name='Sig1')
    out = signers.sign_pdf(w, meta, signer=FROM_CA)
    w = IncrementalPdfFileWriter(out)
    set_text_field_in_group(w, 0, "Some text")
    out = BytesIO()
    w.write(out)

    r = PdfFileReader(out)
    s = r.embedded_signatures[0]
    assert s.field_name == 'Sig1'
    val_trusted(s, extd=True)


@pytest.mark.parametrize('variant', [0, 1])
@freeze_time('2020-11-01')
def test_form_field_in_group_postsign_fill_other_field(variant):
    w = IncrementalPdfFileWriter(BytesIO(GROUP_VARIANTS[variant]))

    # fill in, then sign, then fill other field
    set_text_field_in_group(w, 0, "Some text")
    meta = signers.PdfSignatureMetadata(field_name='Sig1')
    out = signers.sign_pdf(w, meta, signer=FROM_CA)
    w = IncrementalPdfFileWriter(out)
    set_text_field_in_group(w, 1, "Some other text")
    out = BytesIO()
    w.write(out)

    r = PdfFileReader(out)
    s = r.embedded_signatures[0]
    assert s.field_name == 'Sig1'
    val_trusted(s, extd=True)


@pytest.mark.parametrize('variant', [0, 1])
@freeze_time('2020-11-01')
def test_form_field_in_group_postsign_modify(variant):
    w = IncrementalPdfFileWriter(BytesIO(GROUP_VARIANTS[variant]))

    # fill in, then sign, then override
    set_text_field_in_group(w, 0, "Some text")
    meta = signers.PdfSignatureMetadata(field_name='Sig1')
    out = signers.sign_pdf(w, meta, signer=FROM_CA)
    w = IncrementalPdfFileWriter(out)
    set_text_field_in_group(w, 0, "Some other text")
    set_text_field_in_group(w, 1, "Yet other text")
    out = BytesIO()
    w.write(out)

    r = PdfFileReader(out)
    s = r.embedded_signatures[0]
    assert s.field_name == 'Sig1'
    val_trusted(s, extd=True)


test_form_field_in_group_postsign_modify_failure_matrix = [
    (
        0,
        fields.FieldMDPSpec(
            fields.FieldMDPAction.INCLUDE, fields=['TextInput.TextField1']
        ),
    ),
    (
        1,
        fields.FieldMDPSpec(
            fields.FieldMDPAction.INCLUDE, fields=['TextInput.TextField1']
        ),
    ),
    (
        0,
        fields.FieldMDPSpec(
            fields.FieldMDPAction.EXCLUDE, fields=['TextInput.TextField2']
        ),
    ),
    (
        1,
        fields.FieldMDPSpec(
            fields.FieldMDPAction.EXCLUDE, fields=['TextInput.TextField2']
        ),
    ),
    (
        0,
        fields.FieldMDPSpec(
            fields.FieldMDPAction.INCLUDE, fields=['TextInput']
        ),
    ),
    (
        1,
        fields.FieldMDPSpec(
            fields.FieldMDPAction.INCLUDE, fields=['TextInput']
        ),
    ),
    (0, fields.FieldMDPSpec(fields.FieldMDPAction.ALL)),
    (1, fields.FieldMDPSpec(fields.FieldMDPAction.ALL)),
    (0, fields.FieldMDPSpec(fields.FieldMDPAction.EXCLUDE, fields=['Sig1'])),
    (1, fields.FieldMDPSpec(fields.FieldMDPAction.EXCLUDE, fields=['Sig1'])),
]


@pytest.mark.parametrize(
    'field_filled, fieldmdp_spec',
    test_form_field_in_group_postsign_modify_failure_matrix,
)
@freeze_time('2020-11-01')
def test_form_field_in_group_locked_postsign_modify_failure(
    field_filled, fieldmdp_spec
):
    # the field that is filled in after signing is always the same,
    # but the initial one varies
    w = IncrementalPdfFileWriter(BytesIO(GROUP_VARIANTS[0]))

    sp = fields.SigFieldSpec(
        'SigNew',
        box=(10, 74, 140, 134),
        field_mdp_spec=fieldmdp_spec,
        doc_mdp_update_value=fields.MDPPerm.FILL_FORMS,
    )
    fields.append_signature_field(w, sp)
    set_text_field_in_group(w, field_filled, "Some text")
    meta = signers.PdfSignatureMetadata(field_name='SigNew')
    out = signers.sign_pdf(w, meta, signer=FROM_CA)
    w = IncrementalPdfFileWriter(out)
    set_text_field_in_group(w, 0, "Some other text")
    out = BytesIO()
    w.write(out)

    r = PdfFileReader(out)
    s = r.embedded_signatures[0]
    assert s.field_name == 'SigNew'
    val_trusted_but_modified(s)


test_form_field_in_group_postsign_modify_success_matrix = [
    (
        0,
        fields.FieldMDPSpec(
            fields.FieldMDPAction.INCLUDE, fields=['TextInput.TextField1']
        ),
    ),
    (
        1,
        fields.FieldMDPSpec(
            fields.FieldMDPAction.INCLUDE, fields=['TextInput.TextField1']
        ),
    ),
    (
        0,
        fields.FieldMDPSpec(
            fields.FieldMDPAction.EXCLUDE, fields=['TextInput.TextField2']
        ),
    ),
    (
        1,
        fields.FieldMDPSpec(
            fields.FieldMDPAction.EXCLUDE, fields=['TextInput.TextField2']
        ),
    ),
    (
        0,
        fields.FieldMDPSpec(
            fields.FieldMDPAction.EXCLUDE, fields=['TextInput']
        ),
    ),
    (
        1,
        fields.FieldMDPSpec(
            fields.FieldMDPAction.EXCLUDE, fields=['TextInput']
        ),
    ),
    (0, fields.FieldMDPSpec(fields.FieldMDPAction.INCLUDE, fields=['Sig1'])),
    (1, fields.FieldMDPSpec(fields.FieldMDPAction.INCLUDE, fields=['Sig1'])),
]


@pytest.mark.parametrize(
    'field_filled, fieldmdp_spec',
    test_form_field_in_group_postsign_modify_success_matrix,
)
@freeze_time('2020-11-01')
def test_form_field_in_group_locked_postsign_modify_success(
    field_filled, fieldmdp_spec
):
    # the field that is filled in after signing is always the same,
    # but the initial one varies
    w = IncrementalPdfFileWriter(BytesIO(GROUP_VARIANTS[0]))

    sp = fields.SigFieldSpec(
        'SigNew',
        box=(10, 74, 140, 134),
        field_mdp_spec=fieldmdp_spec,
        doc_mdp_update_value=fields.MDPPerm.FILL_FORMS,
    )
    fields.append_signature_field(w, sp)
    set_text_field_in_group(w, field_filled, "Some text")
    meta = signers.PdfSignatureMetadata(field_name='SigNew')
    out = signers.sign_pdf(w, meta, signer=FROM_CA)
    w = IncrementalPdfFileWriter(out)
    set_text_field_in_group(w, 1, "Some other text")
    out = BytesIO()
    w.write(out)

    r = PdfFileReader(out)
    s = r.embedded_signatures[0]
    assert s.field_name == 'SigNew'
    val_trusted(s, extd=True)


@freeze_time('2020-11-01')
def test_form_field_postsign_fill_pades_lt(pki_services):
    w = IncrementalPdfFileWriter(BytesIO(SIMPLE_FORM))
    vc = live_testing_vc(pki_services)
    meta = signers.PdfSignatureMetadata(
        field_name='Sig1',
        validation_context=vc,
        subfilter=PADES,
        embed_validation_info=True,
    )

    # sign, then fill
    out = signers.sign_pdf(w, meta, signer=FROM_CA, timestamper=DUMMY_TS)
    w = IncrementalPdfFileWriter(out)
    set_text_field(w, "Some text")
    out = BytesIO()
    w.write(out)

    r = PdfFileReader(out)
    s = r.embedded_signatures[0]
    assert s.field_name == 'Sig1'
    val_trusted(s, extd=True)


@freeze_time('2020-11-01')
def test_fieldmdp_all_pades_lta(pki_services):
    w = IncrementalPdfFileWriter(BytesIO(MINIMAL))
    vc = live_testing_vc(pki_services)
    sp = fields.SigFieldSpec(
        'SigNew',
        box=(10, 74, 140, 134),
        field_mdp_spec=fields.FieldMDPSpec(action=fields.FieldMDPAction.ALL),
        doc_mdp_update_value=fields.MDPPerm.FILL_FORMS,
    )
    fields.append_signature_field(w, sp)
    meta = signers.PdfSignatureMetadata(
        field_name='SigNew',
        validation_context=vc,
        embed_validation_info=True,
        subfilter=fields.SigSeedSubFilter.PADES,
        use_pades_lta=True,
    )

    out = signers.sign_pdf(w, meta, signer=FROM_CA, timestamper=DUMMY_TS)

    r = PdfFileReader(out)
    s = r.embedded_signatures[0]
    assert s.field_name == 'SigNew'
    status = val_trusted(s, extd=True)
    assert status.modification_level == ModificationLevel.LTA_UPDATES


@freeze_time('2020-11-01')
def test_inline_ap_pades_lta(pki_services):
    out = BytesIO(MINIMAL)
    w = IncrementalPdfFileWriter(out)
    vc = live_testing_vc(pki_services)
    sp = fields.SigFieldSpec(
        'SigNew', box=(10, 74, 140, 134), empty_field_appearance=True
    )
    fields.append_signature_field(w, sp)
    w.write_in_place()

    r = PdfFileReader(out)
    sig_fields = fields.enumerate_sig_fields(r, filled_status=False)
    sig_field = next(sig_fields)[2].get_object()
    # assert the /AP is inlined
    assert isinstance(sig_field.raw_get('/AP'), generic.DictionaryObject)

    w = IncrementalPdfFileWriter.from_reader(r)

    meta = signers.PdfSignatureMetadata(
        field_name='SigNew',
        validation_context=vc,
        embed_validation_info=True,
        subfilter=fields.SigSeedSubFilter.PADES,
        use_pades_lta=True,
    )

    signers.sign_pdf(
        w, meta, signer=FROM_CA, timestamper=DUMMY_TS, in_place=True
    )

    r = PdfFileReader(out)
    s = r.embedded_signatures[0]
    assert s.field_name == 'SigNew'
    status = val_trusted(s, extd=True)
    assert status.modification_level == ModificationLevel.LTA_UPDATES


@freeze_time('2020-11-01')
@pytest.mark.parametrize(
    'fname',
    ['simple-acroform-states.pdf', 'simple-acroform-states-ap-indirect.pdf'],
)
def test_button_appearance_streams_pades_lta(pki_services, fname):
    testfile = Path(PDF_DATA_DIR) / fname
    vc = live_testing_vc(pki_services)
    meta = signers.PdfSignatureMetadata(
        field_name='Signature',
        validation_context=vc,
        embed_validation_info=True,
        subfilter=fields.SigSeedSubFilter.PADES,
        use_pades_lta=True,
    )
    with open(testfile, 'rb') as inf:
        w = IncrementalPdfFileWriter(inf)
        out = signers.sign_pdf(w, meta, signer=FROM_CA, timestamper=DUMMY_TS)

    r = PdfFileReader(out)
    s = r.embedded_signatures[0]
    assert s.field_name == 'Signature'
    status = val_trusted(s, extd=True)
    assert status.modification_level == ModificationLevel.LTA_UPDATES


@freeze_time('2020-11-01')
def test_form_field_postsign_modify_pades_lt(pki_services):
    w = IncrementalPdfFileWriter(BytesIO(SIMPLE_FORM))
    vc = live_testing_vc(pki_services)
    meta = signers.PdfSignatureMetadata(
        field_name='Sig1',
        validation_context=vc,
        subfilter=PADES,
        embed_validation_info=True,
    )

    # sign, then fill
    set_text_field(w, "Some text")
    out = signers.sign_pdf(w, meta, signer=FROM_CA, timestamper=DUMMY_TS)
    w = IncrementalPdfFileWriter(out)
    set_text_field(w, "Some other text")
    out = BytesIO()
    w.write(out)

    r = PdfFileReader(out)
    s = r.embedded_signatures[0]
    assert s.field_name == 'Sig1'
    val_trusted(s, extd=True)


@freeze_time('2020-11-01')
@pytest.mark.parametrize('certify_first', [True, False])
def test_pades_double_sign(pki_services, certify_first):
    w = IncrementalPdfFileWriter(BytesIO(MINIMAL_TWO_FIELDS))
    meta1 = signers.PdfSignatureMetadata(
        field_name='Sig1',
        validation_context=live_testing_vc(pki_services),
        subfilter=PADES,
        embed_validation_info=True,
        certify=certify_first,
    )
    meta2 = signers.PdfSignatureMetadata(
        field_name='Sig2',
        validation_context=live_testing_vc(pki_services),
        subfilter=PADES,
        embed_validation_info=True,
    )

    out = signers.sign_pdf(w, meta1, signer=FROM_CA, timestamper=DUMMY_TS)
    w = IncrementalPdfFileWriter(out)
    out = signers.sign_pdf(w, meta2, signer=FROM_CA, timestamper=DUMMY_TS)

    r = PdfFileReader(out)
    s = r.embedded_signatures[0]
    assert s.field_name == 'Sig1'
    if certify_first:
        assert len(s.sig_object['/Reference']) == 1
    val_trusted(s, extd=True)

    s = r.embedded_signatures[1]
    assert s.field_name == 'Sig2'
    val_trusted(s, extd=True)


@freeze_time('2020-11-01')
def test_pades_double_sign_delete_dss(pki_services):
    w = IncrementalPdfFileWriter(BytesIO(MINIMAL_TWO_FIELDS))
    meta1 = signers.PdfSignatureMetadata(
        field_name='Sig1',
        validation_context=live_testing_vc(pki_services),
        subfilter=PADES,
        embed_validation_info=True,
    )
    meta2 = signers.PdfSignatureMetadata(
        field_name='Sig2',
        validation_context=live_testing_vc(pki_services),
        subfilter=PADES,
        embed_validation_info=True,
    )

    out = signers.sign_pdf(w, meta1, signer=FROM_CA, timestamper=DUMMY_TS)
    w = IncrementalPdfFileWriter(out)
    out = signers.sign_pdf(w, meta2, signer=FROM_CA, timestamper=DUMMY_TS)
    w = IncrementalPdfFileWriter(out)
    # DSS is now covered by the second signature, so this is illegal
    del w.root['/DSS']
    w.update_root()
    out = BytesIO()
    w.write(out)

    r = PdfFileReader(out)
    assert '/DSS' not in r.root
    s = r.embedded_signatures[0]
    assert s.field_name == 'Sig1'
    val_trusted(s, extd=True)

    # however, the second signature is violated by the deletion of the /DSS key
    s = r.embedded_signatures[1]
    assert s.field_name == 'Sig2'
    val_trusted_but_modified(s)


@freeze_time('2020-11-01')
def test_pades_double_sign_delete_vri(pki_services):
    w = IncrementalPdfFileWriter(BytesIO(MINIMAL_TWO_FIELDS))
    meta1 = signers.PdfSignatureMetadata(
        field_name='Sig1',
        validation_context=live_testing_vc(pki_services),
        subfilter=PADES,
        embed_validation_info=True,
    )
    meta2 = signers.PdfSignatureMetadata(
        field_name='Sig2',
        validation_context=live_testing_vc(pki_services),
        subfilter=PADES,
        embed_validation_info=True,
    )

    out = signers.sign_pdf(w, meta1, signer=FROM_CA, timestamper=DUMMY_TS)
    w = IncrementalPdfFileWriter(out)
    out = signers.sign_pdf(w, meta2, signer=FROM_CA, timestamper=DUMMY_TS)
    w = IncrementalPdfFileWriter(out)
    del w.root['/DSS']['/VRI']
    w.update_container(w.root['/DSS'])
    out = BytesIO()
    w.write(out)

    r = PdfFileReader(out)
    assert '/VRI' not in r.root['/DSS']
    s = r.embedded_signatures[0]
    assert s.field_name == 'Sig1'
    val_trusted(s, extd=True)

    # however, the second signature is violated by the deletion of the /DSS key
    s = r.embedded_signatures[1]
    assert s.field_name == 'Sig2'
    val_trusted_but_modified(s)


@freeze_time('2020-11-01')
def test_pades_double_sign_delete_entry_in_vri(pki_services):
    """
    This test documents the current diff_analysis checker's behaviour
    when it notices that VRI entries were deleted.

    (intended for use with DTSes, but here we use regular signatures for ease
    of manipulation)
    """
    w = IncrementalPdfFileWriter(BytesIO(MINIMAL_TWO_FIELDS))
    meta1 = signers.PdfSignatureMetadata(
        field_name='Sig1',
        validation_context=live_testing_vc(pki_services),
        subfilter=PADES,
        embed_validation_info=True,
    )
    meta2 = signers.PdfSignatureMetadata(
        field_name='Sig2',
        validation_context=live_testing_vc(pki_services),
        subfilter=PADES,
        embed_validation_info=True,
    )

    out = signers.sign_pdf(w, meta1, signer=FROM_CA, timestamper=DUMMY_TS)
    w = IncrementalPdfFileWriter(out)
    vri = w.root['/DSS']['/VRI']
    (k,) = vri.keys()
    out = signers.sign_pdf(w, meta2, signer=FROM_CA, timestamper=DUMMY_TS)
    w = IncrementalPdfFileWriter(out)
    # clobber the first signature's VRI entry
    vri = w.root['/DSS']['/VRI']
    del vri[k]
    w.update_container(vri)
    w.write_in_place()

    r = PdfFileReader(out)
    s = r.embedded_signatures[0]
    assert k not in r.root['/DSS']['/VRI']
    assert s.field_name == 'Sig1'
    # this one is trusted, since the VRI addition and deletion both happened
    # after the signature was made
    status = val_trusted(s, extd=True)
    assert status.modification_level == ModificationLevel.FORM_FILLING

    s = r.embedded_signatures[1]
    assert s.field_name == 'Sig2'
    # the VRI diff happened against a revision covered by this signature
    val_trusted_but_modified(s)


@freeze_time('2020-11-01')
@pytest.mark.parametrize('indirect', [True, False])
def test_pades_vri_allow_ts_addition(pki_services, indirect):
    """
    This test verifies whether the diff analysis checker allows the /TS
    entry in VRI dictionaries (it's completely pointless, but nice to have
    for compatibility with legacy implementations)
    """
    w = IncrementalPdfFileWriter(BytesIO(MINIMAL_ONE_FIELD))
    meta1 = signers.PdfSignatureMetadata(
        field_name='Sig1',
        validation_context=live_testing_vc(pki_services),
        subfilter=PADES,
        embed_validation_info=True,
    )
    out = signers.sign_pdf(w, meta1, signer=FROM_CA, timestamper=DUMMY_TS)
    w = IncrementalPdfFileWriter(out)
    meta2 = signers.PdfSignatureMetadata(
        field_name='Sig2',
        validation_context=live_testing_vc(pki_services),
        subfilter=PADES,
        embed_validation_info=True,
    )
    out = signers.sign_pdf(w, meta2, signer=FROM_CA, timestamper=DUMMY_TS)
    w = IncrementalPdfFileWriter(out)
    vri = w.root['/DSS']['/VRI']
    if indirect:
        # insert a DER-encoded ASN.1 NULL value
        ts = w.add_object(generic.StreamObject(stream_data=b'\x05\x00'))
    else:
        # insert a bogus string (which the validator will accept because
        #  it doesn't process TS in any way)
        ts = generic.TextStringObject('')
    # this VRI entry doesn't make any sense, but right now the validator
    # doesn't really care, and this is easier than hooking into the actual
    # VRI generation code
    vri[f'/{"DEADBEEF" * 5}'] = generic.DictionaryObject(
        {generic.pdf_name('/TS'): ts}
    )
    w.update_container(vri)
    w.write_in_place()

    r = PdfFileReader(out)
    s = r.embedded_signatures[0]
    assert s.field_name == 'Sig1'
    status = val_trusted(s, extd=True)
    assert status.modification_level == ModificationLevel.FORM_FILLING
    s = r.embedded_signatures[1]
    assert s.field_name == 'Sig2'
    status = val_trusted(s, extd=True)
    assert status.modification_level == ModificationLevel.LTA_UPDATES


@freeze_time('2020-11-01')
def test_pades_dss_object_clobber(pki_services):
    w = IncrementalPdfFileWriter(BytesIO(MINIMAL_TWO_FIELDS))
    meta1 = signers.PdfSignatureMetadata(
        field_name='Sig1',
        validation_context=live_testing_vc(pki_services),
        subfilter=PADES,
        embed_validation_info=True,
    )
    dummy_ref = w.add_object(generic.pdf_string("Hi there")).reference

    out = signers.sign_pdf(w, meta1, signer=FROM_CA, timestamper=DUMMY_TS)
    w = IncrementalPdfFileWriter(out)
    # We're going to reassign the DSS object to another object ID, namely
    #  one that clobbers the dummy_ref object. This should be ample cause
    #  for suspicion.
    dss = w.root['/DSS']
    w.objects[(dummy_ref.generation, dummy_ref.idnum)] = dss
    w.root['/DSS'] = generic.IndirectObject(
        idnum=dummy_ref.idnum, generation=dummy_ref.generation, pdf=w
    )
    w.update_root()
    out = BytesIO()
    w.write(out)

    r = PdfFileReader(out)
    s = r.embedded_signatures[0]
    assert s.field_name == 'Sig1'
    val_trusted_but_modified(s)


BOGUS_DSS_VALUES = [
    generic.pdf_string("Hi there"),
    generic.DictionaryObject({pdf_name('/Blah'): generic.NullObject()}),
    generic.DictionaryObject({pdf_name('/Certs'): generic.NullObject()}),
    generic.DictionaryObject({pdf_name('/VRI'): generic.NullObject()}),
    generic.DictionaryObject(
        {
            pdf_name('/VRI'): generic.DictionaryObject(
                {pdf_name('/Bleh'): generic.NullObject()}
            )
        }
    ),
    generic.DictionaryObject(
        {
            pdf_name('/VRI'): generic.DictionaryObject(
                {pdf_name('/' + 'A' * 40): generic.NullObject()}
            )
        }
    ),
    generic.DictionaryObject(
        {
            pdf_name('/VRI'): generic.DictionaryObject(
                {
                    pdf_name('/' + 'A' * 40): generic.DictionaryObject(
                        {pdf_name('/Bleh'): generic.NullObject()}
                    )
                }
            )
        }
    ),
    generic.DictionaryObject(
        {
            pdf_name('/VRI'): generic.DictionaryObject(
                {
                    pdf_name('/' + 'A' * 40): generic.DictionaryObject(
                        {pdf_name('/OCSP'): generic.NullObject()}
                    )
                }
            )
        }
    ),
]


@freeze_time('2020-11-01')
@pytest.mark.parametrize('bogus_dss', BOGUS_DSS_VALUES)
def test_pades_dss_object_typing_tamper(pki_services, bogus_dss):
    w = IncrementalPdfFileWriter(BytesIO(MINIMAL_TWO_FIELDS))
    meta1 = signers.PdfSignatureMetadata(
        field_name='Sig1',
        validation_context=live_testing_vc(pki_services),
        subfilter=PADES,
        embed_validation_info=True,
    )
    out = signers.sign_pdf(w, meta1, signer=FROM_CA, timestamper=DUMMY_TS)
    out.seek(0)
    original_out = out.read()

    # write some bogus reference into the DSS
    w = IncrementalPdfFileWriter(BytesIO(original_out))

    w.root['/DSS'] = w.add_object(bogus_dss)
    w.update_root()
    out = BytesIO()
    w.write(out)

    r = PdfFileReader(out)
    s = r.embedded_signatures[0]
    assert s.field_name == 'Sig1'
    val_trusted_but_modified(s)


@freeze_time('2020-11-01')
def test_form_field_structure_modification():
    w = IncrementalPdfFileWriter(BytesIO(SIMPLE_FORM))
    meta = signers.PdfSignatureMetadata(field_name='Sig1')

    out = signers.sign_pdf(w, meta, signer=FROM_CA, timestamper=DUMMY_TS)
    w = IncrementalPdfFileWriter(out)
    field_arr = w.root['/AcroForm']['/Fields']
    # shallow copy the text field
    tf = generic.DictionaryObject(field_arr[1].get_object())
    tf['/T'] = generic.pdf_string('OtherField')
    field_arr.append(w.add_object(tf))
    w.update_container(field_arr)
    out = BytesIO()
    w.write(out)

    r = PdfFileReader(out)
    s = r.embedded_signatures[0]
    assert s.field_name == 'Sig1'
    val_trusted_but_modified(s)


@freeze_time('2020-11-01')
def test_delete_signature():
    w = IncrementalPdfFileWriter(BytesIO(MINIMAL_TWO_FIELDS))

    # first, we simply sign the two fields
    out = signers.sign_pdf(
        w,
        signers.PdfSignatureMetadata(field_name='Sig1'),
        signer=FROM_CA,
        existing_fields_only=True,
    )

    w = IncrementalPdfFileWriter(out)

    out = signers.sign_pdf(
        w,
        signers.PdfSignatureMetadata(field_name='Sig2'),
        signer=FROM_CA,
        existing_fields_only=True,
    )

    # after that, we add an incremental update that deletes the first signature
    # This should invalidate the remaining one.
    w = IncrementalPdfFileWriter(out)
    sig_fields = fields.enumerate_sig_fields(w)
    field_name, _sig_obj, sig_field = next(sig_fields)
    assert field_name == 'Sig1'
    del sig_field.get_object()['/V']
    w.mark_update(sig_field)
    out = BytesIO()
    w.write(out)

    r = PdfFileReader(out)
    s = r.embedded_signatures[0]
    assert s.field_name == 'Sig2'
    val_trusted_but_modified(s)


@pytest.mark.parametrize(
    'policy, skip_diff',
    [(None, False), (NO_CHANGES_DIFF_POLICY, False), (None, True)],
)
def test_tamper_sig_obj(policy, skip_diff):
    w = IncrementalPdfFileWriter(BytesIO(MINIMAL))
    meta = signers.PdfSignatureMetadata(field_name='Sig1')
    out = signers.sign_pdf(w, meta, signer=FROM_CA)

    w = IncrementalPdfFileWriter(out)
    sig_obj = w.prev.embedded_signatures[0].sig_object
    sig_obj['/Bleh'] = generic.BooleanObject(False)
    w.update_container(sig_obj)
    w.write_in_place()

    r = PdfFileReader(out)
    emb = r.embedded_signatures[0]
    status = validate_pdf_signature(
        emb,
        signer_validation_context=notrust_v_context(),
        diff_policy=policy,
        skip_diff=skip_diff,
    )
    if skip_diff:
        assert emb.diff_result is None
    else:
        assert isinstance(emb.diff_result, SuspiciousModification)
    assert status.coverage == SignatureCoverageLevel.CONTIGUOUS_BLOCK_FROM_START
    assert status.modification_level == ModificationLevel.OTHER


def test_rogue_backreferences():
    w = IncrementalPdfFileWriter(BytesIO(MINIMAL))
    # intentionally refer back to the contents of the first page
    w.root['/DSS'] = (
        w.root['/Pages']['/Kids'][0].get_object().raw_get('/Contents')
    )
    w.update_root()
    meta = signers.PdfSignatureMetadata(
        field_name='Sig1',
    )
    out = signers.sign_pdf(w, meta, signer=FROM_CA)

    # pretend to add a new form field, but actually secretly do a page
    #  tree modification.
    sp = fields.SigFieldSpec(
        'SigNew',
        box=(10, 74, 140, 134),
        doc_mdp_update_value=fields.MDPPerm.FILL_FORMS,
    )
    w = IncrementalPdfFileWriter(out)
    fields.append_signature_field(w, sp)
    w.write_in_place()

    w = IncrementalPdfFileWriter(out)
    contents_ref = (
        w.root['/Pages']['/Kids'][0].get_object().raw_get('/Contents')
    )
    content_stream: generic.StreamObject = contents_ref.get_object()
    content_stream._data = content_stream.data + b"q Q"
    content_stream._encoded_data = None
    w.mark_update(contents_ref)
    w.write_in_place()

    r = PdfFileReader(out)
    emb = r.embedded_signatures[0]
    emb.compute_integrity_info()
    assert isinstance(emb.diff_result, SuspiciousModification)


@freeze_time("2020-11-01")
@pytest.mark.parametrize('forbid_freeing', [True, False])
def test_sign_reject_freed(forbid_freeing):
    w = IncrementalPdfFileWriter(BytesIO(MINIMAL_ONE_FIELD))
    w.root['/Blah'] = freed = w.add_object(generic.pdf_string('Hi there!'))
    out = signers.sign_pdf(
        w,
        signature_meta=signers.PdfSignatureMetadata(field_name='Sig1'),
        signer=FROM_CA,
    )

    # free the dummy object we created before signing
    # since we don't have support for freeing objects in the writer (yet),
    # do it manually
    r = PdfFileReader(out)
    last_startxref = r.last_startxref

    len_out = out.seek(0, os.SEEK_END)
    sz = r.trailer_view['/Size']
    out.write(
        b'\n'.join(
            [
                b'xref',
                b'0 1',
                b'0000000000 65535 f ',
                b'%d 1' % freed.idnum,
                b'0000000000 00001 f ',
                b'trailer<</Prev %d/Size %d>>' % (last_startxref, sz),
                b'startxref',
                b'%d' % len_out,
                b'%%EOF',
            ]
        )
    )
    r = PdfFileReader(out)
    last_rev = r.xrefs.total_revisions - 1

    assert freed.reference in r.xrefs.refs_freed_in_revision(last_rev)

    sig = r.embedded_signatures[0]
    assert sig.signed_revision == 2

    # make a dummy rule that whitelists our freed object ref

    class AdHocRule(QualifiedWhitelistRule):
        def apply_qualified(
            self, old: HistoricalResolver, new: HistoricalResolver
        ):
            yield (
                ModificationLevel.LTA_UPDATES,
                ReferenceUpdate(
                    freed.reference,
                    context_checked=Context.from_absolute(
                        old, RawPdfPath('/Root', '/Pages')
                    ),
                ),
            )

    val_status = validate_pdf_signature(
        sig,
        simple_v_context(),
        diff_policy=StandardDiffPolicy(
            DEFAULT_DIFF_POLICY.global_rules + [AdHocRule()],
            DEFAULT_DIFF_POLICY.form_rule,
            reject_object_freeing=forbid_freeing,
        ),
    )
    if forbid_freeing:
        assert val_status.modification_level == ModificationLevel.OTHER
    else:
        assert val_status.modification_level == ModificationLevel.LTA_UPDATES


@freeze_time("2020-11-01")
def test_sign_free_never_used_slot():
    w = IncrementalPdfFileWriter(BytesIO(MINIMAL_ONE_FIELD))
    out = signers.sign_pdf(
        w,
        signature_meta=signers.PdfSignatureMetadata(field_name='Sig1'),
        signer=FROM_CA,
    )

    # append a free entry for an object ID that was never in use
    r = PdfFileReader(out)
    last_startxref = r.last_startxref
    unused_idnum = r.trailer_view['/Size'] + 5
    len_out = out.seek(0, os.SEEK_END)
    out.write(
        b'\n'.join(
            [
                b'xref',
                b'%d 1' % unused_idnum,
                b'0000000000 00001 f ',
                b'trailer<</Prev %d/Size %d>>'
                % (last_startxref, unused_idnum + 1),
                b'startxref',
                b'%d' % len_out,
                b'%%EOF',
            ]
        )
    )
    r = PdfFileReader(out)
    last_rev = r.xrefs.total_revisions - 1
    assert r.xrefs.refs_freed_in_revision(last_rev) == set()

    val_status = validate_pdf_signature(
        r.embedded_signatures[0], simple_v_context()
    )
    assert val_status.modification_level == ModificationLevel.LTA_UPDATES


@freeze_time("2020-11-01")
def test_not_all_paths_cleared():
    w = IncrementalPdfFileWriter(BytesIO(MINIMAL_ONE_FIELD))
    # make /Fields indirect
    fields_arr = w.root['/AcroForm'].raw_get('/Fields')
    # just in case we ever end up declaring /Fields as indirect in the example
    assert isinstance(fields_arr, generic.ArrayObject)
    w.root['/AcroForm']['/Fields'] = w.root['/Blah'] = w.add_object(fields_arr)
    w.update_root()
    w.update_container(w.root['/AcroForm'])
    out = signers.sign_pdf(
        w,
        signature_meta=signers.PdfSignatureMetadata(field_name='Sig1'),
        signer=FROM_CA,
    )

    # create a new signature field after signing
    w = IncrementalPdfFileWriter(out)
    out = signers.sign_pdf(
        w,
        signers.PdfSignatureMetadata(field_name='SigNew'),
        signer=FROM_CA,
    )

    r = PdfFileReader(out)
    val_trusted_but_modified(embedded_sig=r.embedded_signatures[0])


@freeze_time('2020-11-01')
@pytest.mark.parametrize(
    'level,tagged',
    list(
        product(
            [fields.MDPPerm.FILL_FORMS, fields.MDPPerm.ANNOTATE], [True, False]
        )
    ),
)
def test_double_signature_certify_first(level, tagged):
    inf = MINIMAL_TWO_FIELDS_TAGGED if tagged else MINIMAL_TWO_FIELDS
    w = IncrementalPdfFileWriter(BytesIO(inf))
    # start with a certifying signature
    out = signers.sign_pdf(
        w,
        signers.PdfSignatureMetadata(
            field_name='Sig1', certify=True, docmdp_permissions=level
        ),
        signer=FROM_CA,
    )

    # sign other (existing) field
    w = IncrementalPdfFileWriter(out)

    out = signers.sign_pdf(
        w,
        signers.PdfSignatureMetadata(field_name='Sig2'),
        signer=FROM_CA,
    )
    r = PdfFileReader(out)
    s = r.embedded_signatures[0]
    assert s.field_name == 'Sig1'
    status = val_trusted(s, extd=True)
    assert status.modification_level == ModificationLevel.FORM_FILLING
    assert status.docmdp_ok

    s = r.embedded_signatures[1]
    assert s.field_name == 'Sig2'
    val_trusted(s)


@freeze_time('2020-11-01')
@pytest.mark.parametrize('ignored', [True, False])
def test_orphan(ignored):
    out = BytesIO(MINIMAL_ONE_FIELD)
    w = IncrementalPdfFileWriter(out)
    signers.sign_pdf(
        w,
        signers.PdfSignatureMetadata(
            field_name='Sig1',
            certify=True,
            docmdp_permissions=fields.MDPPerm.NO_CHANGES,
        ),
        signer=FROM_CA,
        in_place=True,
    )

    w = IncrementalPdfFileWriter(out)
    w.add_object(generic.pdf_string('Bleh'))
    w.write_in_place()

    r = PdfFileReader(out)
    s = r.embedded_signatures[0]
    policy = StandardDiffPolicy(
        global_rules=[
            XrefStreamRule().as_qualified(ModificationLevel.LTA_UPDATES),
            DocInfoRule().as_qualified(ModificationLevel.LTA_UPDATES),
        ],
        form_rule=None,
        ignore_orphaned_objects=ignored,
    )
    status = validate_pdf_signature(s, simple_v_context(), diff_policy=policy)
    if ignored:
        assert status.modification_level == ModificationLevel.LTA_UPDATES
        assert status.docmdp_ok
    else:
        assert status.modification_level == ModificationLevel.OTHER
        assert not status.docmdp_ok


def test_is_field_visible():
    from pyhanko.sign.diff_analysis.rules.form_field_rules import (
        is_annot_visible,
        is_field_visible,
    )

    assert not is_annot_visible({})
    assert not is_field_visible({})
    assert not is_annot_visible({'/Rect': 1})
    assert not is_annot_visible({'/Rect': None})
    assert is_field_visible(
        {
            '/Kids': [
                generic.DictionaryObject(
                    {
                        generic.pdf_name('/Rect'): generic.ArrayObject(
                            [1, 2, 3, 4]
                        )
                    }
                ),
            ]
        }
    )
    assert is_field_visible(
        {
            '/Kids': [
                generic.DictionaryObject(
                    {
                        generic.pdf_name('/Rect'): generic.ArrayObject(
                            [0, 0, 0, 0]
                        )
                    }
                ),
                generic.DictionaryObject(
                    {
                        generic.pdf_name('/Rect'): generic.ArrayObject(
                            [1, 2, 3, 4]
                        )
                    }
                ),
            ]
        }
    )
    assert not is_field_visible(
        {
            '/Kids': [
                generic.DictionaryObject(
                    {
                        generic.pdf_name('/Rect'): generic.ArrayObject(
                            [0, 0, 0, 0]
                        )
                    }
                ),
            ]
        }
    )


@pytest.mark.parametrize(
    'coords',
    [
        [],
        [0, 0, 612],
        [0, 0, 612, 792, 0],
        [generic.NullObject(), 0, 612, 792],
        [0, 0, generic.NameObject('/Foo'), 792],
    ],
)
def test_annot_with_malformed_rect_is_visible(coords):
    from pyhanko.sign.diff_analysis.rules.form_field_rules import (
        is_annot_visible,
        is_field_visible,
    )

    annot = generic.DictionaryObject(
        {pdf_name('/Rect'): generic.ArrayObject(coords)}
    )
    assert is_annot_visible(annot)
    assert is_field_visible({'/Kids': [annot]})


def test_null_widget_is_invisible():
    from pyhanko.sign.diff_analysis.rules.form_field_rules import (
        is_field_visible,
    )

    assert not is_field_visible({'/Kids': [generic.NullObject()]})


def _add_sig_field_after_certification(make_rect, in_kid=False):
    w = IncrementalPdfFileWriter(BytesIO(MINIMAL_ONE_FIELD))
    signed_number = w.add_object(generic.NumberObject(792))
    out = signers.sign_pdf(
        w,
        signers.PdfSignatureMetadata(
            field_name='Sig1',
            certify=True,
            docmdp_permissions=fields.MDPPerm.FILL_FORMS,
        ),
        signer=FROM_CA,
    )

    w = IncrementalPdfFileWriter(out)
    fields.append_signature_field(
        w, fields.SigFieldSpec('SigNew', box=(10, 74, 140, 134))
    )
    field = w.root['/AcroForm']['/Fields'][1].get_object()
    appearance = RawContent(
        box=BoxConstraints(height=792, width=612), data=b'q Q'
    ).as_form_xobject()
    field['/AP'] = generic.DictionaryObject(
        {pdf_name('/N'): w.add_object(appearance)}
    )
    rect = make_rect(
        w,
        generic.IndirectObject(
            signed_number.idnum, signed_number.generation, w
        ),
        appearance,
    )
    if in_kid:
        widget = generic.DictionaryObject(
            {pdf_name('/Rect'): generic.ArrayObject(rect)}
        )
        widget_ref = w.add_object(widget)
        del field['/Rect']
        field['/Kids'] = generic.ArrayObject([widget_ref])
        # register the widget on the page instead of the field
        page = w.root['/Pages']['/Kids'][0].get_object()
        annots = page['/Annots']
        annots[-1] = widget_ref
        w.update_container(annots)
    else:
        field['/Rect'] = generic.ArrayObject(rect)
    w.write_in_place()

    s = PdfFileReader(out).embedded_signatures[0]
    s.compute_integrity_info(DEFAULT_DIFF_POLICY)
    return s.diff_result


def _numbers(*values):
    return [generic.NumberObject(v) for v in values]


def _rect_with_signed_number(_writer, signed_number, _appearance):
    return [*_numbers(0, 0, 612), signed_number]


def _rect_with_number_from_appearance(writer, _signed_number, appearance):
    # referring to the number from the appearance stream gets it approved
    number = writer.add_object(generic.NumberObject(792))
    appearance[pdf_name('/PadX')] = number
    return [*_numbers(0, 0, 612), number]


def _rect_with_null(*_):
    return [generic.NullObject(), *_numbers(0, 612, 792)]


@freeze_time('2020-11-01')
@pytest.mark.parametrize('in_kid', [False, True])
@pytest.mark.parametrize(
    'make_rect',
    [
        lambda *_: _numbers(0, 0, 612, 792),
        _rect_with_signed_number,
        _rect_with_number_from_appearance,
        _rect_with_null,
    ],
    ids=['direct', 'signed_number', 'number_from_appearance', 'null'],
)
def test_certified_reject_new_visible_sig_field(make_rect, in_kid):
    diff_result = _add_sig_field_after_certification(make_rect, in_kid)
    assert isinstance(diff_result, SuspiciousModification)
    assert 'only allowed after an approval signature' in str(diff_result)


@freeze_time('2020-11-01')
@pytest.mark.parametrize('in_kid', [False, True])
def test_certified_accept_new_zero_area_sig_field(in_kid):
    diff_result = _add_sig_field_after_certification(
        lambda *_: _numbers(0, 0, 0, 0), in_kid
    )
    assert not isinstance(diff_result, SuspiciousModification)
    assert diff_result.modification_level == ModificationLevel.FORM_FILLING


@freeze_time('2020-11-01')
def test_form_field_ap_null():
    w = IncrementalPdfFileWriter(BytesIO(MINIMAL_TWO_FIELDS))

    # sign field 1
    meta = signers.PdfSignatureMetadata(field_name='Sig1')
    out = signers.sign_pdf(w, meta, signer=FROM_CA)
    w = IncrementalPdfFileWriter(out)
    # sign field 2
    meta = signers.PdfSignatureMetadata(field_name='Sig2')
    signers.sign_pdf(w, meta, signer=FROM_CA, in_place=True)
    w = IncrementalPdfFileWriter(out)
    # mess with appearance of field 2
    tf = w.root['/AcroForm']['/Fields'][1].get_object()
    tf['/AP'] = generic.NullObject()
    w.update_container(tf)
    w.write_in_place()

    # validate sig 1
    r = PdfFileReader(out)
    s = r.embedded_signatures[0]
    assert s.field_name == 'Sig1'
    status = val_trusted_but_modified(s)
    dr = status.diff_result
    assert 'AP entry should point to a dictionary' in str(dr)


@pytest.mark.parametrize(
    'new_name, err',
    [
        (generic.NullObject(), 'must be strings'),
        (generic.pdf_string('Sig1'), 'Duplicate'),
        (generic.pdf_string('Sig2.'), 'must not contain periods'),
    ],
)
@freeze_time('2020-11-01')
def test_form_field_manipulate_names(new_name, err):
    w = IncrementalPdfFileWriter(BytesIO(MINIMAL_TWO_FIELDS))

    # sign field 1
    meta = signers.PdfSignatureMetadata(field_name='Sig1')
    out = signers.sign_pdf(w, meta, signer=FROM_CA)
    w = IncrementalPdfFileWriter(out)
    # mess with name of field 2
    tf = w.root['/AcroForm']['/Fields'][1].get_object()
    tf['/T'] = new_name
    w.update_container(tf)
    w.write_in_place()

    # validate sig 1
    r = PdfFileReader(out)
    s = r.embedded_signatures[0]
    assert s.field_name == 'Sig1'
    status = val_trusted_but_modified(s)
    dr = status.diff_result
    assert err in str(dr)


@freeze_time('2020-11-01')
def test_signed_file_diff_proxied_objs():
    # Mess with the file a little to have more indirection
    #  (and more opportunities for triggering former bugs with proxied objects)
    w = copy_into_new_writer(PdfFileReader(BytesIO(MINIMAL_ONE_FIELD_TAGGED)))
    w.encrypt("secret")
    field_arr = w.root['/AcroForm']['/Fields']
    w.root['/AcroForm']['/Fields'] = w.add_object(field_arr)
    out = BytesIO()
    w.write(out)

    w = IncrementalPdfFileWriter(out)
    w.encrypt("secret")
    signers.sign_pdf(
        w,
        signers.PdfSignatureMetadata(
            field_name='Sig1',
            subfilter=PADES,
            certify=True,
            docmdp_permissions=fields.MDPPerm.FILL_FORMS,
        ),
        signer=FROM_CA,
        in_place=True,
    )
    w = IncrementalPdfFileWriter(out)
    w.encrypt("secret")
    signers.sign_pdf(
        w,
        signers.PdfSignatureMetadata(field_name='SigNew', subfilter=PADES),
        signer=FROM_CA,
        in_place=True,
    )

    r = PdfFileReader(out)
    r.decrypt("secret")
    result = validate_pdf_signature(
        r.embedded_signatures[0], signer_validation_context=notrust_v_context()
    )
    assert result.docmdp_ok


@freeze_time('2020-11-01')
def test_pades_sign_twice_indirect_arrs(pki_services):
    testfile = PDF_DATA_DIR + '/pades-lta-dss-indirect-arrs-test.pdf'
    live_testing_vc(pki_services)
    with open(testfile, 'rb') as f:
        w = IncrementalPdfFileWriter(f)
        meta2 = signers.PdfSignatureMetadata(
            field_name='Sig2',
            validation_context=live_testing_vc(pki_services),
            subfilter=PADES,
            embed_validation_info=True,
        )
        out = signers.sign_pdf(w, meta2, signer=FROM_CA, timestamper=DUMMY_TS)

        r = PdfFileReader(out)
        s = r.embedded_regular_signatures[0]
        assert s.field_name == 'Sig1'
        val_trusted(s, extd=True)

        s = r.embedded_regular_signatures[1]
        assert s.field_name == 'Sig2'
        val_trusted(s, extd=True)


@freeze_time('2020-11-01')
def test_pades_sign_update_dss(pki_services):
    testfile = PDF_DATA_DIR + '/pades-lta-dss-indirect-arrs-test-2.pdf'
    live_testing_vc(pki_services)
    with open(testfile, 'rb') as f:
        w = IncrementalPdfFileWriter(f)
        # add an irrelevant cert, should be harmless
        certs = w.root['/DSS']['/Certs']
        old_len = len(certs)
        cert_stream = generic.StreamObject(
            stream_data=FROM_ECC_CA.signing_cert.dump()
        )
        certs.append(w.add_object(cert_stream))
        w.update_container(certs)
        out = BytesIO()
        w.write(out)

        r = PdfFileReader(out)
        assert len(r.root['/DSS']['/Certs']) == old_len + 1
        s = r.embedded_regular_signatures[0]
        assert s.field_name == 'Sig1'
        val_trusted(s, extd=True)
        s = r.embedded_regular_signatures[1]
        assert s.field_name == 'Sig2'
        val_trusted(s, extd=True)


def test_simple_sign_with_separate_annot():
    w = IncrementalPdfFileWriter(BytesIO(MINIMAL))
    meta = signers.PdfSignatureMetadata(field_name='Sig1')
    signer = signers.PdfSigner(
        signature_meta=meta,
        signer=SELF_SIGN,
        new_field_spec=fields.SigFieldSpec(
            sig_field_name='Sig1',
            combine_annotation=False,
            box=(20, 20, 80, 40),
        ),
    )
    out = signer.sign_pdf(w)

    r = PdfFileReader(out)
    emb = r.embedded_signatures[0]
    assert emb.field_name == 'Sig1'
    assert '/AP' not in emb.sig_field
    assert '/AP' in emb.sig_field['/Kids'][0]
    val_untrusted(emb)


@freeze_time('2020-11-01')
def test_double_sign_with_separate_annot():
    w = IncrementalPdfFileWriter(BytesIO(MINIMAL))
    meta = signers.PdfSignatureMetadata(field_name='Sig1')
    signer = signers.PdfSigner(
        signature_meta=meta,
        signer=FROM_CA,
        new_field_spec=fields.SigFieldSpec(
            sig_field_name='Sig1',
            combine_annotation=False,
            box=(20, 20, 80, 40),
        ),
    )
    out = signer.sign_pdf(w, in_place=True)
    w = IncrementalPdfFileWriter(out)
    meta = signers.PdfSignatureMetadata(field_name='Sig2')
    signer = signers.PdfSigner(
        signature_meta=meta,
        signer=FROM_CA,
        new_field_spec=fields.SigFieldSpec(
            sig_field_name='Sig2',
            combine_annotation=False,
            box=(20, 120, 80, 140),
        ),
    )
    signer.sign_pdf(w, in_place=True)

    r = PdfFileReader(out)
    emb = r.embedded_signatures[0]
    assert emb.field_name == 'Sig1'
    assert '/AP' not in emb.sig_field
    assert '/AP' in emb.sig_field['/Kids'][0]
    val_trusted(emb, extd=True)

    emb = r.embedded_signatures[1]
    assert emb.field_name == 'Sig2'
    assert '/AP' not in emb.sig_field
    assert '/AP' in emb.sig_field['/Kids'][0]
    val_trusted(emb)


@freeze_time('2020-11-01')
def test_validate_separate_annot_with_indir_kids():
    with open(PDF_DATA_DIR + '/separate-annots-kids-indir.pdf', 'rb') as f:
        r = PdfFileReader(f)
        emb = r.embedded_signatures[0]
        assert emb.field_name == 'Sig1'
        assert '/AP' not in emb.sig_field
        assert '/AP' in emb.sig_field['/Kids'][0]
        val_trusted(emb, extd=True)

        emb = r.embedded_signatures[1]
        assert emb.field_name == 'Sig2'
        assert '/AP' not in emb.sig_field
        assert '/AP' in emb.sig_field['/Kids'][0]
        val_trusted(emb)


@freeze_time('2020-11-01')
def test_sign_and_update_with_orphaned_obj():
    w = IncrementalPdfFileWriter(BytesIO(MINIMAL))
    meta = signers.PdfSignatureMetadata(field_name='Sig1')
    out = signers.sign_pdf(w, meta, signer=FROM_CA)

    w = IncrementalPdfFileWriter(out)
    w.add_object(generic.pdf_string("Hello there"))
    w.write_in_place()

    r = PdfFileReader(out)
    emb = r.embedded_signatures[0]
    assert emb.field_name == 'Sig1'
    val_trusted(emb, extd=True)


@freeze_time('2020-11-01')
def test_sign_and_update_with_orphaned_obj_and_other_upd():
    w = IncrementalPdfFileWriter(BytesIO(MINIMAL))
    meta = signers.PdfSignatureMetadata(field_name='Sig1')
    out = signers.sign_pdf(w, meta, signer=FROM_CA)

    w = IncrementalPdfFileWriter(out)
    w.add_object(generic.pdf_string("Hello there"))
    w.root['/Blah'] = w.add_object(generic.pdf_string("Hello there too"))
    w.update_root()
    w.write_in_place()

    r = PdfFileReader(out)
    emb = r.embedded_signatures[0]
    val_trusted_but_modified(emb)


@freeze_time('2020-11-01')
def test_indir_ref_in_sigref_dict(pki_services):
    fname = PDF_DATA_DIR + '/certified-with-indirect-refs-in-dir.pdf'
    with open(fname, 'rb') as f:
        content = f.read()

    # first, try validating without additions
    r = PdfFileReader(BytesIO(content))
    emb = r.embedded_signatures[0]
    val_trusted(emb)

    w = IncrementalPdfFileWriter(BytesIO(content))

    out = PdfTimeStamper(timestamper=DUMMY_TS).timestamp_pdf(
        w,
        md_algorithm='sha256',
        validation_context=live_testing_vc(pki_services),
    )
    r = PdfFileReader(out)
    emb = r.embedded_signatures[0]
    val_trusted(emb, extd=True)


@freeze_time('2020-11-01')
def test_skip_diff_scenario_1():
    # Test if skip_diff behaves as expected
    # scenario 1: sign a locked file

    w = IncrementalPdfFileWriter(BytesIO(MINIMAL))
    out = signers.sign_pdf(
        w,
        signers.PdfSignatureMetadata(
            field_name='SigFirst',
            certify=True,
            docmdp_permissions=fields.MDPPerm.NO_CHANGES,
        ),
        signer=FROM_CA,
    )
    w = IncrementalPdfFileWriter(out)

    pdf_signer = signers.PdfSigner(
        signers.PdfSignatureMetadata(field_name='SigNew'), signer=FROM_CA
    )

    # dummy out certification enforcer
    pdf_signer._enforce_certification_constraints = lambda _: None

    out = pdf_signer.sign_pdf(w)

    r = PdfFileReader(out)
    s = r.embedded_signatures[0]
    # should be OK with skip_diff
    status = validate_pdf_signature(s, simple_v_context(), skip_diff=True)
    assert status.docmdp_ok is None
    assert status.bottom_line
    assert 'skipped' in status.pretty_print_details()

    # ... but not otherwise
    status = validate_pdf_signature(s, simple_v_context())
    assert status.docmdp_ok is False
    assert not status.bottom_line
    assert (
        'incompatible with the current document modification'
        in status.pretty_print_details()
    )


@freeze_time('2020-11-01')
def test_skip_diff_scenario_2():
    # Test if skip_diff behaves as expected
    # scenario 2: do something blatantly illegal in the second revision

    w = IncrementalPdfFileWriter(BytesIO(MINIMAL))
    out = signers.sign_pdf(
        w,
        signers.PdfSignatureMetadata(field_name='SigFirst'),
        signer=FROM_CA,
    )

    from pyhanko.pdf_utils.content import RawContent

    w = IncrementalPdfFileWriter(out)
    RawContent(b'q BT /F1 18 Tf 0 50 Td (Sneaky text!) Tj ET Q').add_to_page(
        w, 0
    )

    w.write_in_place()

    r = PdfFileReader(out)
    s = r.embedded_signatures[0]
    # should be OK with skip_diff
    status = validate_pdf_signature(s, simple_v_context(), skip_diff=True)
    assert status.docmdp_ok is None
    assert status.bottom_line
    assert 'skipped' in status.pretty_print_details()

    # ... but not otherwise
    status = validate_pdf_signature(s, simple_v_context())
    assert status.docmdp_ok is False
    assert not status.bottom_line
    report = status.pretty_print_details()
    assert 'illegitimate' in report
    assert 'incompatible with the current document modification' in report


def test_diff_analysis_circular_page_tree():
    fname = os.path.join(PDF_DATA_DIR, 'circular-page-tree.pdf')
    with open(fname, 'rb') as inf:
        w = IncrementalPdfFileWriter(inf)
        # we should be able to grab the first page, so the signer
        # shouldn't crash
        out = signers.sign_pdf(
            w,
            signature_meta=signers.PdfSignatureMetadata(field_name='Sig1'),
            signer=FROM_CA,
        )
    w = IncrementalPdfFileWriter(out)
    # do an update, just so we trigger difference analysis
    w.add_object(generic.NullObject())
    w.write_in_place()

    r = PdfFileReader(out)
    s = r.embedded_signatures[0]
    with pytest.raises(
        misc.PdfReadError, match='Circular reference in page.*mapping'
    ):
        validate_pdf_signature(s, simple_v_context())

    # manually call _walk_page_tree_annots to test the defence-in-depth function
    old = r.get_historical_resolver(r.total_revisions - 2)
    new = r.get_historical_resolver(2)
    from pyhanko.sign.diff_analysis.rules.form_field_rules import (
        _walk_page_tree_annots,
    )

    walker = _walk_page_tree_annots(
        old_page_root=old.root['/Pages'],
        new_page_root=new.root['/Pages'],
        field_name_dict={},
        old=old,
        valid_when_locked=False,
        refs_seen=set(),
    )
    with pytest.raises(
        misc.PdfReadError, match='Circular reference in page.*annot'
    ):
        list(walker)


def test_diff_analysis_circular_structure_tree():
    fname = os.path.join(PDF_DATA_DIR, 'struct-tree-circular-ref.pdf')
    with open(fname, 'rb') as inf:
        w = IncrementalPdfFileWriter(inf)
        out = signers.sign_pdf(
            w,
            signature_meta=signers.PdfSignatureMetadata(field_name='Sig1'),
            signer=FROM_CA,
        )
    w = IncrementalPdfFileWriter(out)
    # do an update, just so we trigger difference analysis
    w.add_object(generic.NullObject())
    w.write_in_place()

    r = PdfFileReader(out)
    s = r.embedded_signatures[0]
    with pytest.raises(
        misc.PdfReadError, match='Circular reference in struct.*mapping'
    ):
        validate_pdf_signature(s, simple_v_context())


LENIENT_KU = KeyUsageConstraints(key_usage=set())


@pytest.mark.parametrize(
    'fname,expected_level',
    [
        (
            'tail-uncovered.pdf',
            SignatureCoverageLevel.CONTIGUOUS_BLOCK_FROM_START,
        ),
        ('signature-gap-too-big.pdf', SignatureCoverageLevel.UNCLEAR),
        ('one-byterange.pdf', SignatureCoverageLevel.UNCLEAR),
        ('weird-byterange.pdf', SignatureCoverageLevel.UNCLEAR),
    ],
)
def test_anomalous_coverage(fname, expected_level):
    fpath = os.path.join(PDF_DATA_DIR, 'coverage-anomalies', fname)
    with open(fpath, 'rb') as inf:
        r = PdfFileReader(inf)
        s = r.embedded_signatures[0]
        status = validate_pdf_signature(
            s, simple_v_context(), key_usage_settings=LENIENT_KU
        )
        assert status.valid
        assert status.intact
        assert not status.trusted
        assert status.coverage == expected_level
        assert not status.bottom_line
        assert 'NONSTANDARD_COVERAGE' in status.summary()


@freeze_time('2020-11-01')
def test_delete_sig_annot():
    w = IncrementalPdfFileWriter(BytesIO(MINIMAL))
    out = signers.sign_pdf(
        w,
        signers.PdfSignatureMetadata(field_name='Sig1'),
        signer=FROM_CA,
    )

    w = IncrementalPdfFileWriter(out)
    pg_dict = w.root['/Pages']['/Kids'][0]
    del pg_dict['/Annots']
    w.update_container(pg_dict)
    w.write_in_place()

    r = PdfFileReader(out)
    s = r.embedded_signatures[0]
    val_trusted_but_modified(s)


@freeze_time('2020-11-01')
def test_double_sig_delete_old_sig_annot():
    w = IncrementalPdfFileWriter(BytesIO(MINIMAL))
    out = signers.sign_pdf(
        w,
        signers.PdfSignatureMetadata(field_name='Sig1'),
        signer=FROM_CA,
    )

    # create a new signature field after signing
    w = IncrementalPdfFileWriter(out)

    w = IncrementalPdfFileWriter(out)
    annots = w.root['/Pages']['/Kids'][0]['/Annots']
    del annots[0]

    out = signers.sign_pdf(
        w,
        signers.PdfSignatureMetadata(field_name='SigNew'),
        signer=FROM_CA,
    )

    r = PdfFileReader(out)
    s = r.embedded_signatures[0]
    assert s.field_name == 'Sig1'
    val_trusted_but_modified(s)

    s = r.embedded_signatures[1]
    assert s.field_name == 'SigNew'
    val_trusted(s)


@freeze_time('2020-11-01')
def test_double_sig_different_pages_delete_old_annot():
    w = IncrementalPdfFileWriter(BytesIO(MINIMAL_TWO_PAGES))
    out = signers.sign_pdf(
        w,
        signers.PdfSignatureMetadata(field_name='Sig1'),
        new_field_spec=fields.SigFieldSpec(
            sig_field_name='Sig1', on_page=0, box=(10, 10, 10, 10)
        ),
        signer=FROM_CA,
    )

    w = IncrementalPdfFileWriter(out)
    annots = w.root['/Pages']['/Kids'][0]['/Annots']
    del annots[0]
    w.update_container(annots)
    out = signers.sign_pdf(
        w,
        signers.PdfSignatureMetadata(field_name='SigNew'),
        signer=FROM_CA,
        new_field_spec=fields.SigFieldSpec(
            sig_field_name='SigNew', on_page=1, box=(10, 10, 10, 10)
        ),
    )

    r = PdfFileReader(out)
    s = r.embedded_signatures[0]
    assert s.field_name == 'Sig1'
    val_trusted_but_modified(s)

    s = r.embedded_signatures[1]
    assert s.field_name == 'SigNew'
    val_trusted(s)


# test difference analysis on hybrid reference files
# by including a dummy xref stream with only a free entry for the 0 object
class LazyPdfLiteral(generic.PdfObject):
    def __init__(self, fun):
        self.fun = fun

    def write_to_stream(
        self, stream, handler=None, container_ref: Reference = None
    ):
        stream.write(self.fun())


class DummyXrefStream(generic.StreamObject):
    def __init__(self, suffix=b''):
        data = b'\x00\x00\x00\x00\xff\xff' + suffix
        super().__init__(stream_data=data)
        self['/Type'] = generic.pdf_name('/XRef')
        self['/W'] = generic.ArrayObject(
            [
                generic.NumberObject(1),
                generic.NumberObject(3),
                generic.NumberObject(2),
            ]
        )
        self['/Index'] = generic.ArrayObject(
            [generic.NumberObject(0), generic.NumberObject(1)]
        )
        self.w = None
        self._loc = None
        self._ref = None

    def register(self, w: IncrementalPdfFileWriter):
        self.w = w
        self._ref = w.add_object(self)
        return LazyPdfLiteral(lambda: self._loc)

    def write_to_stream(self, stream, handler=None, container_ref=None):
        self['/Size'] = generic.NumberObject(self.w._lastobj_id + 1)
        ref = self._ref
        header = b'%d %d obj\n' % (ref.idnum, ref.generation)
        self._loc = str(stream.tell() - len(header)).encode('ascii')
        super().write_to_stream(
            stream, handler=handler, container_ref=container_ref
        )


@freeze_time('2020-11-01')
def test_sign_with_hybrid():
    w = IncrementalPdfFileWriter(BytesIO(MINIMAL_ONE_FIELD))
    out = signers.sign_pdf(
        w,
        signers.PdfSignatureMetadata(field_name='Sig1'),
        signer=FROM_CA,
        timestamper=DUMMY_TS,
    )

    # Do an info update that also contains a dummy xref
    w = IncrementalPdfFileWriter(out)
    w.set_info(
        generic.DictionaryObject(
            {pdf_name('/Title'): generic.pdf_string('Hello')}
        )
    )
    dummy = DummyXrefStream()
    lazy_ref = dummy.register(w)
    w.write_in_place()

    # Append a fake hybrid update
    w = IncrementalPdfFileWriter(out)
    w._force_write_when_empty = True
    w.trailer.non_trailer_keys = {
        k for k in w.trailer.non_trailer_keys if k != '/XRefStm'
    }
    w.trailer['/XRefStm'] = lazy_ref
    w.write_in_place()

    r = PdfFileReader(out, strict=False)
    s = r.embedded_signatures[0]

    # turn off orphan detection to make sure the xref rule is actually called
    status = validate_pdf_signature(
        s,
        simple_v_context(),
        diff_policy=StandardDiffPolicy(
            DEFAULT_DIFF_POLICY.global_rules,
            DEFAULT_DIFF_POLICY.form_rule,
            ignore_orphaned_objects=False,
        ),
    )
    assert status.modification_level == ModificationLevel.LTA_UPDATES


@freeze_time('2020-11-01')
def test_sign_with_hybrid_sneaky_edit():
    w = IncrementalPdfFileWriter(BytesIO(MINIMAL_ONE_FIELD))
    w.root['/Bleh'] = bleh_ref = w.add_object(pdf_name('/Bleh'))
    out = signers.sign_pdf(
        w,
        signers.PdfSignatureMetadata(field_name='Sig1'),
        signer=FROM_CA,
        timestamper=DUMMY_TS,
    )

    # Do an info update that also contains a dummy xref stream
    w = IncrementalPdfFileWriter(out)
    w.set_info(
        generic.DictionaryObject(
            {pdf_name('/Title'): generic.pdf_string('Hello')}
        )
    )
    # modify our dummy object in said stream, make it point to something else
    #  (location that makes syntactic sense, but with the wrong ID, which is OK
    #   for the purposes of the test as long as we don't actually try to read
    #   the object -> disable identical object filtering...)
    dummy = DummyXrefStream(suffix=b'\x01\x00\x00\x12\x00\x00')
    dummy['/Index'].append(generic.NumberObject(bleh_ref.idnum))
    dummy['/Index'].append(generic.NumberObject(1))
    lazy_ref = dummy.register(w)
    w.write_in_place()

    # Append a fake hybrid update
    w = IncrementalPdfFileWriter(out)
    w._force_write_when_empty = True
    w.trailer.non_trailer_keys = {
        k for k in w.trailer.non_trailer_keys if k != '/XRefStm'
    }
    w.trailer['/XRefStm'] = lazy_ref
    w.write_in_place()

    r = PdfFileReader(out, strict=False)
    s = r.embedded_signatures[0]

    # turn off orphan detection to make sure the xref rule is actually called
    status = validate_pdf_signature(
        s,
        simple_v_context(),
        diff_policy=StandardDiffPolicy(
            DEFAULT_DIFF_POLICY.global_rules,
            DEFAULT_DIFF_POLICY.form_rule,
            ignore_orphaned_objects=False,
            ignore_identical_objects=False,
            # the bogus location would be rejected before the rules get to run
            reject_uncovered_data=False,
        ),
    )
    assert status.modification_level == ModificationLevel.OTHER


@pytest.mark.parametrize(
    'fname',
    [
        'extensions-direct.pdf',
        'extensions-indirect.pdf',
        'extensions-update-indirect.pdf',
        'extensions-update-direct.pdf',
    ],
)
def test_diff_analysis_add_extensions_dict(fname):
    testfile = os.path.join(PDF_DATA_DIR, fname)
    with open(testfile, 'rb') as f:
        r = PdfFileReader(f)
        s = r.embedded_signatures[0]
        status = validate_pdf_signature(
            s, signer_validation_context=notrust_v_context()
        )
    assert status.modification_level == ModificationLevel.FORM_FILLING


def test_diff_analysis_update_indirect_extensions_not_all_paths():
    testfile = os.path.join(
        PDF_DATA_DIR, 'extensions-indirect-not-all-paths.pdf'
    )
    with open(testfile, 'rb') as f:
        r = PdfFileReader(f)
        s = r.embedded_signatures[0]
        status = validate_pdf_signature(
            s, signer_validation_context=notrust_v_context()
        )
    assert isinstance(status.diff_result, SuspiciousModification)
    assert 'DontOverrideMe' in status.diff_result.args[0]


def test_diff_analysis_modify_type_entry():
    w = IncrementalPdfFileWriter(BytesIO(MINIMAL_TWO_FIELDS))
    meta1 = signers.PdfSignatureMetadata(field_name='Sig1')
    meta2 = signers.PdfSignatureMetadata(field_name='Sig2')
    out = signers.sign_pdf(w, meta1, signer=FROM_CA)
    w = IncrementalPdfFileWriter(out)
    w.root['/AcroForm']['/Fields'][1]['/Type'] = pdf_name('/Foo')
    out = signers.sign_pdf(w, meta2, signer=FROM_CA)

    r = PdfFileReader(out)
    s = r.embedded_signatures[0]
    val_status = validate_pdf_signature(s, notrust_v_context())
    assert '/Type of form field altered' in str(val_status.diff_result)


def test_diff_analysis_remove_type_entry():
    w = IncrementalPdfFileWriter(BytesIO(MINIMAL_TWO_FIELDS))
    meta1 = signers.PdfSignatureMetadata(field_name='Sig1')
    meta2 = signers.PdfSignatureMetadata(field_name='Sig2')
    out = signers.sign_pdf(w, meta1, signer=FROM_CA)
    w = IncrementalPdfFileWriter(out)
    del w.root['/AcroForm']['/Fields'][1]['/Type']
    out = signers.sign_pdf(w, meta2, signer=FROM_CA)

    r = PdfFileReader(out)
    s = r.embedded_signatures[0]
    val_status = validate_pdf_signature(s, notrust_v_context())
    assert '/Type of form field deleted' in str(val_status.diff_result)


def test_diff_analysis_add_invalid_type_entry():
    w = IncrementalPdfFileWriter(BytesIO(MINIMAL_TWO_FIELDS))
    meta1 = signers.PdfSignatureMetadata(field_name='Sig1')
    meta2 = signers.PdfSignatureMetadata(field_name='Sig2')
    del w.root['/AcroForm']['/Fields'][1]['/Type']
    w.update_container(w.root['/AcroForm']['/Fields'][1])
    out = signers.sign_pdf(w, meta1, signer=FROM_CA)
    w = IncrementalPdfFileWriter(out)
    w.root['/AcroForm']['/Fields'][1]['/Type'] = pdf_name('/Foo')
    out = signers.sign_pdf(w, meta2, signer=FROM_CA)

    r = PdfFileReader(out)
    s = r.embedded_signatures[0]
    val_status = validate_pdf_signature(s, notrust_v_context())
    assert '/Type of form field set to something other than /Annot' in str(
        val_status.diff_result
    )


def test_diff_analysis_add_valid_type_entry():
    w = IncrementalPdfFileWriter(BytesIO(MINIMAL_TWO_FIELDS))
    meta1 = signers.PdfSignatureMetadata(field_name='Sig1')
    meta2 = signers.PdfSignatureMetadata(field_name='Sig2')
    del w.root['/AcroForm']['/Fields'][1]['/Type']
    w.update_container(w.root['/AcroForm']['/Fields'][1])
    out = signers.sign_pdf(w, meta1, signer=FROM_CA)
    w = IncrementalPdfFileWriter(out)
    w.root['/AcroForm']['/Fields'][1]['/Type'] = pdf_name('/Annot')
    out = signers.sign_pdf(w, meta2, signer=FROM_CA)

    r = PdfFileReader(out)
    s = r.embedded_signatures[0]
    val_status = validate_pdf_signature(s, notrust_v_context())
    assert val_status.modification_level == ModificationLevel.FORM_FILLING


@pytest.mark.parametrize(
    'fname',
    [
        # files where the object ID of the appearance stream of an empty form
        # field (in casu another signature field) was repurposed for the new
        # signature field. This was previously unsupported by pyHanko's diff
        # analysis checker since it's impossible to implement even semi-securely
        # without a reference tracker (which we now have)
        'form-update-override-appearance-stream.pdf',
        'form-update-override-appearance-stream-ap-indirect.pdf',
        'form-update-no-override-appearance-stream-ap-indirect.pdf',
        # file where the base revision had a nonsensical /AP value which is
        # then overridden (=> should be allowed)
        'form-update-original-ap-type-wrong.pdf',
    ],
)
def test_appearance_update_edge_cases(fname):
    path = os.path.join(PDF_DATA_DIR, fname)
    with open(path, 'rb') as inf:
        r = PdfFileReader(inf)
        s = r.embedded_signatures[0]
        val_status = validate_pdf_signature(s, notrust_v_context())
        assert val_status.modification_level == ModificationLevel.FORM_FILLING


@pytest.mark.parametrize(
    'fname',
    [
        'form-update-override-appearance-stream-sneaky.pdf',
        'form-update-override-appearance-stream-ap-indirect-sneaky.pdf',
        'form-update-no-override-appearance-stream-ap-indirect-sneaky.pdf',
        'form-update-ap-indirect-sneaky-trailer.pdf',
    ],
)
def test_disallow_appearance_stream_override_if_clobbers(fname):
    # ...but updating a stream/ap dictionary that is used elsewhere
    # should still be forbidden
    path = os.path.join(PDF_DATA_DIR, fname)
    with open(path, 'rb') as inf:
        r = PdfFileReader(inf)
        s = r.embedded_signatures[0]
        val_status = validate_pdf_signature(s, notrust_v_context())
        assert val_status.modification_level == ModificationLevel.OTHER
        assert '.FooBar' in str(val_status.diff_result)


@pytest.mark.parametrize(
    'obj',
    [
        generic.ArrayObject(),
        generic.DictionaryObject(),
        generic.ArrayObject(
            [
                generic.NumberObject(1),
                generic.FloatObject(0.61243),
                generic.ByteStringObject(b'1234'),
                generic.NullObject(),
                generic.BooleanObject(True),
                generic.TextStringObject("1234"),
                generic.NameObject('/Blah'),
            ]
        ),
        generic.DictionaryObject(
            {
                generic.NameObject('/Foo'): generic.NameObject('/Bar'),
                generic.NameObject('/Baz'): generic.TextStringObject('Quux'),
            }
        ),
        generic.StreamObject(
            {
                generic.NameObject('/Foo'): generic.NameObject('/Bar'),
                generic.NameObject('/Baz'): generic.TextStringObject('Quux'),
            },
            stream_data=b'hello world',
        ),
        generic.DictionaryObject(
            {
                generic.NameObject('/Foo'): generic.NameObject('/Bar'),
                generic.NameObject('/Baz'): generic.IndirectObject(1, 0, None),
            }
        ),
    ],
)
def test_allow_identical_object_replacement(obj):
    w = IncrementalPdfFileWriter(BytesIO(MINIMAL_ONE_FIELD))
    meta = signers.PdfSignatureMetadata(field_name='Sig1')
    if isinstance(obj, generic.StreamObject):
        obj.compress()
    w.root['/Foo'] = w.add_object(obj)
    w.update_root()
    out = signers.sign_pdf(w, meta, signer=FROM_CA)
    w = IncrementalPdfFileWriter(out)
    w.update_container(w.root['/Foo'])
    w.write_in_place()

    r = PdfFileReader(out)
    s = r.embedded_signatures[0]
    val_status = validate_pdf_signature(s, notrust_v_context())
    assert val_status.modification_level == ModificationLevel.LTA_UPDATES


def test_stream_and_dict_not_considered_identical():
    stm = generic.StreamObject(
        {
            generic.NameObject('/Foo'): generic.NameObject('/Bar'),
            generic.NameObject('/Baz'): generic.TextStringObject('Quux'),
        },
        stream_data=b'hello',
    )
    w = IncrementalPdfFileWriter(BytesIO(MINIMAL_ONE_FIELD))
    meta = signers.PdfSignatureMetadata(field_name='Sig1')
    w.root['/Foo'] = ref = w.add_object(stm)
    w.update_root()
    out = signers.sign_pdf(w, meta, signer=FROM_CA)
    w = IncrementalPdfFileWriter(out)
    w.root['/Foo'] = obj = generic.DictionaryObject(w.root['/Foo'])
    w.objects[(ref.generation, ref.idnum)] = obj
    w.write_in_place()

    r = PdfFileReader(out)
    s = r.embedded_signatures[0]
    val_status = validate_pdf_signature(s, notrust_v_context())
    assert val_status.modification_level == ModificationLevel.OTHER
    assert '.Root.Foo' in str(val_status.diff_result)


def test_allow_identical_object_replacement_nonsensical_obj_nonstrict():
    obj = generic.DictionaryObject(
        {
            generic.NameObject('/Foo'): generic.NameObject('/Bar'),
            generic.NameObject('/Baz'): generic.IndirectObject(91299, 0, None),
        }
    )
    w = IncrementalPdfFileWriter(BytesIO(MINIMAL_ONE_FIELD))
    meta = signers.PdfSignatureMetadata(field_name='Sig1')
    w.root['/Foo'] = w.add_object(obj)
    w.update_root()
    out = signers.sign_pdf(w, meta, signer=FROM_CA)
    w = IncrementalPdfFileWriter(out, strict=False)
    w.update_container(w.root['/Foo'])
    w.write_in_place()

    r = PdfFileReader(out, strict=False)
    s = r.embedded_signatures[0]
    val_status = validate_pdf_signature(s, notrust_v_context())
    assert val_status.modification_level == ModificationLevel.LTA_UPDATES


def _sign_twice_with_undefined_refs() -> BytesIO:
    # Both the page and the form refer to an object that no revision
    # defines, and the second signature updates both of them, so the
    # orphan check meets an undefined reference whichever it reads first.
    fname = PDF_DATA_DIR + '/minimal-with-nonexistent-refs-in-form.pdf'
    w = IncrementalPdfFileWriter(BytesIO(read_all(fname)))
    meta = signers.PdfSignatureMetadata(field_name='Sig1')
    out = signers.sign_pdf(w, meta, signer=FROM_CA)
    w = IncrementalPdfFileWriter(out)
    meta = signers.PdfSignatureMetadata(field_name='Sig2')
    signers.sign_pdf(w, meta, signer=FROM_CA, in_place=True)
    return out


@freeze_time('2020-11-01')
def test_sign_twice_with_undefined_refs_nonstrict():
    r = PdfFileReader(_sign_twice_with_undefined_refs(), strict=False)
    s = r.embedded_signatures[0]
    assert s.field_name == 'Sig1'
    val_status = val_trusted(s, extd=True)
    assert val_status.modification_level == ModificationLevel.FORM_FILLING


@freeze_time('2020-11-01')
def test_sign_twice_with_undefined_refs_strict():
    r = PdfFileReader(_sign_twice_with_undefined_refs())
    s = r.embedded_signatures[0]
    with pytest.raises(PdfStrictReadError, match='not found'):
        validate_pdf_signature(s, simple_v_context())


# far beyond the /Size of any of the test files
_DANGLING_ID = 100


def _dangling_ref(writer):
    return generic.IndirectObject(_DANGLING_ID, 0, writer)


def _define_dangling(writer, obj):
    writer.objects[(0, _DANGLING_ID)] = obj
    # make sure /Size covers the object
    writer._lastobj_id = _DANGLING_ID


def _refer_to_dangling_from_xobject(writer):
    page = writer.root['/Pages']['/Kids'][0]
    page['/Resources'][pdf_name('/XObject')] = generic.DictionaryObject(
        {pdf_name('/Fm0'): _dangling_ref(writer)}
    )
    writer.update_container(page['/Resources'])


def _widget_with_dangling_parent(writer):
    widget = generic.DictionaryObject(
        {
            pdf_name('/Type'): pdf_name('/Annot'),
            pdf_name('/Subtype'): pdf_name('/Widget'),
            pdf_name('/Rect'): generic.ArrayObject(_numbers(50, 50, 250, 100)),
            pdf_name('/Parent'): _dangling_ref(writer),
        }
    )
    page = writer.root['/Pages']['/Kids'][0]
    page[pdf_name('/Annots')] = generic.ArrayObject([writer.add_object(widget)])
    writer.update_container(page)


def _refer_to_dangling_from_struct_tree(writer):
    elem = generic.DictionaryObject(
        {
            pdf_name('/S'): pdf_name('/P'),
            pdf_name('/P'): _dangling_ref(writer),
        }
    )
    writer.root[pdf_name('/StructTreeRoot')] = writer.add_object(
        generic.DictionaryObject({pdf_name('/K'): writer.add_object(elem)})
    )
    writer.update_root()


def _refer_to_dangling_from_parent_of_parent(writer):
    _widget_with_dangling_parent(writer)
    page = writer.root['/Pages']['/Kids'][0].get_object()
    widget = page['/Annots'][0]
    intermediate = generic.DictionaryObject(
        {pdf_name('/Parent'): _dangling_ref(writer)}
    )
    widget[pdf_name('/Parent')] = writer.add_object(intermediate)


def _certify_with_dangling_ref(refer, password=None):
    w = IncrementalPdfFileWriter(BytesIO(MINIMAL))
    if password is not None:
        out = BytesIO()
        plain = copy_into_new_writer(w.prev)
        plain.encrypt(password)
        plain.write(out)
        w = IncrementalPdfFileWriter(out)
        w.encrypt(password)
    refer(w)
    return signers.sign_pdf(
        w,
        signers.PdfSignatureMetadata(
            field_name='Sig1',
            certify=True,
            docmdp_permissions=fields.MDPPerm.NO_CHANGES,
        ),
        signer=FROM_CA,
    )


def _diff_after_certification(out, strict, password=None):
    r = PdfFileReader(out, strict=strict)
    if password is not None:
        r.decrypt(password)
    s = r.embedded_signatures[0]
    s.compute_integrity_info(DEFAULT_DIFF_POLICY)
    return s.diff_result


def _form_xobject():
    return RawContent(
        box=BoxConstraints(height=100, width=100), data=b'q Q'
    ).as_form_xobject()


def _text_field():
    return generic.DictionaryObject(
        {
            pdf_name('/FT'): pdf_name('/Tx'),
            pdf_name('/T'): generic.pdf_string('Foo'),
            pdf_name('/V'): generic.pdf_string('Bar'),
        }
    )


@freeze_time('2020-11-01')
@pytest.mark.parametrize(
    'refer,define,strict,password',
    [
        # in strict mode, reading a file with a dangling /XObject fails
        (_refer_to_dangling_from_xobject, _form_xobject, False, None),
        (_widget_with_dangling_parent, _text_field, False, None),
        (_widget_with_dangling_parent, _text_field, True, None),
        (_refer_to_dangling_from_parent_of_parent, _text_field, True, None),
        (_widget_with_dangling_parent, _text_field, True, 'secret'),
    ],
    ids=[
        'xobject',
        'parent_nonstrict',
        'parent_strict',
        'parent_of_parent',
        'parent_encrypted',
    ],
)
def test_reject_definition_of_dangling_ref(refer, define, strict, password):
    out = _certify_with_dangling_ref(refer, password)
    w = IncrementalPdfFileWriter(out)
    if password is not None:
        w.encrypt(password)
    _define_dangling(w, define())
    w.write_in_place()

    diff_result = _diff_after_certification(out, strict, password)
    assert isinstance(diff_result, SuspiciousModification)
    assert 'used but left undefined' in str(diff_result)


def _cite_from_dss(writer, ref):
    writer.root[pdf_name('/DSS')] = generic.DictionaryObject(
        {pdf_name('/Certs'): generic.ArrayObject([ref])}
    )
    writer.update_root()


def _cite_from_new_sig_field(writer, ref):
    fields.append_signature_field(writer, fields.SigFieldSpec('SigNew'))
    field = writer.root['/AcroForm']['/Fields'][1].get_object()
    field[pdf_name('/AP')] = generic.DictionaryObject({pdf_name('/N'): ref})


@freeze_time('2020-11-01')
@pytest.mark.parametrize(
    'refer,cite,strict',
    [
        (_widget_with_dangling_parent, _cite_from_dss, True),
        (_widget_with_dangling_parent, _cite_from_new_sig_field, True),
        (_refer_to_dangling_from_struct_tree, _cite_from_dss, False),
        (_refer_to_dangling_from_xobject, _cite_from_new_sig_field, False),
    ],
)
def test_reject_approval_of_dangling_ref_by_rule(refer, cite, strict):
    out = _certify_with_dangling_ref(refer)
    w = IncrementalPdfFileWriter(out, strict=False)
    # a stream, so that it passes as DSS content and as an appearance
    stream = _form_xobject()
    stream.update(_text_field())
    _define_dangling(w, stream)
    cite(w, _dangling_ref(w))
    w.write_in_place()

    diff_result = _diff_after_certification(out, strict)
    assert isinstance(diff_result, SuspiciousModification)
    assert 'used but left undefined' in str(diff_result)


def _refer_to_dangling_from_mark_info(writer):
    writer.root[pdf_name('/MarkInfo')] = _dangling_ref(writer)
    writer.update_root()


def _refer_to_dangling_from_info(writer):
    writer.trailer['/Info'] = _dangling_ref(writer)
    # keep the writer from replacing /Info
    writer._update_meta = lambda: None


@freeze_time('2020-11-01')
@pytest.mark.parametrize(
    'refer,elsewhere',
    [
        (_widget_with_dangling_parent, _refer_to_dangling_from_mark_info),
        (_widget_with_dangling_parent, _refer_to_dangling_from_info),
        (
            _refer_to_dangling_from_struct_tree,
            _refer_to_dangling_from_mark_info,
        ),
    ],
)
def test_reject_definition_of_dangling_ref_used_elsewhere(refer, elsewhere):
    def _refer_twice(writer):
        refer(writer)
        elsewhere(writer)

    out = _certify_with_dangling_ref(_refer_twice)
    w = IncrementalPdfFileWriter(out, strict=False)
    w._update_meta = lambda: None
    _define_dangling(w, _text_field())
    w.write_in_place()

    # in strict mode, the use in /MarkInfo or /Info is already an error
    diff_result = _diff_after_certification(out, strict=False)
    assert isinstance(diff_result, SuspiciousModification)
    assert 'used but left undefined' in str(diff_result)


@freeze_time('2020-11-01')
@pytest.mark.parametrize('strict', [True, False])
@pytest.mark.parametrize('elsewhere', ['/MarkInfo', '/Info'])
def test_reject_override_of_parent_used_elsewhere(elsewhere, strict):
    parent_id = None

    def _refer(writer):
        nonlocal parent_id
        _widget_with_dangling_parent(writer)
        page = writer.root['/Pages']['/Kids'][0]
        parent = writer.add_object(_text_field())
        page['/Annots'][0][pdf_name('/Parent')] = parent
        parent_id = parent.idnum
        if elsewhere == '/Info':
            writer.trailer['/Info'] = parent
            writer._update_meta = lambda: None
        else:
            writer.root[pdf_name('/MarkInfo')] = parent
            writer.update_root()

    out = _certify_with_dangling_ref(_refer)
    w = IncrementalPdfFileWriter(out)
    w._update_meta = lambda: None
    changed = _text_field()
    changed['/V'] = generic.pdf_string('Changed')
    w.objects[(0, parent_id)] = changed
    w.write_in_place()

    diff_result = _diff_after_certification(out, strict)
    assert isinstance(diff_result, SuspiciousModification)


@freeze_time('2020-11-01')
@pytest.mark.parametrize('strict', [True, False])
def test_accept_orphan_next_to_dangling_ref(strict):
    out = _certify_with_dangling_ref(_widget_with_dangling_parent)
    w = IncrementalPdfFileWriter(out)
    w.add_object(generic.pdf_string('Bleh'))
    w.write_in_place()

    diff_result = _diff_after_certification(out, strict)
    assert not isinstance(diff_result, SuspiciousModification)
    assert diff_result.modification_level == ModificationLevel.LTA_UPDATES


@freeze_time('2020-11-01')
@pytest.mark.parametrize('strict', [True, False])
def test_accept_update_leaving_ref_dangling(strict):
    out = _certify_with_dangling_ref(_widget_with_dangling_parent)
    PdfTimeStamper(timestamper=DUMMY_TS).timestamp_pdf(
        IncrementalPdfFileWriter(out),
        md_algorithm='sha256',
        in_place=True,
    )

    diff_result = _diff_after_certification(out, strict)
    assert not isinstance(diff_result, SuspiciousModification)
    assert diff_result.modification_level == ModificationLevel.LTA_UPDATES


@pytest.mark.parametrize(
    'x,y,expected',
    [
        (TrailerReference(None), TrailerReference(None), True),
        (Reference(1, 0, None), Reference(1, 0, None), True),
        (TrailerReference(None), Reference(1, 0, None), False),
        (Reference(1, 0, None), TrailerReference(None), False),
        (Reference(1, 0, None), Reference(1, 1, None), False),
    ],
)
def test_check_eq_deref(x, y, expected):
    assert _eq_deref(x, y) == expected


def test_check_relative_context_set():
    r = PdfFileReader(BytesIO(MINIMAL))
    root_rel = RelativeContext(
        TrailerReference(r), relative_path=RawPdfPath('/Root')
    )
    info_rel = RelativeContext(
        TrailerReference(r), relative_path=RawPdfPath('/Info')
    )
    assert len({root_rel, info_rel}) == 2

    assert (
        len(
            {
                root_rel.descend('/Pages').descend('/Kids').descend(0),
                root_rel.descend(RawPdfPath('/Pages', '/Kids', 0)),
                RelativeContext.relative_to(
                    r.root['/Pages'], RawPdfPath('/Kids', 0)
                ),
                RelativeContext.relative_to(r.root['/Pages'], '/Kids').descend(
                    0
                ),
            }
        )
        == 1
    )


def test_cant_descend_into_non_container():
    r = PdfFileReader(BytesIO(MINIMAL))
    w = copy_into_new_writer(r)
    w.root['/Foo'] = ref = w.add_object(generic.NameObject('/Bar'))
    w.update_root()
    out = BytesIO()
    w.write(out)

    r = PdfFileReader(out)
    root_rel = RelativeContext(
        generic.Reference(ref.idnum, ref.generation, r), RawPdfPath()
    )

    with pytest.raises(PdfReadError, match='Anchor'):
        root_rel.descend('/Blah')


def test_signature_without_type_is_form_filling():
    fname = f"{PDF_DATA_DIR}/minimal-signed-twice-no-sig-type.pdf"
    with open(fname, 'rb') as inf:
        r = PdfFileReader(inf)
        s = r.embedded_signatures[0]
        s.compute_integrity_info(DEFAULT_DIFF_POLICY)
        assert s.field_name == 'Sig1'
        assert (
            s.diff_result.modification_level == ModificationLevel.FORM_FILLING
        )


@freeze_time('2020-11-01')
def test_fieldmdp_include_does_not_lock_field_with_shared_name_prefix():
    # Ensure a FieldMDP lock on "Signature1" does not incorrectly flag "Signature10" as locked due to "Signature1" being a prefix of "Signature10"
    w = IncrementalPdfFileWriter(BytesIO(MINIMAL))
    out = signers.sign_pdf(
        w,
        signers.PdfSignatureMetadata(field_name="Signature1"),
        new_field_spec=fields.SigFieldSpec(
            sig_field_name="Signature1",
            field_mdp_spec=fields.FieldMDPSpec(
                fields.FieldMDPAction.INCLUDE, ["Signature1"]
            ),
        ),
        signer=FROM_CA,
    )

    w = IncrementalPdfFileWriter(out)
    out = signers.sign_pdf(
        w,
        signers.PdfSignatureMetadata(field_name="Signature10"),
        signer=FROM_CA,
    )

    r = PdfFileReader(out)
    for sig in r.embedded_signatures:
        status = validate_pdf_signature(sig, simple_v_context())
        assert status.docmdp_ok
        assert status.bottom_line


@freeze_time('2020-11-01')
def test_maliciously_recycled_sig_add_visible_field_approval():
    w = IncrementalPdfFileWriter(BytesIO(MINIMAL_ONE_FIELD))
    out = signers.sign_pdf(
        w, signers.PdfSignatureMetadata(field_name='Sig1'), signer=FROM_CA
    )

    w = IncrementalPdfFileWriter(out)
    sp = fields.SigFieldSpec(
        'EvilSig', box=(10, 74, 140, 134), empty_field_appearance=True
    )
    fields.append_signature_field(w, sp)

    filled_value = next(
        fields.enumerate_sig_fields(w, filled_status=True, with_name='Sig1')
    )[1]

    field = next(
        fields.enumerate_sig_fields(w, filled_status=False, with_name='EvilSig')
    )[2].get_object()
    field['/V'] = filled_value
    w.update_container(field)

    w.write_in_place()

    r = PdfFileReader(out)

    status = validate_pdf_signature(
        r.embedded_signatures[0], simple_v_context()
    )
    assert not status.docmdp_ok
    assert 'references an existing object' in str(status.diff_result)


@freeze_time('2020-11-01')
def test_recycled_phantom_sig_add_visible_field_approval():
    # writer engineered to only serialise a phantom signature value object
    # while skipping all form field updates
    class HackedWriter(IncrementalPdfFileWriter):
        sig_value_ref = None

        def mark_update(self, obj_ref):
            return

        def add_object(
            self, obj, obj_stream: ObjectStream | None = None, idnum=None
        ):
            ref = super().add_object(obj, obj_stream, idnum)
            if (
                isinstance(obj, generic.DictionaryObject)
                and '/ByteRange' in obj
            ):
                self.sig_value_ref = ref
            return ref

    boobytrap_w = HackedWriter(BytesIO(MINIMAL_ONE_FIELD))

    out = signers.sign_pdf(
        boobytrap_w,
        signers.PdfSignatureMetadata(field_name='PhantomSig'),
        signer=FROM_CA,
    )

    w = IncrementalPdfFileWriter(out)
    signers.sign_pdf(
        w,
        signers.PdfSignatureMetadata(field_name='Sig1'),
        signer=FROM_CA,
        in_place=True,
    )

    w = IncrementalPdfFileWriter(out)
    sp = fields.SigFieldSpec(
        'EvilSig', box=(10, 74, 140, 134), empty_field_appearance=True
    )
    fields.append_signature_field(w, sp)

    field = next(
        fields.enumerate_sig_fields(w, filled_status=False, with_name='EvilSig')
    )[2].get_object()
    field['/V'] = generic.IndirectObject(
        boobytrap_w.sig_value_ref.idnum, boobytrap_w.sig_value_ref.generation, w
    )
    w.update_container(field)

    w.write_in_place()

    r = PdfFileReader(out)

    status = validate_pdf_signature(
        r.embedded_signatures[0], simple_v_context()
    )
    assert not status.docmdp_ok

    assert 'references an existing object' in str(status.diff_result)


def test_relative_view_uses_historical_revision():
    testfile = PDF_DATA_DIR + '/pades-lta-dss-indirect-arrs-test.pdf'
    with open(testfile, 'rb') as f:
        r = PdfFileReader(f)
        old = r.get_historical_resolver(3)
        context = Context.from_absolute(
            old, RawPdfPath('/Root', '/DSS', '/CRLs', 0)
        )
        assert context.relative_view.anchor == Reference(23, 0, old)


def _dss_revisions_with_replaced_certs():
    w = IncrementalPdfFileWriter(BytesIO(MINIMAL_ONE_FIELD))
    first_certs = w.add_object(generic.ArrayObject([generic.NullObject()]))
    w.root['/DSS'] = w.add_object(
        generic.DictionaryObject({'/Certs': first_certs})
    )
    w.trailer['/Extra'] = generic.DictionaryObject(
        {'/Nested': generic.ArrayObject([first_certs])}
    )
    w.update_root()
    out = BytesIO()
    w.write(out)

    w = IncrementalPdfFileWriter(out)
    second_certs = w.add_object(generic.ArrayObject([generic.NullObject()]))
    w.root['/DSS'] = w.add_object(
        generic.DictionaryObject({'/Certs': second_certs})
    )
    w.update_root()
    w.trailer['/Extra'] = generic.DictionaryObject(
        {'/Nested': generic.ArrayObject([second_certs])}
    )
    out2 = BytesIO()
    w.write(out2)
    return out2, first_certs.reference, second_certs.reference


def test_relative_view_historical_revision_after_container_replaced():
    out, first_certs, second_certs = _dss_revisions_with_replaced_certs()
    r = PdfFileReader(out)
    old = r.get_historical_resolver(r.total_revisions - 2)
    context = Context.from_absolute(
        old, RawPdfPath('/Root', '/DSS', '/Certs', 0)
    )
    assert context.relative_view.anchor == first_certs
    assert context.relative_view.anchor.get_pdf_handler() is old
    assert first_certs != second_certs


def test_historical_trailer_entries_resolve_in_historical_revision():
    out, first_certs, second_certs = _dss_revisions_with_replaced_certs()
    r = PdfFileReader(out)
    old = r.get_historical_resolver(r.total_revisions - 2)
    trailer = old.trailer_view
    assert trailer.raw_get('/Root').get_pdf_handler() is old
    assert trailer['/Root'] is old(old.root_ref)
    nested = trailer.raw_get('/Extra')['/Nested'].raw_get(0)
    assert nested.get_pdf_handler() is old
    assert nested.get_object() is old(first_certs)
    # the latest revision is unaffected
    latest = r.trailer_view.raw_get('/Extra')['/Nested'].raw_get(0)
    assert latest.get_object() is r.get_object(second_certs)


ORIGINAL_CONTENT = (
    b"BT /F1 24 Tf 72 700 Td (ORIGINAL - wire amount: USD 100) Tj ET"
)
TAMPERED_TEXT = (
    b"BT /F1 24 Tf 72 700 Td (TAMPERED - wire amount: USD 9000) Tj ET"
)

# Bytes the PDF literal-string decoder treats specially, mapped to the 2-byte
# backslash escapes it turns back into exactly one byte. CR/LF must use the
# LETTER forms: a backslash followed by a raw end-of-line is a line
# continuation and is deleted, not decoded to CR/LF.
_LIT_ESCAPE = {
    0x28: b"\\(",
    0x29: b"\\)",
    0x5C: b"\\\\",
    0x0D: b"\\r",
    0x0A: b"\\n",
}


def _lit_escape(data: bytes) -> bytes:
    out = bytearray()
    for b in data:
        out += _LIT_ESCAPE.get(b, bytes((b,)))
    return bytes(out)


def _build_base_pdf() -> bytes:
    """A minimal one-page PDF whose page content stream is object 4."""

    def classic(objs: dict[int, bytes], root: int) -> bytes:
        out = bytearray(b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n")
        offsets = {}
        for num in sorted(objs):
            offsets[num] = len(out)
            out += b"%d 0 obj\n" % num + objs[num] + b"\nendobj\n"
        xref_pos = len(out)
        size = max(objs) + 1
        out += b"xref\n0 %d\n0000000000 65535 f \n" % size
        for num in range(1, size):
            out += b"%010d 00000 n \n" % offsets[num]
        out += b"trailer\n<< /Size %d /Root %d 0 R >>\n" % (size, root)
        out += b"startxref\n%d\n%%%%EOF\n" % xref_pos
        return bytes(out)

    objs = {
        1: b"<< /Type /Catalog /Pages 2 0 R >>",
        2: b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        3: b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
        b"/Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>",
        4: b"<< /Length %d >>\nstream\n" % len(ORIGINAL_CONTENT)
        + ORIGINAL_CONTENT
        + b"\nendstream",
        5: b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
    }
    return classic(objs, 1)


def _sign(base: bytes) -> bytes:
    w = IncrementalPdfFileWriter(BytesIO(base))
    fields.append_signature_field(w, fields.SigFieldSpec(sig_field_name="Sig1"))
    out = signers.sign_pdf(
        w, signers.PdfSignatureMetadata(field_name="Sig1"), signer=FROM_CA
    )
    return out.getvalue()


def _build_increment(
    base_off: int, prev_startxref: int, size: int, pad_spaces: int
) -> bytes:
    content = TAMPERED_TEXT + b" " * pad_spaces
    body = (
        b"<< /Length %d >>\nstream\n" % len(content) + content + b"\nendstream"
    )
    obj = b"4 0 obj\n" + body + b"\nendobj\n"
    xref_off = base_off + len(obj)
    xref = b"xref\n0 1\n0000000000 65535 f \n4 1\n%010d 00000 n \n" % base_off
    trailer = (
        b"trailer\n<< /Size %d /Root 1 0 R /Prev %d >>\n"
        b"startxref\n%d\n%%%%EOF\n" % (size, prev_startxref, xref_off)
    )
    return obj + xref + trailer


def _signature_hole(signed: bytes) -> tuple[int, int, int, bytes]:
    m = re.search(rb"/ByteRange\s*\[\s*0\s+(\d+)\s+(\d+)\s+(\d+)\s*\]", signed)
    len1, start2, len2 = (int(m.group(i)) for i in (1, 2, 3))
    hole = signed[len1:start2]
    assert hole[:1] == b"<" and hole[-1:] == b">"
    pkcs7 = binascii.unhexlify(re.sub(rb"\s", b"", hole[1:-1]))
    return len1, start2, len2, pkcs7


def forge_uncovered_update(signed: bytes) -> bytes:
    """Re-encode ``/Contents`` as a literal string of identical raw length and
    append an unsigned incremental update, sized so that the (buggy) coverage
    formula still equals the final file size."""

    data = bytearray(signed)
    len1, start2, len2, pkcs7 = _signature_hole(signed)
    raw_hole = start2 - len1

    escaped = _lit_escape(pkcs7)
    pad_count = (raw_hole - 2) - len(escaped)
    assert pad_count >= 0
    literal = b"(" + escaped + b"\x00" * pad_count + b")"
    assert len(literal) == raw_hole  # no downstream offsets move
    data[len1:start2] = literal

    decoded_len = len(pkcs7) + pad_count
    signed_zone_len = len1 + len2 + 2 * decoded_len + 2
    base_off = len(data)
    target = signed_zone_len - base_off
    assert target > 0

    prev_startxref = int(re.findall(rb"startxref\s+(\d+)", data)[-1])
    size = max(int(s) for s in re.findall(rb"/Size\s+(\d+)", data))

    pad = 0
    for _ in range(64):
        inc = _build_increment(base_off, prev_startxref, size, pad)
        diff = target - len(inc)
        if diff == 0:
            break
        pad += diff
        assert pad >= 0
    else:  # pragma: no cover
        raise RuntimeError("increment size did not converge")

    out = bytes(data) + inc
    assert len(out) == signed_zone_len
    return out


@freeze_time("2020-11-01")
def test_literal_contents_coverage_bypass():
    tampered = forge_uncovered_update(_sign(_build_base_pdf()))

    r = PdfFileReader(BytesIO(tampered), strict=True)
    emb = r.embedded_signatures[0]
    status = validate_pdf_signature(emb, simple_v_context())

    # the signature itself is a genuine, intact pyHanko signature ...
    assert status.intact and status.valid
    _, _len1, start2, len2 = emb.byte_range
    signed_end = start2 + len2

    # ... but the file carries unsigned bytes past the signed region that swap
    # the page content stream from ORIGINAL to TAMPERED.
    assert len(tampered) > signed_end
    page = r.root["/Pages"]["/Kids"][0]["/Contents"].data
    assert b"TAMPERED" in page

    # An appended update that is not
    # covered by the signature must not be classified as ENTIRE_FILE, and the
    # difference analysis must flag the content-stream change.
    assert emb.coverage != SignatureCoverageLevel.ENTIRE_FILE
    assert status.modification_level is not None
    assert status.modification_level.name != "NONE"


def reencode_contents_as_literal(signed: bytes) -> bytes:
    """Re-encode ``/Contents`` as a literal string that decodes to exactly
    half the hole's inner length, so that the hole size, the byte range and
    the file size are all consistent with a hex-encoded hole."""

    len1, start2, _, pkcs7 = _signature_hole(signed)
    inner_len = start2 - len1 - 2
    # Escaped line breaks take up raw bytes, but decode to nothing. Spelling
    # the last (padding) byte as a 4-byte octal escape fixes the parity if
    # necessary.
    escaped = _lit_escape(pkcs7)
    if (inner_len - len(escaped)) % 2:
        escaped = _lit_escape(pkcs7[:-1]) + b"\\%03o" % pkcs7[-1]
    filler = inner_len - len(escaped)
    literal = b"(" + escaped + b"\\\n" * (filler // 2) + b")"
    assert len(literal) == start2 - len1
    return signed[:len1] + literal + signed[start2:]


@freeze_time("2020-11-01")
def test_literal_contents_with_consistent_geometry():
    tampered = reencode_contents_as_literal(_sign(_build_base_pdf()))

    r = PdfFileReader(BytesIO(tampered), strict=True)
    emb = r.embedded_signatures[0]
    assert (
        len(emb.pkcs7_content) * 2 + 2 == emb.byte_range[2] - emb.byte_range[1]
    )
    status = validate_pdf_signature(emb, simple_v_context())
    assert status.intact and status.valid
    assert status.coverage == SignatureCoverageLevel.UNCLEAR


def _tagged_pdf(variant: str) -> BytesIO:
    w = PdfFileWriter()
    page_ref = w.insert_page(
        generic.DictionaryObject(
            {
                pdf_name('/Type'): pdf_name('/Page'),
                pdf_name('/MediaBox'): generic.ArrayObject(
                    [
                        generic.NumberObject(0),
                        generic.NumberObject(0),
                        generic.NumberObject(200),
                        generic.NumberObject(200),
                    ]
                ),
                pdf_name('/Resources'): generic.DictionaryObject(),
            }
        )
    )
    page = page_ref.get_object()
    fields.append_signature_field(
        w, fields.SigFieldSpec('SigA', box=(10, 10, 90, 50))
    )
    fields.append_signature_field(
        w, fields.SigFieldSpec('SigB', box=(110, 10, 190, 50))
    )
    widgets = list(page['/Annots'])
    root_k = generic.ArrayObject()
    nums = generic.ArrayObject()
    doc_elem = generic.DictionaryObject(
        {
            pdf_name('/Type'): pdf_name('/StructElem'),
            pdf_name('/S'): pdf_name('/Document'),
        }
    )
    doc_ref = w.add_object(doc_elem)
    for i, widget_ref in enumerate(widgets):
        objr = generic.DictionaryObject(
            {
                pdf_name('/Type'): pdf_name('/OBJR'),
                pdf_name('/Obj'): widget_ref,
                pdf_name('/Pg'): page_ref,
            }
        )
        if variant == 'direct':
            kids = objr
        elif variant == 'array':
            kids = generic.ArrayObject([objr])
        elif variant == 'array-second':
            kids = generic.ArrayObject([generic.NumberObject(0), objr])
        elif variant == 'indirect':
            kids = generic.ArrayObject([w.add_object(objr)])
        elif variant == 'indirect-array':
            kids = w.add_object(generic.ArrayObject([objr]))
        elif variant == 'nested-array':
            # Structure elements do not contain nested arrays of children.
            kids = generic.ArrayObject([generic.ArrayObject([objr])])
        elif variant == 'other-key':
            kids = generic.ArrayObject([generic.NumberObject(0)])
        else:
            raise ValueError(variant)
        elem = generic.DictionaryObject(
            {
                pdf_name('/Type'): pdf_name('/StructElem'),
                pdf_name('/S'): pdf_name('/Form'),
                pdf_name('/P'): doc_ref,
                pdf_name('/Pg'): page_ref,
                pdf_name('/K'): kids,
            }
        )
        if variant == 'other-key':
            elem[pdf_name('/Private')] = generic.ArrayObject([objr])
        elem_ref = w.add_object(elem)
        root_k.append(elem_ref)
        nums.extend([generic.NumberObject(i), elem_ref])
        widget_ref.get_object()['/StructParent'] = generic.NumberObject(i)
    doc_elem['/K'] = root_k
    parent_tree = w.add_object(
        generic.DictionaryObject({pdf_name('/Nums'): nums})
    )
    st_root = w.add_object(
        generic.DictionaryObject(
            {
                pdf_name('/Type'): pdf_name('/StructTreeRoot'),
                pdf_name('/K'): doc_ref,
                pdf_name('/ParentTree'): parent_tree,
                pdf_name('/ParentTreeNextKey'): generic.NumberObject(
                    len(widgets)
                ),
            }
        )
    )
    doc_elem['/P'] = st_root
    w.root['/StructTreeRoot'] = st_root
    w.root['/MarkInfo'] = generic.DictionaryObject(
        {pdf_name('/Marked'): generic.BooleanObject(True)}
    )
    page['/StructParents'] = generic.NumberObject(0)
    buf = BytesIO()
    w.write(buf)
    return buf


def _sign_both(buf: BytesIO) -> PdfFileReader:
    for field_name in ('SigA', 'SigB'):
        buf.seek(0)
        w = IncrementalPdfFileWriter(buf)
        out = BytesIO()
        signers.sign_pdf(
            w,
            signers.PdfSignatureMetadata(field_name=field_name),
            signer=FROM_CA,
            output=out,
        )
        buf = out
    return PdfFileReader(BytesIO(buf.getvalue()))


@freeze_time('2020-11-01')
@pytest.mark.parametrize(
    'variant', ['direct', 'array', 'array-second', 'indirect', 'indirect-array']
)
def test_tagged_form_field_object_references(variant):
    r = _sign_both(_tagged_pdf(variant))
    first, second = r.embedded_signatures
    status = validate_pdf_signature(first, simple_v_context())
    assert status.intact and status.valid
    assert isinstance(first.diff_result, DiffResult), first.diff_result
    assert status.modification_level == ModificationLevel.FORM_FILLING
    assert first.diff_result.changed_form_fields == {'SigB'}

    status = validate_pdf_signature(second, simple_v_context())
    assert status.intact and status.valid
    assert status.modification_level == ModificationLevel.NONE


@freeze_time('2020-11-01')
@pytest.mark.parametrize('variant', ['nested-array', 'other-key'])
def test_tagged_form_field_unrelated_references(variant):
    r = _sign_both(_tagged_pdf(variant))
    first = r.embedded_signatures[0]
    status = validate_pdf_signature(first, simple_v_context())
    assert status.intact and status.valid
    assert isinstance(first.diff_result, SuspiciousModification)
    assert status.modification_level == ModificationLevel.OTHER


# Usage tracking of overridden objects


def _signed_document(populate, n_pages: int = 2, **sig_kwargs) -> BytesIO:
    w = PdfFileWriter()
    pages = [w.insert_page(simple_page(w, f'Page {i}')) for i in range(n_pages)]
    populate(w, pages)
    fields.append_signature_field(
        w, fields.SigFieldSpec('Sig1', box=(0, 0, 10, 10))
    )
    out = BytesIO()
    w.write(out)
    return signers.sign_pdf(
        IncrementalPdfFileWriter(out),
        signers.PdfSignatureMetadata(field_name='Sig1', **sig_kwargs),
        signer=FROM_CA,
    )


def _review_update(policy: StandardDiffPolicy, data: BytesIO, update):
    signed_revision = PdfFileReader(data).embedded_signatures[0].signed_revision
    w = IncrementalPdfFileWriter(data)
    update(w)
    out = BytesIO()
    w.write(out)
    r = PdfFileReader(out)
    return policy.apply(
        old=r.get_historical_resolver(signed_revision),
        new=r.get_historical_resolver(r.xrefs.total_revisions - 1),
    )


class _ApprovalsRule(QualifiedWhitelistRule):
    def __init__(self, make_updates):
        self.make_updates = make_updates

    def apply_qualified(self, old, new):
        for update in self.make_updates(old):
            yield ModificationLevel.LTA_UPDATES, update


def _approvals_policy(make_updates) -> StandardDiffPolicy:
    return StandardDiffPolicy(
        global_rules=[
            _ApprovalsRule(make_updates),
            DocInfoRule().as_qualified(ModificationLevel.LTA_UPDATES),
        ],
        form_rule=None,
    )


def _bump_value(w, ref):
    obj = Reference(ref.idnum, ref.generation, w).get_object()
    obj['/Value'] = generic.NumberObject(2)
    w.update_container(obj)


def _shared_object_document():
    # /Root/Foo and /Root/Bar both lead to the same container,
    # which points to the object that is overridden later
    refs = {}

    def populate(w, pages):
        refs['target'] = w.add_object(
            generic.DictionaryObject(
                {pdf_name('/Value'): generic.NumberObject(1)}
            )
        )
        refs['container'] = w.add_object(
            generic.DictionaryObject({pdf_name('/X'): refs['target']})
        )
        w.root['/Foo'] = refs['container']
        w.root['/Bar'] = refs['container']

    data = _signed_document(populate)
    return data, refs['target'].reference, refs['container'].reference


def _path_approval(old, ref, *paths):
    return [
        ReferenceUpdate(ref, Context.from_absolute(old, RawPdfPath(*path)))
        for path in paths
    ]


@freeze_time('2020-11-01')
def test_path_approval_needs_every_path():
    data, target, _ = _shared_object_document()
    foo_path = ('/Root', '/Foo', '/X')
    bar_path = ('/Root', '/Bar', '/X')

    def review(*paths):
        policy = _approvals_policy(
            lambda old: _path_approval(old, target, *paths)
        )
        return _review_update(
            policy, BytesIO(data.getvalue()), lambda w: _bump_value(w, target)
        )

    with pytest.raises(SuspiciousModification, match='.Root.Foo.X'):
        review(foo_path)
    assert review(foo_path, bar_path).modification_level == (
        ModificationLevel.LTA_UPDATES
    )
    # approving a path twice doesn't count double
    with pytest.raises(SuspiciousModification):
        review(foo_path, foo_path)


@freeze_time('2020-11-01')
def test_relative_approval_ignores_container_usages():
    data, target, container = _shared_object_document()

    def make_updates(old):
        context = RelativeContext(container, RawPdfPath('/X'))
        return [ReferenceUpdate(target, context)]

    result = _review_update(
        _approvals_policy(make_updates), data, lambda w: _bump_value(w, target)
    )
    assert result.modification_level == ModificationLevel.LTA_UPDATES


@freeze_time('2020-11-01')
def test_relative_approval_of_unrelated_context_is_ignored():
    data, target, container = _shared_object_document()

    def make_updates(old):
        context = RelativeContext(container, RawPdfPath('/Y'))
        return [ReferenceUpdate(target, context)]

    with pytest.raises(SuspiciousModification, match='.Root.Foo.X'):
        _review_update(
            _approvals_policy(make_updates),
            data,
            lambda w: _bump_value(w, target),
        )


@pytest.mark.parametrize(
    'bogus_path',
    [
        # does not exist
        ('/Root', '/Nope', '/Kids', 0),
        # leads to the page, but not via the page tree's canonical entry
        ('/Root', '/Pages', '/Kids', 0, '/Parent', '/Kids', 1),
    ],
)
@freeze_time('2020-11-01')
def test_path_approval_invalid_path_ignored(bogus_path):
    first_page = []

    def populate(w, pages):
        first_page.append(pages[1])
        w.root['/Foo'] = pages[1]

    data = _signed_document(populate)
    page = first_page[0].reference
    canonical_path = ('/Root', '/Pages', '/Kids', 1)
    foo_path = ('/Root', '/Foo')

    def review(*paths):
        policy = _approvals_policy(
            lambda old: _path_approval(old, page, *paths)
        )
        return _review_update(
            policy,
            BytesIO(data.getvalue()),
            lambda w: _bump_value(w, page),
        )

    with pytest.raises(SuspiciousModification, match='.Root.Foo'):
        review(canonical_path, bogus_path)
    assert review(canonical_path, foo_path).modification_level == (
        ModificationLevel.LTA_UPDATES
    )


@freeze_time('2020-11-01')
def test_blanket_and_unrelated_approvals():
    data, target, _ = _shared_object_document()

    def make_updates(old):
        # an approval for a ref that isn't tracked is passed through
        return [ReferenceUpdate(target)]

    result = _review_update(
        _approvals_policy(make_updates), data, lambda w: _bump_value(w, target)
    )
    assert result.modification_level == ModificationLevel.LTA_UPDATES


def _chain_document(k: int, variant: str) -> tuple[BytesIO, Reference]:
    # a chain of dictionaries that each refer to the next one under two keys,
    # so there are 2**k paths to the tail
    w = PdfFileWriter()
    w.insert_page(simple_page(w, 'Page'))
    fields.append_signature_field(
        w, fields.SigFieldSpec('Sig1', box=(0, 0, 10, 10))
    )
    if variant == 'acroform':
        tail = w.root.raw_get('/AcroForm')
        if not isinstance(tail, generic.IndirectObject):
            tail = w.add_object(w.root['/AcroForm'])
            w.root['/AcroForm'] = tail
    else:
        tail = w.add_object(
            generic.DictionaryObject(
                {pdf_name('/Leaf'): generic.NumberObject(0)}
            )
        )
    current = tail
    for _ in range(k):
        current = w.add_object(
            generic.DictionaryObject(
                {pdf_name('/A'): current, pdf_name('/B'): current}
            )
        )
    w.root['/Chain'] = current
    w.update_root()
    out = BytesIO()
    w.write(out)

    out = signers.sign_pdf(
        IncrementalPdfFileWriter(out),
        signers.PdfSignatureMetadata(field_name='Sig1'),
        signer=FROM_CA,
    )
    if variant == 'override':
        # rewrite the tail without changing it
        w = IncrementalPdfFileWriter(out)
        w.mark_update(tail)
        out = BytesIO()
        w.write(out)
    else:
        out = signers.sign_pdf(
            IncrementalPdfFileWriter(out),
            signers.PdfSignatureMetadata(field_name='Sig2'),
            signer=FROM_CA,
        )
    return out, tail.reference


def _first_signature_diff_result(data: BytesIO):
    sig = PdfFileReader(data).embedded_signatures[0]
    sig.compute_integrity_info(DEFAULT_DIFF_POLICY)
    return sig.diff_result


@freeze_time('2020-11-01')
def test_chain_dead_end_then_signature():
    out, _ = _chain_document(200, 'dead')
    result = _first_signature_diff_result(out)
    assert result.modification_level == ModificationLevel.FORM_FILLING


@freeze_time('2020-11-01')
def test_chain_identical_tail_rewrite():
    out, _ = _chain_document(200, 'override')
    result = _first_signature_diff_result(out)
    assert result.modification_level == ModificationLevel.LTA_UPDATES


@freeze_time('2020-11-01')
def test_chain_into_acroform_honest_second_signature():
    out, _ = _chain_document(200, 'acroform')
    result = _first_signature_diff_result(out)
    assert isinstance(result, SuspiciousModification)
    message = str(result)
    assert '.Root.Chain' in message
    assert len(message) < 20_000


def _report_for(make_updates, data, *targets) -> list[str]:
    def update(w):
        for target in targets:
            _bump_value(w, target)

    with pytest.raises(SuspiciousModification) as exc_info:
        _review_update(
            _approvals_policy(make_updates), BytesIO(data.getvalue()), update
        )
    _, report = str(exc_info.value).split('justification:\n')
    return report.splitlines()


@freeze_time('2020-11-01')
def test_report_flags_approved_usages():
    refs = {}

    def populate(w, pages):
        refs['target'] = target = w.add_object(
            generic.DictionaryObject(
                {pdf_name('/Value'): generic.NumberObject(1)}
            )
        )
        w.root['/Foo'] = target
        w.root['/Bar'] = generic.ArrayObject([target])
        refs['root'] = w.root_ref

    data = _signed_document(populate)
    target = refs['target'].reference
    root = f"{refs['root'].idnum} 0 R"
    title = (
        f'- Object {target.idnum} 0 R was overridden, but not all of its '
        'usages were approved:'
    )
    assert _report_for(
        lambda old: _path_approval(old, target, ('/Root', '/Bar', 0)),
        data,
        target,
    ) == [
        title,
        f'    NOT APPROVED  .Root.Foo (in {root})',
        f'    approved      .Root.Bar[0] (in {root})',
    ]


@freeze_time('2020-11-01')
def test_report_points_out_unapproved_use_of_container():
    data, target, container = _shared_object_document()
    lines = _report_for(
        lambda old: _path_approval(old, target, ('/Root', '/Foo', '/X')),
        data,
        target,
    )
    cont = f'{container.idnum} 0 R'
    assert lines[0].startswith(f'- Object {target.idnum} 0 R was overridden')
    assert lines[1] == f'    its container {cont} is used in several places:'
    assert lines[2].startswith(
        f'    NOT APPROVED  .Root.Bar.X ({cont} referenced from '
    )
    assert lines[3].startswith(
        f'    approved      .Root.Foo.X ({cont} referenced from '
    )
    assert len(lines) == 4


@freeze_time('2020-11-01')
def test_report_limits_approved_and_unapproved_usages_separately():
    refs = []

    def populate(w, pages):
        target = w.add_object(
            generic.DictionaryObject(
                {pdf_name('/Value'): generic.NumberObject(1)}
            )
        )
        refs.append(target.reference)
        w.root['/Foo'] = generic.ArrayObject([target] * 10)

    data = _signed_document(populate)
    (target,) = refs
    lines = _report_for(
        lambda old: _path_approval(
            old, target, *(('/Root', '/Foo', ix) for ix in range(5))
        ),
        data,
        target,
    )
    assert len(lines) - 1 == 2 * (MAX_REPORTED_USAGES + 1)
    assert lines[MAX_REPORTED_USAGES + 1] == '    NOT APPROVED  and 2 more'
    assert lines[-1] == '    approved      and 2 more'


@freeze_time('2020-11-01')
def test_relative_approval_overrides_path_approval():
    # approving the reference regardless of context takes precedence, no matter
    # in which order the approvals come in
    data, target, container = _shared_object_document()

    def make_updates(old):
        path_approval = _path_approval(old, target, ('/Root', '/Foo', '/X'))
        relative_approval = ReferenceUpdate(
            target, RelativeContext(container, RawPdfPath('/X'))
        )
        return [
            *path_approval,
            relative_approval,
            relative_approval,
            *path_approval,
        ]

    result = _review_update(
        _approvals_policy(make_updates), data, lambda w: _bump_value(w, target)
    )
    assert result.modification_level == ModificationLevel.LTA_UPDATES


@freeze_time('2020-11-01')
def test_relative_approval_anchored_at_trailer():
    refs = []

    def populate(w, pages):
        refs.append(w.add_object(generic.DictionaryObject()).reference)
        w.set_custom_trailer_entry(
            pdf_name('/Extra'), generic.IndirectObject(refs[0].idnum, 0, w)
        )

    data = _signed_document(populate)
    (target,) = refs

    def make_updates(old):
        context = Context.relative_to(old.trailer_view, '/Extra')
        return [ReferenceUpdate(target, context)]

    result = _review_update(
        _approvals_policy(make_updates), data, lambda w: _bump_value(w, target)
    )
    assert result.modification_level == ModificationLevel.LTA_UPDATES


@freeze_time('2020-11-01')
def test_path_approvals_can_be_combined():
    refs = {}

    def populate(w, pages):
        refs['target'] = target = w.add_object(
            generic.DictionaryObject(
                {pdf_name('/Value'): generic.NumberObject(1)}
            )
        )
        inner = w.add_object(generic.DictionaryObject({pdf_name('/X'): target}))
        outer = w.add_object(
            generic.DictionaryObject(
                {pdf_name('/A'): inner, pdf_name('/B'): inner}
            )
        )
        w.root['/Foo'] = w.root['/Bar'] = outer

    data = _signed_document(populate)
    target = refs['target'].reference

    # Every reference is on one of these paths, so there's no need to list
    # .Root.Foo.B.X and .Root.Bar.A.X as well.
    result = _review_update(
        _approvals_policy(
            lambda old: _path_approval(
                old,
                target,
                ('/Root', '/Foo', '/A', '/X'),
                ('/Root', '/Bar', '/B', '/X'),
            )
        ),
        data,
        lambda w: _bump_value(w, target),
    )
    assert result.modification_level == ModificationLevel.LTA_UPDATES


@freeze_time('2020-11-01')
def test_path_approval_with_reference_cycle():
    # the container and the target's dependents refer to each other
    refs = {}

    def populate(w, pages):
        ring = [w.add_object(generic.DictionaryObject()) for _ in range(3)]
        for ix, elem in enumerate(ring):
            elem.get_object()['/Next'] = ring[(ix + 1) % 3]
        target = w.add_object(
            generic.DictionaryObject(
                {pdf_name('/Value'): generic.NumberObject(1)}
            )
        )
        ring[0].get_object()['/X'] = target
        w.root['/Ring'] = ring[0]
        refs['target'] = target.reference

    data = _signed_document(populate)
    target = refs['target']
    lines = _report_for(
        lambda old: _path_approval(old, target, ('/Root', '/Ring', '/X')),
        data,
        target,
    )
    assert '.Root.Ring.Next.Next.Next.X' in lines[2]
    assert 'NOT APPROVED' in lines[2]


def _signed_with_shared_field_array(share: bool) -> tuple[BytesIO, Reference]:
    w = PdfFileWriter()
    w.insert_page(simple_page(w, 'Page'))
    # both a text field and a file specification
    field = w.add_object(
        generic.DictionaryObject(
            {
                pdf_name('/T'): generic.pdf_string('Text'),
                pdf_name('/FT'): pdf_name('/Tx'),
                pdf_name('/F'): generic.pdf_string('invoice.pdf'),
            }
        )
    )
    field_array = w.add_object(generic.ArrayObject([field]))
    w.root['/AcroForm'] = w.add_object(
        generic.DictionaryObject({pdf_name('/Fields'): field_array})
    )
    if share:
        w.root['/AF'] = field_array
    out = BytesIO()
    w.write(out)
    out = signers.sign_pdf(
        IncrementalPdfFileWriter(out),
        signers.PdfSignatureMetadata(field_name='Sig1'),
        signer=FROM_CA,
    )
    return out, field.reference


@freeze_time('2020-11-01')
@pytest.mark.parametrize('share', [True, False])
def test_field_array_shared_with_other_structure(share):
    out, field = _signed_with_shared_field_array(share)
    w = IncrementalPdfFileWriter(out)
    ref = Reference(field.idnum, 0, w)
    ref.get_object()['/F'] = generic.pdf_string('other.pdf')
    w.mark_update(ref)
    out = BytesIO()
    w.write(out)
    result = _first_signature_diff_result(out)
    if share:
        assert isinstance(result, SuspiciousModification)
        message = str(result)
        assert 'NOT APPROVED  .Root.AF[0] ' in message
        assert 'approved      .Root.AcroForm.Fields[0] ' in message
    else:
        assert result.modification_level == ModificationLevel.FORM_FILLING


@freeze_time('2020-11-01')
def test_unexplained_message_bounded():
    n_objects, n_containers = 50, 8
    refs = []

    def populate(w, pages):
        for _ in range(n_objects):
            refs.append(
                w.add_object(
                    generic.DictionaryObject(
                        {pdf_name('/Value'): generic.NumberObject(1)}
                    )
                )
            )
        for ix in range(n_containers):
            w.root[f'/Container{ix}'] = generic.ArrayObject(refs)

    data = _signed_document(populate)

    def update(w):
        for ref in refs:
            _bump_value(w, ref)

    with pytest.raises(SuspiciousModification) as exc_info:
        _review_update(NO_CHANGES_DIFF_POLICY, data, update)
    message = str(exc_info.value)
    assert message.count(' was overridden') == MAX_REPORTED_OBJECTS
    assert (
        message.count('.Root.Container')
        == MAX_REPORTED_OBJECTS * MAX_REPORTED_USAGES
    )
    omitted = n_containers - MAX_REPORTED_USAGES
    assert (
        message.count(f'NOT APPROVED  and {omitted} more\n')
        == MAX_REPORTED_OBJECTS
    )
    # the 50 objects, and then some (the document info dictionary)
    assert re.search(r'- and 3\d more objects', message)
    assert len(message) < 20_000


def _in_place_ap_update_result(share=None, indirect_ap=False):
    w = IncrementalPdfFileWriter(BytesIO(SIMPLE_FORM))
    set_text_field(w, 'Some text')
    text_field = w.root['/AcroForm']['/Fields'][1].get_object()
    ap_ref = None
    if indirect_ap:
        ap_ref = text_field['/AP'] = w.add_object(text_field['/AP'])
    stream_ref = text_field['/AP'].raw_get('/N')
    if share is not None:
        share(w, stream_ref, ap_ref)
    out = BytesIO()
    w.write(out)
    out = signers.sign_pdf(
        IncrementalPdfFileWriter(out),
        signers.PdfSignatureMetadata(field_name='Sig1'),
        signer=FROM_CA,
    )

    # now rewrite the stream in-place
    w = IncrementalPdfFileWriter(out)
    stream_ref = Reference(stream_ref.idnum, 0, w)
    stream = stream_ref.get_object()
    stream._data = b'q 1 0 0 rg BT /Ti 12 Tf (Other) Tj ET Q'
    stream._encoded_data = None
    w.mark_update(stream_ref)
    tf = w.root['/AcroForm']['/Fields'][1].get_object()
    tf['/V'] = generic.pdf_string('Other')
    w.update_container(tf)
    out = BytesIO()
    w.write(out)
    sig = PdfFileReader(out).embedded_signatures[0]
    sig.compute_integrity_info(DEFAULT_DIFF_POLICY)
    return sig.diff_result


@freeze_time('2020-11-01')
def test_in_place_ap_update_rejected_when_stream_shared_with_page_content():
    def share_with_page(w, stream_ref, ap_ref):
        page = w.root['/Pages']['/Kids'][0].get_object()
        page['/Resources']['/XObject'] = generic.DictionaryObject(
            {pdf_name('/Shared'): stream_ref}
        )
        w.update_container(page)

    result = _in_place_ap_update_result()
    assert result.modification_level == ModificationLevel.FORM_FILLING
    result = _in_place_ap_update_result(share_with_page)
    assert isinstance(result, SuspiciousModification)


@freeze_time('2020-11-01')
def test_in_place_ap_update_rejected_when_ap_dictionary_is_shared():
    def share_ap(w, stream_ref, ap_ref):
        for ix in range(7):
            w.root[f'/Shared{ix}'] = ap_ref
        w.update_root()

    result = _in_place_ap_update_result(indirect_ap=True)
    assert result.modification_level == ModificationLevel.FORM_FILLING
    result = _in_place_ap_update_result(share_ap, indirect_ap=True)
    assert isinstance(result, SuspiciousModification)
    message = str(result)
    assert 'used in multiple contexts' in message
    # the annotation itself and seven others
    assert message.count('.AP') + message.count('.Root.Shared') == 3
    assert 'and 5 more' in message


@freeze_time('2020-11-01')
def test_shared_nested_resources_signed_twice():
    out = BytesIO(SHARED_NESTED_RESOURCES)
    for field_name in ('Sig1', 'Sig2'):
        out = signers.sign_pdf(
            IncrementalPdfFileWriter(out),
            signers.PdfSignatureMetadata(field_name=field_name),
            signer=FROM_CA,
        )
    r = PdfFileReader(out)
    sig = r.embedded_signatures[0]
    status = val_trusted(sig, extd=True)
    assert status.modification_level == ModificationLevel.FORM_FILLING


@freeze_time('2020-11-01')
def test_shared_nested_resources_override_behind_shared_resources():
    out = signers.sign_pdf(
        IncrementalPdfFileWriter(BytesIO(SHARED_NESTED_RESOURCES)),
        signers.PdfSignatureMetadata(field_name='Sig1'),
        signer=FROM_CA,
    )
    w = IncrementalPdfFileWriter(out)
    # the forms behind the inner resource dictionary can be reached through
    # a quadratic number of paths
    w.mark_update(Reference(3, 0, w))
    out = BytesIO()
    w.write(out)
    result = _first_signature_diff_result(out)
    assert result.modification_level == ModificationLevel.LTA_UPDATES


@freeze_time('2020-11-01')
def _generated_documents():
    for variant, k in product(('dead', 'override', 'acroform'), (3, 10)):
        yield f'chain-{variant}-{k}', _chain_document(k, variant)[0]

    out = BytesIO(SHARED_NESTED_RESOURCES)
    for field_name in ('Sig1', 'Sig2'):
        out = signers.sign_pdf(
            IncrementalPdfFileWriter(out),
            signers.PdfSignatureMetadata(field_name=field_name),
            signer=FROM_CA,
        )
    yield 'shared-nested-resources-signed-twice', out

    data, target, _ = _shared_object_document()
    w = IncrementalPdfFileWriter(data)
    _bump_value(w, target)
    out = BytesIO()
    w.write(out)
    yield 'shared-object-overridden', out


GENERATED_DOCUMENTS = dict(_generated_documents())


GOLDEN_ERRORS = (PdfError, AssertionError, KeyError, TypeError, RecursionError)


@functools.cache
def _golden_corpus() -> dict[str, bytes]:
    corpus = {
        str(path.relative_to(PDF_DATA_DIR)): path.read_bytes()
        for path in sorted(Path(PDF_DATA_DIR).glob('**/*.pdf'))
    }
    for name, data in sorted(GENERATED_DOCUMENTS.items()):
        corpus[f'generated:{name}'] = data.getvalue()
    return corpus


def _open_golden_document(data: bytes):
    try:
        return PdfFileReader(BytesIO(data), strict=False)
    except PdfError:
        pytest.skip('unreadable')


# These are malformed in ways that cause them to be rejected before the rules
# get to run, so the coverage check is turned off to get to the actual analysis.
GOLDEN_WITH_UNCOVERED_DATA = {
    'minimal-annotless.pdf',
    'minimal-broken-xref-size.pdf',
    'minimal-signed-twice-both-created.pdf',
    'minimal-signed-twice-second-created.pdf',
    'minimal-two-fields-signed-twice.pdf',
}


def _golden_policy(name: str) -> StandardDiffPolicy:
    if name not in GOLDEN_WITH_UNCOVERED_DATA:
        return DEFAULT_DIFF_POLICY
    return StandardDiffPolicy(
        DEFAULT_DIFF_POLICY.global_rules,
        DEFAULT_DIFF_POLICY.form_rule,
        reject_uncovered_data=False,
    )


def _outcome_of_review(policy, reader, base_revision: int) -> str:
    try:
        result = policy.review_file(reader, base_revision)
    except GOLDEN_ERRORS as e:
        return type(e).__name__
    if isinstance(result, SuspiciousModification):
        return type(result).__name__
    return result.modification_level.name


@pytest.mark.parametrize('name', sorted(GOLDEN_OUTCOMES))
def test_diff_outcomes_golden(name):
    data = _golden_corpus()[name]
    reader = _open_golden_document(data)
    policy = _golden_policy(name)
    outcomes = {
        base: _outcome_of_review(policy, reader, base)
        for base in range(reader.xrefs.total_revisions - 1)
    }
    assert outcomes == GOLDEN_OUTCOMES[name]


def _pdf_with_text_field_ap():
    w = PdfFileWriter()
    w.insert_page(simple_page(w, 'Hello'))
    ap = generic.StreamObject(
        {
            pdf_name('/Type'): pdf_name('/XObject'),
            pdf_name('/Subtype'): pdf_name('/Form'),
            pdf_name('/BBox'): generic.ArrayObject(
                map(generic.NumberObject, (0, 0, 200, 20))
            ),
        },
        stream_data=b'/Tx BMC BT /Helv 9 Tf 2 6 Td (100 EUR) Tj ET EMC',
    )
    page_ref = w.root['/Pages']['/Kids'][0]
    ap_ref = w.add_object(ap)
    text_field = generic.DictionaryObject(
        {
            pdf_name('/FT'): pdf_name('/Tx'),
            pdf_name('/T'): generic.TextStringObject('Name'),
            pdf_name('/V'): generic.TextStringObject('100 EUR'),
            pdf_name('/Type'): pdf_name('/Annot'),
            pdf_name('/Subtype'): pdf_name('/Widget'),
            pdf_name('/F'): generic.NumberObject(4),
            pdf_name('/Rect'): generic.ArrayObject(
                map(generic.NumberObject, (20, 200, 220, 220))
            ),
            pdf_name('/DA'): generic.TextStringObject('/Helv 9 Tf 0 g'),
            pdf_name('/P'): page_ref,
            pdf_name('/AP'): generic.DictionaryObject({pdf_name('/N'): ap_ref}),
        }
    )
    text_ref = w.add_object(text_field)
    w.root['/AcroForm'] = generic.DictionaryObject(
        {pdf_name('/Fields'): generic.ArrayObject([text_ref])}
    )
    page_ref.get_object()['/Annots'] = generic.ArrayObject([text_ref])
    buf = BytesIO()
    w.write(buf)
    return buf, ap_ref.reference


@pytest.mark.parametrize('lock_field', [True, False])
def test_dss_update_after_field_with_unchanged_ap_stream(lock_field):
    from pyhanko.sign.validation.dss import DocumentSecurityStore

    buf, _ = _pdf_with_text_field_ap()
    iw = IncrementalPdfFileWriter(buf)
    field_mdp_spec = (
        fields.FieldMDPSpec(fields.FieldMDPAction.INCLUDE, fields=['Name'])
        if lock_field
        else None
    )
    fields.append_signature_field(
        iw,
        fields.SigFieldSpec(
            'Sig1',
            box=(20, 100, 220, 160),
            on_page=0,
            field_mdp_spec=field_mdp_spec,
        ),
    )
    signed = signers.sign_pdf(
        iw, signers.PdfSignatureMetadata(field_name='Sig1'), signer=FROM_CA
    )

    # Revision 2: DSS-only update (the text field and its /AP /N stream are untouched)
    iw = IncrementalPdfFileWriter(signed)
    sig_contents = PdfFileReader(signed).embedded_signatures[0].pkcs7_content
    DocumentSecurityStore.supply_dss_in_writer(
        iw, sig_contents, certs=[FROM_CA.signing_cert]
    )
    out = BytesIO()
    iw.write(out)

    r = PdfFileReader(out)
    result = DEFAULT_DIFF_POLICY.review_file(
        r, base_revision=1, field_mdp_spec=field_mdp_spec
    )
    assert isinstance(result, DiffResult)
    assert result.modification_level == ModificationLevel.LTA_UPDATES
    assert result.changed_form_fields == set()


def test_unchanged_ap_stream_not_flagged_in_earlier_revision():
    from pyhanko.sign.validation.dss import DocumentSecurityStore

    buf, ap_ref = _pdf_with_text_field_ap()
    iw = IncrementalPdfFileWriter(buf)
    field_mdp_spec = fields.FieldMDPSpec(
        fields.FieldMDPAction.INCLUDE, fields=['Name']
    )
    fields.append_signature_field(
        iw,
        fields.SigFieldSpec(
            'Sig1',
            box=(20, 100, 220, 160),
            on_page=0,
            field_mdp_spec=field_mdp_spec,
        ),
    )
    signed = signers.sign_pdf(
        iw, signers.PdfSignatureMetadata(field_name='Sig1'), signer=FROM_CA
    )

    # Revision 2: DSS-only update
    iw = IncrementalPdfFileWriter(signed)
    sig_contents = PdfFileReader(signed).embedded_signatures[0].pkcs7_content
    DocumentSecurityStore.supply_dss_in_writer(
        iw, sig_contents, certs=[FROM_CA.signing_cert]
    )
    after_dss = BytesIO()
    iw.write(after_dss)

    # Revision 3: overwrite the field's /AP /N stream in place
    iw = IncrementalPdfFileWriter(after_dss)
    ap_obj = iw.prev.get_object(ap_ref)
    ap_obj._data = b'/Tx BMC BT /Helv 9 Tf 2 6 Td (999 EUR) Tj ET EMC'
    ap_obj._encoded_data = None
    iw.update_container(ap_obj)
    final = BytesIO()
    iw.write(final)

    r = PdfFileReader(final)
    # Revision 1 -> 2 did not touch the /AP /N stream even though revision 3 did
    rev2_result = DEFAULT_DIFF_POLICY.apply(
        old=r.get_historical_resolver(1),
        new=r.get_historical_resolver(2),
        field_mdp_spec=field_mdp_spec,
    )
    assert rev2_result.modification_level == ModificationLevel.LTA_UPDATES
    assert rev2_result.changed_form_fields == set()

    # Revision 1 -> 3 did overwrite the locked field's /AP /N stream
    with pytest.raises(
        SuspiciousModification, match='form field Name is locked'
    ):
        DEFAULT_DIFF_POLICY.apply(
            old=r.get_historical_resolver(1),
            new=r.get_historical_resolver(3),
            field_mdp_spec=field_mdp_spec,
        )

    # Without the lock, revision 1 -> 3 is allowed at FORM_FILLING and reports Name
    rev3_unlocked = DEFAULT_DIFF_POLICY.apply(
        old=r.get_historical_resolver(1),
        new=r.get_historical_resolver(3),
    )
    assert rev3_unlocked.modification_level == ModificationLevel.FORM_FILLING
    assert rev3_unlocked.changed_form_fields == {'Name'}
