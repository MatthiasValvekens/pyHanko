import re
from io import BytesIO

import pytest
from pyhanko.pdf_utils import generic, text
from pyhanko.pdf_utils.font.opentype import (
    GlyphAccumulator,
    GlyphAccumulatorFactory,
)
from pyhanko.pdf_utils.form_tools import populate_static_text_field
from pyhanko.pdf_utils.generic import pdf_name
from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
from pyhanko.pdf_utils.layout import (
    AxisAlignment,
    BoxConstraints,
    SimpleBoxLayoutRule,
)
from pyhanko.pdf_utils.misc import FormFillingError
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko_testing_commons.test_data.samples import (
    EXPECTED_OUTPUT_DIR,
    MINIMAL,
    MINIMAL_XREF,
    SIMPLE_FORM,
    TEST_DIR,
)
from pyhanko_testing_commons.test_utils.layout_test_utils import (
    compare_output,
    with_layout_comparison,
)


@pytest.mark.parametrize(
    'with_border, natural_size', [[True, True], [False, False], [True, False]]
)
def test_simple_textbox_render(with_border, natural_size):
    tbs = text.TextBoxStyle(border_width=1 if with_border else 0)
    bc = None if natural_size else BoxConstraints(width=1600, height=900)

    textbox = text.TextBox(
        style=tbs, box=bc, writer=IncrementalPdfFileWriter(BytesIO(MINIMAL))
    )
    textbox.content = 'This is a textbox with some text.\nAnd multiple lines'
    xobj = textbox.as_form_xobject()
    x1, y1, x2, y2 = xobj['/BBox']
    assert '/F1' in textbox.resources.font
    assert x1 <= x2
    assert y1 <= y2

    if not natural_size:
        assert (x1, y1, x2, y2) == (0.0, 0.0, 1600.0, 900.0)


def test_simple_textbox_color():
    tbs = text.TextBoxStyle(border_width=0, text_color=(0.5, 0.5, 0.5))

    textbox = text.TextBox(
        style=tbs, writer=IncrementalPdfFileWriter(BytesIO(MINIMAL))
    )
    textbox.content = 'This is a textbox with some text.\nAnd multiple lines'
    command_stream = textbox.render()

    assert b'0.5 0.5 0.5 rg' in command_stream


NOTO_SERIF_JP = f'{TEST_DIR}/data/fonts/NotoSerifJP-Regular.otf'


def test_multiline_textbox_no_drift_with_nondefault_font_size():
    factory = GlyphAccumulatorFactory(NOTO_SERIF_JP)
    style = text.TextBoxStyle(font=factory, font_size=8)

    w = IncrementalPdfFileWriter(BytesIO(MINIMAL))
    tb = text.TextBox(style=style, writer=w)

    # GlyphAccumulator.font_size must match style.font_size after construction
    assert tb.font_engine.font_size == style.font_size

    tb.content = 'Line one\nLine two'
    content = tb.render()

    # Extract all "x y Td" values from the content stream
    td_pairs = [
        (float(m.group(1)), float(m.group(2)))
        for m in re.finditer(rb'(-?[\d.]+) (-?[\d.]+) Td', content)
    ]

    # The inner Td from shape() and the outer newline Td from put_string_line
    # must sum to zero in x for each line.
    x_running = 0.0
    for x, _ in td_pairs:
        x_running += x
    assert abs(x_running) < 1e-6, f"Drift! {x_running}"


def test_embed_subset():
    w = IncrementalPdfFileWriter(BytesIO(MINIMAL))
    with open(NOTO_SERIF_JP, 'rb') as ffile:
        ga = GlyphAccumulator(w, ffile, font_size=10)
    res = ga.shape('版')
    assert b'[<66eb>] TJ' in res.graphics_ops
    res = ga.shape('テスト')
    assert b'[<0637> 40 <062a0639>] TJ' in res.graphics_ops

    # check the 'ffi' ligature
    res = ga.shape('difficult')
    assert b'[<0045004ae9e200440056004d0055>] TJ' in res.graphics_ops

    w.write_in_place()
    font_ref = ga.as_resource()
    font = font_ref.get_object()
    df = font['/DescendantFonts'][0].get_object()
    font_file = df['/FontDescriptor']['/FontFile3']
    # assert no ToUnicode assignment for 'f'
    assert b'\n<0066>' not in font['/ToUnicode'].data
    # assert a ToUnicode assignment for the 'ffi' ligature
    assert b'\n<e9e2> <006600660069>' in font['/ToUnicode'].data
    assert len(font_file.data) < 4000


def test_actual_text_toggle():
    w = IncrementalPdfFileWriter(BytesIO(MINIMAL))
    with open(NOTO_SERIF_JP, 'rb') as ffile:
        ga = GlyphAccumulator(w, ffile, font_size=10)

    res = ga.shape('difficult')
    assert b'[<0045004ae9e200440056004d0055>] TJ' in res.graphics_ops
    assert b'ActualText' in res.graphics_ops

    res = ga.shape('difficult', with_actual_text=False)
    assert b'[<0045004ae9e200440056004d0055>] TJ' in res.graphics_ops
    assert b'ActualText' not in res.graphics_ops


def test_write_embedded_string():
    w = IncrementalPdfFileWriter(BytesIO(MINIMAL))
    with open(NOTO_SERIF_JP, 'rb') as ffile:
        ga = GlyphAccumulator(w, ffile, font_size=10)
    # shape the string, just to register the glyphs as used
    ga.shape('テスト')
    # ... but we're not going to use the result

    # hardcoded CIDs
    cid_hx = '0637062a0639'
    stream = generic.StreamObject(
        stream_data=f'BT /FEmb 18 Tf 0 100 Td <{cid_hx}> Tj ET'.encode('ascii')
    )
    stream_ref = w.add_object(stream)
    w.add_stream_to_page(
        0,
        stream_ref,
        resources=generic.DictionaryObject(
            {
                pdf_name('/Font'): generic.DictionaryObject(
                    {pdf_name('/FEmb'): ga.as_resource()}
                )
            }
        ),
    )
    out = BytesIO()
    w.write(out)
    out.seek(0)
    r = PdfFileReader(out)
    page_obj = r.root['/Pages']['/Kids'][0].get_object()
    conts = page_obj['/Contents']
    assert len(conts) == 2
    assert stream_ref.idnum in (c.idnum for c in conts)


def test_write_embedded_string_objstream():
    w = IncrementalPdfFileWriter(BytesIO(MINIMAL_XREF))
    obj_stream = w.prepare_object_stream()
    with open(NOTO_SERIF_JP, 'rb') as ffile:
        ga = GlyphAccumulator(w, ffile, font_size=10, obj_stream=obj_stream)
    # shape the string, just to register the glyphs as used
    ga.shape('テスト')
    # ... but we're not going to use the result

    # hardcoded CIDs
    cid_hx = '0637062a0639'
    font_ref = ga.as_resource()
    stream = generic.StreamObject(
        stream_data=f'BT /FEmb 18 Tf 0 100 Td <{cid_hx}> Tj ET'.encode('ascii')
    )
    stream_ref = w.add_object(stream)
    w.add_stream_to_page(
        0,
        stream_ref,
        resources=generic.DictionaryObject(
            {
                pdf_name('/Font'): generic.DictionaryObject(
                    {pdf_name('/FEmb'): font_ref}
                )
            }
        ),
    )
    out = BytesIO()
    w.write(out)
    out.seek(0)
    r = PdfFileReader(out)
    page_obj = r.root['/Pages']['/Kids'][0].get_object()
    conts = page_obj['/Contents']
    assert len(conts) == 2
    assert stream_ref.idnum in (c.idnum for c in conts)
    xref_sections = r.xrefs._xref_sections
    last = xref_sections[len(xref_sections) - 1]
    assert font_ref.idnum in last.xref_data.xrefs_in_objstm
    out.seek(0)

    # attempt to grab the font from the object stream
    font_ref.pdf = r
    font = font_ref.get_object()
    assert font['/Type'] == pdf_name('/Font')


def test_opentype_with_langsys():
    w = IncrementalPdfFileWriter(BytesIO(MINIMAL))
    with open(
        # subset rigged for exactly this test so we don't have to
        # ship the entire font file
        f"{TEST_DIR}/data/fonts/NotoSerifSubset.otf",
        'rb',
    ) as ffile:
        ga1 = GlyphAccumulator(
            w,
            ffile,
            font_size=10,
        )
        ga2 = GlyphAccumulator(
            w, ffile, font_size=10, ot_language_tag='ZHT ', ot_script_tag='hani'
        )
    shape_result1 = ga1.shape('骨')
    shape_result2 = ga2.shape('骨')
    assert b'<b04c>' in shape_result1.graphics_ops
    assert b'<b04e>' in shape_result2.graphics_ops


def test_opentype_langsys_tag_too_long():
    w = IncrementalPdfFileWriter(BytesIO(MINIMAL))
    with (
        open(
            f"{TEST_DIR}/data/fonts/NotoSerifSubset.otf",
            'rb',
        ) as ffile,
        pytest.raises(ValueError, match='4 bytes long'),
    ):
        GlyphAccumulator(
            w,
            ffile,
            font_size=10,
            ot_language_tag='ZHT a',
            ot_script_tag='hani',
        )


def test_opentype_langsys_tag_not_ascii():
    w = IncrementalPdfFileWriter(BytesIO(MINIMAL))
    with (
        open(
            f"{TEST_DIR}/data/fonts/NotoSerifSubset.otf",
            'rb',
        ) as ffile,
        pytest.raises(ValueError, match='encodable'),
    ):
        GlyphAccumulator(
            w,
            ffile,
            font_size=10,
            ot_language_tag='ZHTあ',
            ot_script_tag='hani',
        )


def test_opentype_invalid_writing_direction():
    w = IncrementalPdfFileWriter(BytesIO(MINIMAL))
    with (
        open(
            f"{TEST_DIR}/data/fonts/NotoSerifSubset.otf",
            'rb',
        ) as ffile,
        pytest.raises(ValueError, match='direction must be one of'),
    ):
        GlyphAccumulator(w, ffile, font_size=10, writing_direction='foobar')


@with_layout_comparison
def test_fill_form_field():
    w = IncrementalPdfFileWriter(BytesIO(SIMPLE_FORM))
    ga_factory = GlyphAccumulatorFactory(NOTO_SERIF_JP)
    style = text.TextBoxStyle(
        font=ga_factory,
        box_layout_rule=SimpleBoxLayoutRule(
            x_align=AxisAlignment.ALIGN_MIN,
            y_align=AxisAlignment.ALIGN_MID,
        ),
    )
    populate_static_text_field(w, "TextField1", style, content="文字")
    field = w.root['/AcroForm']['/Fields'][1]
    assert field['/FT'] == '/Tx'
    assert '/DA' not in field
    assert field['/Ff'] & 1
    compare_output(
        writer=w,
        expected_output_path=f'{EXPECTED_OUTPUT_DIR}/form-fill-result.pdf',
    )


def test_fill_form_field_error_on_nonexisting():
    w = IncrementalPdfFileWriter(BytesIO(SIMPLE_FORM))
    ga_factory = GlyphAccumulatorFactory(NOTO_SERIF_JP)
    style = text.TextBoxStyle(font=ga_factory)
    with pytest.raises(FormFillingError, match="No empty text field"):
        populate_static_text_field(w, "TextField2", style, content="文字")


def test_fill_form_field_error_on_filled_field():
    with open(f'{EXPECTED_OUTPUT_DIR}/form-fill-result.pdf', 'rb') as inf:
        content = inf.read()
    w = IncrementalPdfFileWriter(BytesIO(content))
    ga_factory = GlyphAccumulatorFactory(NOTO_SERIF_JP)
    style = text.TextBoxStyle(font=ga_factory)
    with pytest.raises(FormFillingError, match="No empty text field"):
        populate_static_text_field(w, "TextField1", style, content="文字")


def test_fill_form_field_error_on_nonexisting_acro_form():
    w = IncrementalPdfFileWriter(BytesIO(MINIMAL))
    ga_factory = GlyphAccumulatorFactory(NOTO_SERIF_JP)
    style = text.TextBoxStyle(font=ga_factory)
    with pytest.raises(FormFillingError, match="No AcroForm present"):
        populate_static_text_field(w, "TextField2", style, content="文字")
