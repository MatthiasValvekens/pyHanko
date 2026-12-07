from io import BytesIO

import pytest
from fontTools import subset, ttLib
from fontTools.ttLib.tables._k_e_r_n import KernTable_format_0
from pyhanko.pdf_utils.font.opentype import (
    GlyphAccumulator,
    _predrop_layout_tables,
)
from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
from pyhanko_testing_commons.test_data.samples import MINIMAL, TEST_DIR

FONT_DIR = f'{TEST_DIR}/data/fonts'
NOTO_SANS = f'{FONT_DIR}/NotoSans-Regular.ttf'
NOTO_SANS_ARABIC = f'{FONT_DIR}/NotoSansArabic-Regular.ttf'
SOURCE_SERIF = f'{FONT_DIR}/SourceSerif4-Regular.otf'


def _add_kern_table(tt: ttLib.TTFont):
    kern = ttLib.newTable('kern')
    kern.version = 0
    subtable = KernTable_format_0()
    subtable.version = 0
    subtable.coverage = 1
    subtable.kernTable = {('A', 'V'): -50}
    kern.kernTables = [subtable]
    tt['kern'] = kern


def _subset_tables(font_file, *, predrop, with_kern=False, legacy_kern=False):
    tt = ttLib.TTFont(font_file, recalcTimestamp=False)
    if with_kern:
        _add_kern_table(tt)
    options = subset.Options(layout_closure=False)
    options.drop_tables += ['GPOS', 'GDEF', 'GSUB']
    options.retain_gids = True
    options.legacy_kern = legacy_kern
    if predrop:
        _predrop_layout_tables(tt, options)
    subsetter = subset.Subsetter(options=options)
    subsetter.populate(gids=list(range(0, 200, 3)))
    subsetter.subset(tt)
    # TTFont is not a dict: keys() also lists tables that were not loaded
    tags = [tag for tag in tt.keys() if tag != 'GlyphOrder']  # noqa: SIM118
    return {tag: tt.getTableData(tag) for tag in tags}


@pytest.mark.parametrize(
    'font_file', [NOTO_SANS, NOTO_SANS_ARABIC, SOURCE_SERIF]
)
def test_predrop_layout_tables_same_subset(font_file):
    expected = _subset_tables(font_file, predrop=False)
    assert not {'GPOS', 'GSUB', 'GDEF'} & expected.keys()
    assert _subset_tables(font_file, predrop=True) == expected


@pytest.mark.parametrize('legacy_kern', [True, False])
def test_predrop_layout_tables_kern(legacy_kern):
    expected = _subset_tables(
        NOTO_SANS, predrop=False, with_kern=True, legacy_kern=legacy_kern
    )
    assert ('kern' in expected) == legacy_kern
    actual = _subset_tables(
        NOTO_SANS, predrop=True, with_kern=True, legacy_kern=legacy_kern
    )
    assert actual == expected


def test_predrop_layout_tables_keeps_tables_not_dropped():
    tt = ttLib.TTFont(NOTO_SANS)
    options = subset.Options()
    _predrop_layout_tables(tt, options)
    assert {'GPOS', 'GSUB', 'GDEF'} <= set(tt.keys())


def test_layout_tables_not_decompiled_when_subsetting(monkeypatch):
    # Subsetting should not need to decode the layout tables, since
    # they are dropped from the embedded subset anyway.
    def _fail(*_args, **_kwargs):
        raise AssertionError("layout table was decompiled")

    for tag in ('GPOS', 'GSUB', 'GDEF'):
        monkeypatch.setattr(ttLib.getTableClass(tag), 'decompile', _fail)

    w = IncrementalPdfFileWriter(BytesIO(MINIMAL))
    with open(NOTO_SANS, 'rb') as ffile:
        ga = GlyphAccumulator(w, ffile, font_size=10)
        ga.shape('Some text to embed')
        ga.prepare_write()
    df = ga.as_resource().get_object()['/DescendantFonts'][0].get_object()
    font_file = df['/FontDescriptor']['/FontFile2'].data
    assert {'GPOS', 'GSUB', 'GDEF'}.isdisjoint(
        ttLib.TTFont(BytesIO(font_file)).keys()
    )
