from io import BytesIO

import pytest
from pyhanko.pdf_utils import generic
from pyhanko.pdf_utils.generic import pdf_name
from pyhanko.pdf_utils.incremental_writer import IncrementalPdfFileWriter
from pyhanko.pdf_utils.reader import PdfFileReader
from pyhanko.pdf_utils.usages import Usage
from pyhanko.pdf_utils.writer import PdfFileWriter
from pyhanko.sign.diff_analysis.usage_ledger import (
    MAX_REPORTED_PATH_LENGTH,
    _format_path,
)
from pyhanko_testing_commons.test_data.samples import (
    MINIMAL,
    MINIMAL_TWO_FIELDS_TAGGED,
    simple_page,
)


def _dict(**entries):
    return generic.DictionaryObject(
        {pdf_name('/' + k): v for k, v in entries.items()}
    )


def _usage_map(populate, n_pages=2, encrypt=False):
    w = PdfFileWriter()
    pages = [w.insert_page(simple_page(w, f'Page {i}')) for i in range(n_pages)]
    refs = populate(w, pages)
    if encrypt:
        w.encrypt(owner_pass='secret')
    out = BytesIO()
    w.write(out)
    r = PdfFileReader(out)
    # no need to authenticate, since this only concerns structure
    return r.get_historical_resolver(0).usage_map, refs


@pytest.mark.parametrize('encrypt', [True, False])
def test_usages_in_direct_objects(encrypt):
    def populate(w, pages):
        target = w.add_object(_dict())
        holder = w.add_object(
            _dict(Nested=_dict(Arr=generic.ArrayObject([target, target])))
        )
        w.root['/Foo'] = holder
        return target.reference, holder.reference

    usage_map, (target, holder) = _usage_map(populate, encrypt=encrypt)
    usages = [Usage(holder, ('/Nested', '/Arr', ix)) for ix in (0, 1)]
    assert list(usage_map.usages_of(target)) == usages
    assert usage_map.known_path(usages[1]) == (
        '/Root',
        '/Foo',
        '/Nested',
        '/Arr',
        1,
    )


def test_unreachable_and_self_reference():
    def populate(w, pages):
        orphan = w.add_object(_dict())
        looped = w.add_object(_dict())
        looped.get_object()['/Self'] = looped
        w.root['/Loop'] = looped
        return orphan.reference, looped.reference

    usage_map, (orphan, looped) = _usage_map(populate)
    assert not usage_map.usages_of(orphan)
    assert [u.label for u in usage_map.usages_of(looped)] == [('/Loop',)]


@pytest.mark.parametrize(
    'path,valid',
    [
        (('/Root', '/Foo', '/X'), True),
        ((), False),
        # stops in between two objects
        (('/Root', '/Foo'), False),
        (('/Root', '/Foo', '/Arr'), False),
        (('/Root', '/Foo', '/Y'), False),
        (('/Root', '/Foo', '/Arr', 5), False),
        (('/Root', '/Foo', '/Arr', '/X'), False),
        # goes through something that isn't a container
        (('/Root', '/Foo', '/Num', '/X'), False),
    ],
)
def test_usages_on_path(path, valid):
    def populate(w, pages):
        target = w.add_object(_dict())
        w.root['/Foo'] = holder = w.add_object(
            _dict(
                X=target,
                Arr=generic.ArrayObject([generic.NumberObject(1)]),
                Num=generic.NumberObject(1),
            )
        )
        return target.reference, holder.reference, w.root_ref

    usage_map, (target, holder, root) = _usage_map(populate)
    result = usage_map.usages_on_path(path, target)
    if valid:
        assert result == [
            Usage(None, ('/Root',)),
            Usage(root, ('/Foo',)),
            Usage(holder, ('/X',)),
        ]
    else:
        assert result is None


@pytest.mark.parametrize('shared_array', [True, False])
def test_annotation_paths(shared_array):
    def populate(w, pages):
        annot = w.add_object(_dict())
        annots = generic.ArrayObject([generic.NullObject(), annot])
        if shared_array:
            annots = w.add_object(annots)
        for page in pages:
            page.get_object()['/Annots'] = annots
        # not an annotation
        w.root['/Foo'] = generic.ArrayObject([annot])
        w.root['/Bar'] = w.add_object(generic.ArrayObject([annot]))
        return annot.reference

    usage_map, annot = _usage_map(populate)
    assert set(usage_map.annotation_paths(annot)) == {
        ('/Root', '/Pages', '/Kids', page, '/Annots', 1) for page in (0, 1)
    }


def test_annotation_paths_malformed_annots():
    def populate(w, pages):
        annot = w.add_object(_dict())
        pages[0].get_object()['/Annots'] = _dict(X=annot)
        return annot.reference

    usage_map, annot = _usage_map(populate)
    assert len(usage_map.usages_of(annot)) == 1
    assert not list(usage_map.annotation_paths(annot))


def test_annotation_paths_only_for_page_tree_nodes():
    def populate(w, pages):
        annot = w.add_object(_dict())
        fake_page = _dict(Annots=generic.ArrayObject([annot]))
        # pages don't have /Kids
        pages[0].get_object()['/Kids'] = generic.ArrayObject([fake_page])
        return annot.reference

    usage_map, annot = _usage_map(populate)
    assert len(usage_map.usages_of(annot)) == 1
    assert not list(usage_map.annotation_paths(annot))


def test_direct_page_tree_root():
    def populate(w, pages):
        w.root['/Pages'] = w.root['/Pages']
        annot = w.add_object(_dict())
        pages[1].get_object()['/Annots'] = generic.ArrayObject([annot])
        return annot.reference, pages[1].reference

    usage_map, (annot, page) = _usage_map(populate)
    assert list(usage_map.annotation_paths(annot)) == [
        ('/Root', '/Pages', '/Kids', 1, '/Annots', 0)
    ]
    assert usage_map.has_fixed_role(page)
    assert not usage_map.has_fixed_role(annot)


def test_annotation_on_direct_page():
    def populate(w, pages):
        annot = w.add_object(_dict())
        page = _dict(
            Type=pdf_name('/Page'), Annots=generic.ArrayObject([annot])
        )
        w.root['/Pages']['/Kids'].append(page)
        return annot.reference

    usage_map, annot = _usage_map(populate)
    assert list(usage_map.annotation_paths(annot)) == [
        ('/Root', '/Pages', '/Kids', 2, '/Annots', 0)
    ]


@pytest.mark.parametrize('indirect', [True, False])
def test_structure_tree(indirect):
    def populate(w, pages):
        def _add(obj):
            return w.add_object(obj) if indirect else obj

        single, in_array, loose = (w.add_object(_dict()) for _ in range(3))

        def _objr(obj):
            return _dict(Type=pdf_name('/OBJR'), Obj=obj)

        elements = [
            w.add_object(_dict(K=_add(_objr(single)))),
            w.add_object(_dict(K=generic.ArrayObject([_objr(in_array)]))),
            w.add_object(_dict(K=generic.NumberObject(0))),
            w.add_object(_dict(Foo=_objr(loose))),
            w.add_object(_dict(K=_dict(Obj=generic.NumberObject(1)))),
        ]
        tree_root = _add(_dict(K=generic.ArrayObject(elements)))
        w.root['/StructTreeRoot'] = tree_root
        for element in elements:
            element.get_object()['/P'] = elements[0]
        return (
            single.reference,
            in_array.reference,
            loose.reference,
            [e.reference for e in elements],
        )

    usage_map, (single, in_array, loose, elements) = _usage_map(populate)
    assert usage_map.struct_tree_object_path(single) == (
        '/Root',
        '/StructTreeRoot',
        '/K',
        0,
        '/K',
        '/Obj',
    )
    assert usage_map.struct_tree_object_path(in_array) == (
        '/Root',
        '/StructTreeRoot',
        '/K',
        1,
        '/K',
        0,
        '/Obj',
    )
    assert usage_map.struct_tree_object_path(loose) is None
    # parent pointers don't count
    assert len(usage_map.usages_of(elements[0])) == 1
    assert all(usage_map.has_fixed_role(elem) for elem in elements)


@pytest.mark.parametrize('in_array', [True, False])
def test_object_reference_directly_under_structure_tree_root(in_array):
    def populate(w, pages):
        obj = w.add_object(_dict())
        objr = _dict(Type=pdf_name('/OBJR'), Obj=obj)
        w.root['/StructTreeRoot'] = w.add_object(
            _dict(K=generic.ArrayObject([objr]) if in_array else objr)
        )
        return obj.reference

    usage_map, obj = _usage_map(populate)
    assert usage_map.struct_tree_object_path(obj) is None


def _set_form(w, *form_fields):
    w.root['/AcroForm'] = _dict(Fields=generic.ArrayObject(form_fields))


def _parent_labels(usage_map, ref):
    return [
        usage.label
        for usage in usage_map.usages_of(ref)
        if '/Parent' in usage.label or '/P' in usage.label
    ]


@pytest.mark.parametrize('listed', [True, False])
def test_parent_in_field_tree(listed):
    def populate(w, pages):
        widget = w.add_object(_dict())
        group = w.add_object(
            _dict(Kids=generic.ArrayObject([widget] if listed else []))
        )
        top = w.add_object(_dict(Kids=generic.ArrayObject([group])))
        widget.get_object()['/Parent'] = group
        group.get_object()['/Parent'] = top
        pages[0].get_object()['/Annots'] = generic.ArrayObject([widget])
        _set_form(w, top)
        return group.reference, top.reference

    usage_map, (group, top) = _usage_map(populate)
    assert len(usage_map.usages_of(group)) == 1
    assert len(usage_map.usages_of(top)) == 1


def test_parent_outside_trees():
    def populate(w, pages):
        inner = w.add_object(_dict())
        top = w.add_object(_dict(Foo=inner))
        middle = w.add_object(_dict(Parent=top))
        w.root['/Bar'] = w.add_object(_dict(Parent=middle))
        return inner.reference, top.reference, middle.reference

    usage_map, (inner, top, middle) = _usage_map(populate)
    assert _parent_labels(usage_map, top) == [('/Parent',)]
    assert _parent_labels(usage_map, middle) == [('/Parent',)]
    # only reachable through /Parent
    assert usage_map.usages_of(inner)


def test_struct_elem_with_parent_outside_tree():
    def populate(w, pages):
        parent = w.add_object(_dict())
        elem = w.add_object(_dict(P=parent))
        w.root['/StructTreeRoot'] = w.add_object(_dict(K=elem))
        return parent.reference

    usage_map, parent = _usage_map(populate)
    assert _parent_labels(usage_map, parent) == [('/P',)]


def test_undefined_parents_are_skipped():
    def populate(w, pages):
        undefined = generic.IndirectObject(1000, 0, w)
        w.root['/Foo'] = w.add_object(_dict(Parent=undefined))
        elem = w.add_object(_dict(P=undefined))
        w.root['/StructTreeRoot'] = w.add_object(_dict(K=elem))
        return undefined.reference

    usage_map, undefined = _usage_map(populate)
    assert not usage_map.usages_of(undefined)


def test_parent_of_popup():
    def populate(w, pages):
        annot = w.add_object(_dict())
        popup = w.add_object(_dict(Subtype=pdf_name('/Popup'), Parent=annot))
        pages[0].get_object()['/Annots'] = generic.ArrayObject([annot, popup])
        return annot.reference

    usage_map, annot = _usage_map(populate)
    assert len(usage_map.usages_of(annot)) == 1


@pytest.mark.parametrize(
    'parent_key, kids_key', [('P', 'K'), ('Parent', 'Kids')]
)
def test_embedded_parent(parent_key, kids_key):
    def populate(w, pages):
        kid, other = (w.add_object(_dict()) for _ in range(2))
        parent = _dict(Foo=other, **{kids_key: generic.ArrayObject([kid])})
        w.root['/Foo'] = w.add_object(_dict(**{parent_key: parent}))
        return kid.reference, other.reference

    usage_map, (kid, other) = _usage_map(populate)
    assert not usage_map.usages_of(kid)
    assert _parent_labels(usage_map, other) == [('/' + parent_key, '/Foo')]


@pytest.mark.parametrize('malformed', ['form', 'fields', 'field', 'circular'])
def test_malformed_form(malformed):
    def populate(w, pages):
        number = generic.NumberObject(1)
        field = w.add_object(_dict())
        field.get_object()['/Kids'] = generic.ArrayObject([field])
        if malformed == 'form':
            w.root['/AcroForm'] = number
        elif malformed == 'fields':
            w.root['/AcroForm'] = _dict(Fields=number)
        else:
            _set_form(w, number if malformed == 'field' else field)
        return field.reference

    usage_map, field = _usage_map(populate)
    assert len(usage_map.usages_of(field)) == (malformed == 'circular')


def test_usage_map_is_cached():
    r = PdfFileReader(BytesIO(MINIMAL_TWO_FIELDS_TAGGED))
    resolver = r.get_historical_resolver(0)
    assert resolver.usage_map is resolver.usage_map


def test_usages_are_specific_to_revision():
    w = IncrementalPdfFileWriter(BytesIO(MINIMAL))
    new = w.add_object(_dict())
    w.root['/Foo'] = new
    w.update_root()
    out = BytesIO()
    w.write(out)
    r = PdfFileReader(out)
    counts = [
        len(r.get_historical_resolver(rev).usage_map.usages_of(new.reference))
        for rev in (0, 1)
    ]
    assert counts == [0, 1]


def test_deeply_nested_and_shared_objects():
    depth = 3000

    def populate(w, pages):
        target = current = w.add_object(_dict())
        for _ in range(depth):
            current = w.add_object(_dict(A=current, B=current))
        w.root['/Chain'] = current
        return target.reference

    usage_map, target = _usage_map(populate)
    usages = usage_map.usages_of(target)
    assert [usage.label for usage in usages] == [('/A',), ('/B',)]
    path = usage_map.known_path(next(iter(usages)))
    assert len(path) == depth + 2
    text = _format_path(path)
    assert len(text) < 100
    assert text.startswith('.Root.Chain.A') and '...' in text


def test_format_path_with_long_names():
    text = _format_path(('/Root', '/' + 'z' * 1000))
    assert len(text) == MAX_REPORTED_PATH_LENGTH + 3
    assert text.endswith('zzz...')
