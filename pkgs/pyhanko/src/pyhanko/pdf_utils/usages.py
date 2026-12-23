"""
Internal API: records where the objects in a revision are used.

Not part of the public API, and subject to change without notice.

The number of paths from the trailer to an object can be exponential in the size
of the document, so paths are never enumerated here. Instead, every object is
visited once, and only the references to it are recorded. There can't be more of
those than there are references in the file.
"""

from __future__ import annotations

from collections import deque
from collections.abc import Collection, Iterator
from dataclasses import dataclass
from typing import TYPE_CHECKING

from . import generic, misc

if TYPE_CHECKING:
    from .reader import HistoricalResolver

__all__ = ['Label', 'Usage', 'UsageMap']


Label = tuple[str | int, ...]
"""
Dictionary keys and array indices leading from one object to another.
"""


@dataclass(frozen=True)
class Usage:
    """
    The place where an indirect reference to an object occurs.
    """

    container: generic.Reference | None
    """
    The indirect object in which the reference occurs, or ``None`` if it occurs
    in the trailer.
    """

    label: Label
    """
    Position of the reference in the container.
    """


_ANNOTS = '/Annots'

_KIDS_OF_EMBEDDED_PARENT: set[Label] = {('/Parent', '/Kids'), ('/P', '/K')}


class _PageTree:
    def __init__(self, old: HistoricalResolver):
        self.nodes: set[generic.Reference] = set()
        # Pages can share an indirect /Annots array, so those are kept apart to
        # avoid having to store all combinations of pages and annotations.
        self._direct: dict[generic.Reference, list[Label]] = {}
        self._via_array: dict[generic.Reference, list[Label]] = {}

        root = old.root.raw_get('/Pages')
        if isinstance(root, generic.IndirectObject):
            self.nodes.add(root.reference)
        todo: list[tuple[generic.PdfObject, Label]] = [
            (root.get_object(), ('/Root', '/Pages'))
        ]
        while todo:
            node, path = todo.pop()
            assert isinstance(node, generic.DictionaryObject)
            for ix, kid in enumerate(node['/Kids']):
                kid_path = (*path, '/Kids', ix)
                if isinstance(kid, generic.IndirectObject):
                    if kid.reference in self.nodes:
                        raise misc.PdfReadError(
                            "Circular reference in page tree in mapping stage"
                        )
                    self.nodes.add(kid.reference)
                kid = kid.get_object()
                self._register_annotations(kid, kid_path)
                if kid.get('/Type', None) == '/Pages':
                    todo.append((kid, kid_path))

    def _register_annotations(self, page, page_path: Label):
        try:
            annots = page.raw_get(_ANNOTS)
        except KeyError:
            return
        if isinstance(annots, generic.IndirectObject):
            self._via_array.setdefault(annots.reference, []).append(page_path)
        elif isinstance(annots, generic.ArrayObject):
            for ix, annot in enumerate(annots):
                if isinstance(annot, generic.IndirectObject):
                    self._direct.setdefault(annot.reference, []).append(
                        (*page_path, _ANNOTS, ix)
                    )

    def annotation_paths(
        self, ref: generic.Reference, usages: Collection[Usage]
    ) -> Iterator[Label]:
        yield from self._direct.get(ref, ())
        for usage in usages:
            if usage.container is not None and len(usage.label) == 1:
                for page_path in self._via_array.get(usage.container, ()):
                    yield (*page_path, _ANNOTS, *usage.label)


class _StructTree:
    def __init__(self, old: HistoricalResolver):
        self.elements: set[generic.Reference] = set()
        self.root: generic.Reference | None = None
        self.object_paths: dict[
            generic.Reference, misc.ConsList[str | int]
        ] = {}
        try:
            root = old.root.raw_get('/StructTreeRoot')
        except KeyError:
            return
        if isinstance(root, generic.IndirectObject):
            self.root = root.reference
        empty: misc.ConsList[str | int] = misc.ConsList.empty()
        root_path = empty.cons('/Root').cons('/StructTreeRoot')
        todo = deque([(root.get_object(), root_path)])
        while todo:
            node, path = todo.popleft()
            try:
                children = node['/K']
            except KeyError:
                continue
            kids_path = path.cons('/K')
            if isinstance(children, generic.ArrayObject):
                numbered = [
                    (child, kids_path.cons(ix))
                    for ix, child in enumerate(children)
                ]
            else:
                # if there's only one child, /K need not be an array
                child = node.raw_get('/K')
                numbered = [(child, kids_path)]
            for child, child_path in numbered:
                if path is not root_path:
                    self._register_object(child.get_object(), child_path)
                if self._is_new_element(child):
                    todo.append((child.get_object(), child_path))

    def _register_object(self, content_item, path: misc.ConsList[str | int]):
        if isinstance(content_item, generic.DictionaryObject):
            obj = content_item.get('/Obj')
            if isinstance(obj, generic.IndirectObject):
                self.object_paths.setdefault(obj.reference, path.cons('/Obj'))

    def _is_new_element(self, child) -> bool:
        child_obj = child.get_object()
        # The /K entry can also refer to content items.
        # We don't care about those.
        # If the child doesn't have a /Type entry, /StructElem
        # is the default (says so in the spec)
        if (
            not isinstance(child_obj, generic.DictionaryObject)
            or child_obj.get('/Type', '/StructElem') != '/StructElem'
        ):
            return False
        if isinstance(child, generic.IndirectObject):
            if child.reference in self.elements:
                raise misc.PdfReadError(
                    "Circular reference in structure tree in mapping stage"
                )
            self.elements.add(child.reference)
        return True


def _form_field_nodes(old: HistoricalResolver) -> set[generic.Reference]:
    nodes: set[generic.Reference] = set()
    try:
        to_visit = [old.root['/AcroForm']['/Fields']]
    except (KeyError, TypeError):
        return nodes
    while to_visit:
        siblings = to_visit.pop()
        if not isinstance(siblings, generic.ArrayObject):
            continue
        for field in siblings:
            if isinstance(field, generic.IndirectObject):
                # circular references are for the rules to deal with
                if field.reference in nodes:
                    continue
                nodes.add(field.reference)
            field = field.get_object()
            if isinstance(field, generic.DictionaryObject) and (
                '/Kids' in field
            ):
                to_visit.append(field['/Kids'])
    return nodes


class UsageMap:
    """
    Records all references to the objects that can be reached from the trailer
    of a particular revision.

    ``/Parent`` entries are ignored if they refer to a node of the page tree or
    the form field tree, and so are ``/P`` entries that refer from one node of
    the structure tree to another. The way in which such a node is used is
    already clear from its position in the tree. This is also the case if the
    parent fails to list the child.

    Any other ``/Parent`` or ``/P`` entry is a usage like any other. The object
    that it refers to can affect the child through inherited values, and the
    tree doesn't account for that.

    References to parents that are not defined in the revision are not recorded.
    The difference analysis never allows those to be defined later.
    """

    def __init__(self, old: HistoricalResolver):
        self._old = old
        self._page_tree = _PageTree(old)
        self._struct_tree = _StructTree(old)
        self._inheritance_nodes = self._page_tree.nodes | _form_field_nodes(old)
        self._struct_tree_nodes = set(self._struct_tree.elements)
        if self._struct_tree.root is not None:
            self._struct_tree_nodes.add(self._struct_tree.root)
        self._canonical = {
            old.root_ref,
            *self._page_tree.nodes,
            *self._struct_tree.elements,
        }
        # The inner dictionaries are used as ordered sets. Since objects are
        # visited breadth-first, the first usage of every object is on one of
        # the shortest paths from the trailer.
        self._usages: dict[generic.Reference, dict[Usage, None]] = {}
        queue: deque[generic.Reference | None] = deque([None])
        while queue:
            container = queue.popleft()
            for label, ref in self._references_in(container):
                if ref == container:
                    continue
                if ref not in self._usages:
                    self._usages[ref] = {}
                    queue.append(ref)
                self._usages[ref][Usage(container, label)] = None

    def _references_in(
        self, container: generic.Reference | None
    ) -> Iterator[tuple[Label, generic.Reference]]:
        old = self._old
        obj: generic.PdfObject
        if container is None:
            obj = old.trailer_view
        else:
            obj = old._get_object_lazy(container)
        todo: list[tuple[generic.PdfObject, Label]] = [(obj, ())]
        while todo:
            obj, label = todo.pop()
            if isinstance(obj, generic.DecryptedObjectProxy):
                # Keys and references are not affected by encryption, so there
                # is no need to decrypt anything.
                obj = obj.raw_object
            if isinstance(obj, generic.IndirectObject):
                yield label, obj.reference
            elif isinstance(obj, generic.DictionaryObject):
                todo.extend(
                    (value, (*label, key))
                    for key, value in reversed(obj.items())
                    if not self._is_ignored(container, label, obj, key, value)
                )
            elif isinstance(obj, generic.ArrayObject):
                todo.extend(
                    (value, (*label, ix))
                    for ix, value in reversed(list(enumerate(obj)))
                )

    def _is_ignored(
        self,
        container: generic.Reference | None,
        label: Label,
        obj: generic.DictionaryObject,
        key: str,
        value: generic.PdfObject,
    ) -> bool:
        if (*label[-1:], key) in _KIDS_OF_EMBEDDED_PARENT:
            # The parent should be an indirect object, but if it's not, then it's
            # likely a copy of the actual one. In any case, /Kids and /K are
            # not inheritable.
            return True
        if key == '/Parent':
            if obj.get('/Subtype') == '/Popup':
                # refers to the annotation that the popup belongs to,
                # but nothing is inherited from it
                return True
            nodes = self._inheritance_nodes
        elif key == '/P' and container in self._struct_tree_nodes:
            nodes = self._struct_tree_nodes
        else:
            return False
        if not isinstance(value, generic.IndirectObject):
            return False
        ref = value.reference
        old = self._old
        return (
            ref in nodes
            or old.reader.xrefs.get_historical_ref(ref, old.revision) is None
        )

    def usages_of(self, ref: generic.Reference) -> Collection[Usage]:
        """
        List the places where an object is referred to.

        :param ref:
            A reference to the object.
        :return:
            The object's usages, or an empty collection if it can't be reached.
        """
        return self._usages.get(ref, {}).keys()

    def has_fixed_role(self, container: generic.Reference | None) -> bool:
        """
        Check whether the role of a container is the same regardless
        of how it is reached. This is the case for the trailer, the document
        catalog, and the nodes of the page tree and the structure tree.
        """
        return container is None or container in self._canonical

    def known_path(self, usage: Usage) -> Label:
        """
        Get a path from the trailer to a usage. There may be others.
        """
        labels = [usage.label]
        while usage.container is not None:
            usage = next(iter(self._usages[usage.container]))
            labels.append(usage.label)
        return tuple(elem for label in reversed(labels) for elem in label)

    def usages_on_path(
        self, path: Label, target: generic.Reference
    ) -> list[Usage] | None:
        """
        Break up a path from the trailer to an object into usages.

        :param path:
            The path to follow.
        :param target:
            The object that the path should lead to.
        :return:
            The usages along the path, the last one being a usage of the target,
            or ``None`` if the path doesn't lead to the target.
        """
        obj: generic.PdfObject = self._old.trailer_view
        container: generic.Reference | None = None
        label: Label = ()
        result = []
        for elem in path:
            expected = (
                generic.DictionaryObject
                if isinstance(elem, str)
                else generic.ArrayObject
            )
            if not isinstance(obj, expected):
                return None
            try:
                obj = obj.raw_get(elem)  # type: ignore[arg-type]
            except LookupError:
                return None
            label = (*label, elem)
            if isinstance(obj, generic.IndirectObject):
                usage = Usage(container, label)
                container = obj.reference
                if usage not in self.usages_of(container):
                    return None
                result.append(usage)
                obj = self._old(container)
                label = ()
        return result if container == target and not label else None

    def annotation_paths(self, ref: generic.Reference) -> Iterator[Label]:
        """
        List the paths through which an object is used as an annotation
        on a page.
        """
        return self._page_tree.annotation_paths(ref, self.usages_of(ref))

    def struct_tree_object_path(self, ref: generic.Reference) -> Label | None:
        """
        Find a path through which an object is used as the target of an object
        reference in the structure tree. If there are several, the first one
        in breadth-first order is returned.
        """
        path = self._struct_tree.object_paths.get(ref)
        return None if path is None else tuple(reversed(list(path)))
