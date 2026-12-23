"""
Internal API: bookkeeping for overridden objects that are already used in
the older revision.

Not part of the public API, and subject to change without notice.
"""

from collections import deque
from collections.abc import Collection, Iterable, Iterator
from dataclasses import dataclass, field
from itertools import islice

from pyhanko.pdf_utils import generic
from pyhanko.pdf_utils.reader import RawPdfPath
from pyhanko.pdf_utils.usages import Label, Usage, UsageMap

from .policy_api import ModificationLevel
from .rules_api import AbsoluteContext, ReferenceUpdate, RelativeContext

__all__ = ['UsageLedger', 'summarise_usages']


MAX_REPORTED_USAGES = 3
"""
Maximal number of approved and unapproved usages (each) that are listed per
object in error messages.
"""

MAX_REPORTED_OBJECTS = 20
"""
Maximal number of objects for which usages are listed in error messages.
"""

MAX_REPORTED_PATH_STEPS = 24
"""
Paths in error messages are abbreviated if they have more steps than this.
"""

MAX_REPORTED_PATH_LENGTH = 400
"""
Maximal length of a path in error messages, in characters.
"""


def _format_path(path: Label) -> str:
    if len(path) > MAX_REPORTED_PATH_STEPS:
        half = MAX_REPORTED_PATH_STEPS // 2
        text = f"{RawPdfPath(*path[:half])}...{RawPdfPath(*path[-half:])}"
    else:
        text = str(RawPdfPath(*path))
    if len(text) > MAX_REPORTED_PATH_LENGTH:
        text = text[:MAX_REPORTED_PATH_LENGTH] + '...'
    return text


def _format_ref(ref: generic.Reference | None) -> str:
    return "the trailer" if ref is None else f"{ref.idnum} {ref.generation} R"


def summarise_usages(usage_map: UsageMap, usages: Collection[Usage]) -> str:
    """
    Describe a number of usages for use in an error message.
    """
    paths = [
        _format_path(usage_map.known_path(usage))
        for usage in islice(usages, MAX_REPORTED_USAGES)
    ]
    omitted = len(usages) - len(paths)
    if omitted:
        paths.append(f"and {omitted} more")
    return ', '.join(paths)


@dataclass
class _Approvals:
    level: ModificationLevel = ModificationLevel.NONE

    blanket: bool = False

    direct: set[Usage] = field(default_factory=set)
    """
    Usages that were approved without regard for how the container is used.
    """

    on_path: set[Usage] = field(default_factory=set)
    """
    Usages that are part of an approved path from the trailer.
    """

    to_check: list[Usage] = field(default_factory=list)
    """
    Usages that need to be approved before the object is cleared. Approvals are
    never withdrawn, so there's no need to look at approved usages twice.
    """

    containers_seen: set[generic.Reference] = field(default_factory=set)

    def is_approved(self, usage: Usage) -> bool:
        return usage in self.direct or usage in self.on_path


class UsageLedger:
    """
    Keeps track of which usages of overridden objects have been approved.

    An object is cleared once all references to it have been approved. If an
    approval took the form of a path from the trailer, then the containers on
    that path are subject to the same condition, except for those that have the
    same role no matter how they are reached. This ensures that approving one
    path doesn't affect other uses of a shared container.

    Usages are approved individually, so if several paths to an object are
    approved, then so are the paths that can be obtained by combining their parts.

    :param usage_map:
        The usages of all objects in the older revision.
    :param refs:
        References to the overridden objects.
    """

    def __init__(
        self,
        usage_map: UsageMap,
        refs: Iterable[generic.Reference],
    ):
        self._usage_map = usage_map
        self._tracked: dict[generic.Reference, _Approvals] = {}
        for ref in refs:
            usages = usage_map.usages_of(ref)
            if usages:
                self._tracked[ref] = _Approvals(to_check=list(usages))

    def ingest(
        self, level: ModificationLevel, upd: ReferenceUpdate
    ) -> ModificationLevel | None:
        """
        Process an approval.

        :param level:
            The modification level of the update.
        :param upd:
            The update that was approved.
        :return:
            The level at which the updated reference is now fully explained,
            or ``None`` if some of its usages have not been approved yet.
        """
        ref = upd.updated_ref
        try:
            approvals = self._tracked[ref]
        except KeyError:
            return level
        context = upd.context_checked
        if isinstance(context, RelativeContext):
            self._approve_relative(approvals, ref, context)
        elif isinstance(context, AbsoluteContext):
            approvals.on_path.update(
                self._usage_map.usages_on_path(tuple(context.path), ref) or ()
            )
        else:
            approvals.blanket = True
        approvals.level = max(approvals.level, level)
        return approvals.level if self._is_cleared(approvals) else None

    def _approve_relative(
        self,
        approvals: _Approvals,
        ref: generic.Reference,
        context: RelativeContext,
    ):
        anchor = context.anchor
        if isinstance(anchor, generic.IndirectObject):
            anchor = anchor.reference
        usage = Usage(
            anchor if isinstance(anchor, generic.Reference) else None,
            tuple(context.relative_path),
        )
        usages = self._usage_map.usages_of(ref)
        if usage not in usages or usage in approvals.direct:
            return
        approvals.direct.add(usage)
        if usage in approvals.on_path:
            # the container may be under scrutiny for no reason
            approvals.to_check = list(usages)
            approvals.containers_seen.clear()

    def _containers_to_check(
        self, approvals: _Approvals, usage: Usage, seen: set[generic.Reference]
    ) -> Iterator[generic.Reference]:
        container = usage.container
        if (
            container is not None
            and usage not in approvals.direct
            and not self._usage_map.has_fixed_role(container)
            and container not in seen
        ):
            seen.add(container)
            yield container

    def _is_cleared(self, approvals: _Approvals) -> bool:
        if approvals.blanket:
            return True
        to_check = approvals.to_check
        while to_check:
            usage = to_check[-1]
            if not approvals.is_approved(usage):
                return False
            to_check.pop()
            for container in self._containers_to_check(
                approvals, usage, approvals.containers_seen
            ):
                to_check.extend(self._usage_map.usages_of(container))
        return True

    def report(self, refs: Collection[generic.Reference]) -> str:
        """
        Describe how the given objects are used, and which of those usages have
        not been approved.

        :param refs:
            The objects to report on. Objects that were not in use or that have
            been cleared are skipped.
        :return:
            A description, or an empty string if there is nothing to report.
        """
        pending = sorted(
            (
                ref
                for ref, approvals in self._tracked.items()
                if ref in refs and not self._is_cleared(approvals)
            ),
            key=lambda ref: (ref.idnum, ref.generation),
        )
        lines: list[str] = []
        for ref in pending[:MAX_REPORTED_OBJECTS]:
            lines.extend(self._describe(ref, self._tracked[ref]))
        omitted = len(pending) - MAX_REPORTED_OBJECTS
        if omitted > 0:
            lines.append(f"- and {omitted} more objects")
        return '\n'.join(lines)

    def _find_conflict(
        self, ref: generic.Reference, approvals: _Approvals
    ) -> tuple[generic.Reference, Label]:
        # Look for the nearest object with an unapproved usage. This is either
        # the object itself or one of its containers. In the latter case, we
        # also need to know how to get from there to the object.
        queue: deque[tuple[generic.Reference, Label]] = deque([(ref, ())])
        seen: set[generic.Reference] = set()
        while True:
            current, suffix = queue.popleft()
            usages = self._usage_map.usages_of(current)
            if not all(map(approvals.is_approved, usages)):
                return current, suffix
            for usage in usages:
                for container in self._containers_to_check(
                    approvals, usage, seen
                ):
                    queue.append((container, (*usage.label, *suffix)))

    def _describe(
        self, ref: generic.Reference, approvals: _Approvals
    ) -> Iterator[str]:
        yield (
            f"- Object {_format_ref(ref)} was overridden, but not all of its "
            "usages were approved:"
        )
        culprit, suffix = self._find_conflict(ref, approvals)
        reference_to = ""
        if culprit != ref:
            reference_to = f"{_format_ref(culprit)} referenced from "
            yield (
                f"    its container {_format_ref(culprit)} is used in "
                "several places:"
            )
        usages = self._usage_map.usages_of(culprit)
        for status, approved in (("NOT APPROVED", False), ("approved", True)):
            matching = [
                usage
                for usage in usages
                if approvals.is_approved(usage) == approved
            ]
            for usage in matching[:MAX_REPORTED_USAGES]:
                path = self._usage_map.known_path(usage) + suffix
                origin = reference_to or "in "
                yield (
                    f"    {status:<12}  {_format_path(path)} "
                    f"({origin}{_format_ref(usage.container)})"
                )
            omitted = len(matching) - MAX_REPORTED_USAGES
            if omitted > 0:
                yield f"    {status:<12}  and {omitted} more"
