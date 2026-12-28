"""
Settings that control what the PDF object parser accepts.

This entire module is considered internal API.
"""

import enum
from dataclasses import dataclass

__all__ = [
    'DEFAULT_PARSER_SETTINGS',
    'STRICT_PARSER_SETTINGS',
    'CommentHandling',
    'ExtentHandling',
    'ParserSettings',
]


class CommentHandling(enum.Enum):
    """
    What to do with comments, in all places where the parser allows them.
    """

    SKIP = enum.auto()

    REFUSE = enum.auto()
    """
    Raise an error. Comments are legal, but not all software agrees on what is
    a comment and what isn't.
    """


class ExtentHandling(enum.Enum):
    """
    What to do with objects if it's not entirely clear where they (or their
    stream data) start or end.
    """

    LENIENT = enum.auto()
    """
    Accept some common errors.
    """

    EXACT = enum.auto()
    """
    Raise an error if there is any ambiguity.
    """


@dataclass(frozen=True)
class ParserSettings:
    """
    Settings for the PDF object parser.
    """

    comments: CommentHandling = CommentHandling.SKIP
    extents: ExtentHandling = ExtentHandling.LENIENT

    @property
    def exact_extents(self) -> bool:
        return self.extents == ExtentHandling.EXACT


DEFAULT_PARSER_SETTINGS = ParserSettings()

STRICT_PARSER_SETTINGS = ParserSettings(extents=ExtentHandling.EXACT)
"""
Settings used when reading files in strict mode.
"""
