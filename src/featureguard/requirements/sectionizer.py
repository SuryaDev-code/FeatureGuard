"""Deterministic sectionization for plain-text and Markdown requirement specs."""

from dataclasses import dataclass
import re

from featureguard.requirements.validator import normalize_requirement_text


_HEADING_RE = re.compile(r"^(#{1,6})\s+(.+?)\s*$")
_FENCE_RE = re.compile(r"^\s*(```|~~~)")


@dataclass(frozen=True)
class TextSection:
    """A contiguous section of normalized requirement text with exact offsets."""

    section_id: str
    heading: str | None
    text: str
    char_start: int
    char_end: int
    line_start: int
    line_end: int


def sectionize_text(normalized_text: str) -> tuple[TextSection, ...]:
    """Split normalized plain-text or Markdown into deterministic sections.

    Preserves all non-empty text (including any preamble before the first heading)
    with exact zero-based character offsets and one-based line numbers.
    """
    text = normalize_requirement_text(normalized_text)
    lines = text.splitlines(keepends=True)

    boundaries: list[tuple[int, int, str | None]] = []
    char_cursor = 0
    fence_char: str | None = None

    for idx, line in enumerate(lines, start=1):
        stripped = line.rstrip("\n")
        fence_match = _FENCE_RE.match(stripped)
        if fence_match:
            marker_char = fence_match.group(1)[0]
            if fence_char is None:
                fence_char = marker_char
            elif fence_char == marker_char:
                fence_char = None
        elif fence_char is None:
            match = _HEADING_RE.match(stripped)
            if match:
                boundaries.append((char_cursor, idx, match.group(2)))
        char_cursor += len(line)

    if not boundaries:
        return (
            TextSection(
                section_id="SEC-001",
                heading=None,
                text=text,
                char_start=0,
                char_end=len(text),
                line_start=1,
                line_end=len(lines),
            ),
        )

    sections: list[TextSection] = []
    raw_ranges: list[tuple[int, int, int, int, str | None]] = []

    first_char, first_line, _ = boundaries[0]
    if first_char > 0:
        preamble = text[0:first_char]
        if preamble.strip():
            raw_ranges.append((0, first_char, 1, first_line - 1, None))

    for i, (start_char, start_line, heading) in enumerate(boundaries):
        if i + 1 < len(boundaries):
            end_char, next_line, _ = boundaries[i + 1]
            end_line = next_line - 1
        else:
            end_char = len(text)
            end_line = len(lines)
        raw_ranges.append((start_char, end_char, start_line, end_line, heading))

    for idx, (c_start, c_end, l_start, l_end, heading) in enumerate(raw_ranges, start=1):
        slice_text = text[c_start:c_end]
        if not slice_text.strip():
            continue
        sections.append(
            TextSection(
                section_id=f"SEC-{idx:03d}",
                heading=heading,
                text=slice_text,
                char_start=c_start,
                char_end=c_end,
                line_start=l_start,
                line_end=l_end,
            )
        )

    return tuple(sections)
