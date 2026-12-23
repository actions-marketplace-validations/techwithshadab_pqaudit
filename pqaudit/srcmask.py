"""Mask comments and data strings in source text before pattern matching.

The line-based scanner matched anywhere in a line, so a cryptographic name
mentioned in a block comment or stored in a string became a finding. Both are
common in exactly the code a security tool is pointed at: changelogs in
comments, and documentation strings describing what not to do.

Masking replaces those regions with spaces, preserving every byte offset and
newline, so existing rules and the line numbers they report are unaffected.

Strings are masked selectively. A string that is a call argument or an import
path carries meaning the rules depend on (``createHash("md5")``,
``"crypto/md5"``), so it is kept. A string assigned to a name at paren depth
zero is data, so it is masked.
"""

from __future__ import annotations

from pathlib import Path

__all__ = ["mask_source", "comment_style_for", "CommentStyle"]


class CommentStyle:
    """Comment and string delimiters for a family of languages."""

    __slots__ = ("line", "block", "quotes", "mask_data_strings")

    def __init__(
        self,
        line: tuple[str, ...],
        block: tuple[tuple[str, str], ...],
        quotes: str,
        mask_data_strings: bool = False,
    ) -> None:
        self.line = line
        self.block = block
        self.quotes = quotes
        # Only meaningful for programming languages. In a configuration format
        # an assigned string IS the configuration: masking `ssl_policy =
        # "ELBSecurityPolicy-2016-08"` would discard the finding itself.
        self.mask_data_strings = mask_data_strings


_C_FAMILY = CommentStyle(line=("//",), block=(("/*", "*/"),), quotes="\"'`", mask_data_strings=True)
_HASH = CommentStyle(line=("#",), block=(), quotes="\"'")
_TERRAFORM = CommentStyle(line=("#", "//"), block=(("/*", "*/"),), quotes='"')

_STYLES: dict[str, CommentStyle] = {
    ".go": _C_FAMILY,
    ".js": _C_FAMILY,
    ".mjs": _C_FAMILY,
    ".cjs": _C_FAMILY,
    ".jsx": _C_FAMILY,
    ".ts": _C_FAMILY,
    ".tsx": _C_FAMILY,
    ".java": _C_FAMILY,
    ".kt": _C_FAMILY,
    ".swift": _C_FAMILY,
    ".c": _C_FAMILY,
    ".h": _C_FAMILY,
    ".cc": _C_FAMILY,
    ".cpp": _C_FAMILY,
    ".cs": _C_FAMILY,
    ".rs": _C_FAMILY,
    ".php": _C_FAMILY,
    ".scala": _C_FAMILY,
    ".tf": _TERRAFORM,
    ".yml": _HASH,
    ".yaml": _HASH,
    ".rb": _HASH,
    ".sh": _HASH,
    ".py": _HASH,
}


def comment_style_for(path: Path | str) -> CommentStyle | None:
    """Return the comment style for a path's extension, or None if unknown."""
    return _STYLES.get(Path(path).suffix.lower())


def _blank(chunk: str) -> str:
    """Replace a region with spaces, keeping newlines so line numbers hold."""
    return "".join("\n" if ch == "\n" else " " for ch in chunk)


def mask_source(text: str, style: CommentStyle | None) -> str:
    """Blank comments and data strings, preserving length and line numbering."""
    if style is None:
        return text

    out: list[str] = []
    i = 0
    n = len(text)
    depth = 0  # parenthesis depth, to tell call arguments from assignments

    while i < n:
        ch = text[i]

        # Line comment
        matched_line = next((m for m in style.line if text.startswith(m, i)), None)
        if matched_line is not None:
            end = text.find("\n", i)
            end = n if end == -1 else end
            out.append(_blank(text[i:end]))
            i = end
            continue

        # Block comment
        matched_block = next((b for b in style.block if text.startswith(b[0], i)), None)
        if matched_block is not None:
            close = text.find(matched_block[1], i + len(matched_block[0]))
            end = n if close == -1 else close + len(matched_block[1])
            out.append(_blank(text[i:end]))
            i = end
            continue

        # String literal
        if ch in style.quotes:
            j = i + 1
            while j < n:
                if text[j] == "\\" and ch != "`":
                    j += 2
                    continue
                if text[j] == ch:
                    j += 1
                    break
                if text[j] == "\n" and ch != "`":
                    break  # unterminated; treat the line as ending the string
                j += 1
            literal = text[i:j]
            if style.mask_data_strings and depth == 0 and _is_data_string(text, i):
                out.append(_blank(literal))
            else:
                out.append(literal)
            i = j
            continue

        if ch == "(":
            depth += 1
        elif ch == ")":
            depth = max(0, depth - 1)
        out.append(ch)
        i += 1

    return "".join(out)


def _is_data_string(text: str, start: int) -> bool:
    """True when a string is assigned to a name rather than passed or imported.

    ``const note = "...createHash('md5')..."`` is prose about code.
    ``import "crypto/md5"`` and ``createHash("md5")`` are the code itself.
    """
    k = start - 1
    while k >= 0 and text[k] in " \t":
        k -= 1
    if k < 0:
        return False
    if text[k] not in "=:":
        return False
    # A Go or TypeScript import renders as `import x "path"`, never an assignment,
    # so only a genuine assignment reaches here. Guard against `==` and `=>`.
    if text[k] == "=" and k > 0 and text[k - 1] in "=!<>":
        return False
    # Look back a fixed distance: a minified file is one line, and reading all of it
    # again for every string in it took time squared in its size.
    before = text[max(0, start - 200) : start]
    return "import" not in before[before.rfind("\n") + 1 :]
