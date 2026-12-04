import re


def parse_tag_with_filters(tag_content: str) -> tuple[str, list[str]]:
    """
    Parse tag content to extract tag name and filters.

    Args:
        tag_content (str): The content inside < > brackets

    Returns:
        tuple[str, list[str]]: (tag_name, list_of_filters)
    """
    if "|" in tag_content:
        parts = tag_content.split("|", 1)
        tag_name = parts[0].strip()
        filters_part = parts[1].strip()
        # Parse multiple filters separated by spaces
        filters = [f.strip() for f in filters_part.split() if f.strip()]
        return tag_name, filters
    else:
        return tag_content.strip(), []


class Token:
    """
    A class representing a token in a programming language.

    Attributes:
        type (str): The type of the token.
        value (Any): The value of the token.
        line_num (int): The line number where the token appears in the source code.
        column (int): The column number where the token appears in the source code.
        filters (list[str]): List of filters applied to the token (for TAG_OPEN tokens).
    """

    def __init__(
        self, token_type, value, line_num, column: int, filters: list[str] = None
    ):
        self.type = token_type
        self.value = value
        self.line_num = line_num
        self.column = column
        self.filters = filters or []

    def __repr__(self):
        return (
            f"Token({self.type!r}, {self.value!r}, {self.line_num!r}, {self.column!r})"
        )

    def __str__(self):
        return f"{self.type}({self.value})"

    def __eq__(self, other):
        if isinstance(other, Token):
            return (
                self.type == other.type
                and self.value == other.value
                and self.line_num == other.line_num
                and self.column == other.column
                and self.filters == other.filters
            )
        return False


class _NextOccurrence:
    """
    Finds the next occurrence of a fixed substring, for search positions that
    only move forward. A result is reused until the position moves past it, so
    one tokenizer pass reads each part of the text at most once per substring.
    """

    def __init__(self, text: str, sub: str):
        self.text = text
        self.sub = sub
        self.searched_from = None
        self.found = -1

    def find(self, pos: int) -> int:
        """Index of the first occurrence at or after pos, or -1 if there is none."""
        if (
            self.searched_from is None
            or pos < self.searched_from
            or (self.found != -1 and self.found < pos)
        ):
            self.searched_from = pos
            self.found = self.text.find(self.sub, pos)
        return self.found


def _scan(markup: str):
    r"""
    Yields (kind, start, end) for each token in the markup, in linear time.

    The result is exactly what re.finditer() returns for this pattern, which
    the tokenizer used before (re.DOTALL; the first alternative that matches
    at a position wins, and positions where none match are skipped):

        ESCAPE     \\.
        COMMENT    <!--.*?-->
        TAG_OPEN   <\s*[^>/]+\s*>    matches the same strings as <[^>/]+>
        TAG_CLOSE  </\s*[^>]+\s*>    matches the same strings as </[^>]+>
        TEXT       [^<]+(?!\\.)      the lookahead can never fail

    Apart from two-character escapes, every token ends at the first "<", ">"
    or "-->" after its start, so a forward search finds it, and search
    results are reused between tokens.
    The regex instead rescanned the rest of the input from every "<" that
    did not start a tag (quadratic time), and its overlapping whitespace
    quantifiers backtracked over every split of a whitespace run inside an
    unclosed tag (cubic time).
    """
    length = len(markup)
    next_lt = _NextOccurrence(markup, "<")
    next_gt = _NextOccurrence(markup, ">")
    next_slash = _NextOccurrence(markup, "/")
    next_comment_end = _NextOccurrence(markup, "-->")

    pos = 0
    while pos < length:
        char = markup[pos]

        if char == "\\" and pos + 1 < length:
            yield "ESCAPE", pos, pos + 2
            pos += 2
            continue

        if char != "<":
            end = next_lt.find(pos)
            if end == -1:
                end = length
            yield "TEXT", pos, end
            pos = end
            continue

        if markup.startswith("<!--", pos):
            comment_end = next_comment_end.find(pos + 4)
            if comment_end != -1:
                yield "COMMENT", pos, comment_end + 3
                pos = comment_end + 3
                continue

        if markup.startswith("</", pos):
            # At least one character before the first ">"
            tag_end = next_gt.find(pos + 2)
            if tag_end > pos + 2:
                yield "TAG_CLOSE", pos, tag_end + 1
                pos = tag_end + 1
                continue
        else:
            # At least one character before the first ">", and no "/" in between
            tag_end = next_gt.find(pos + 1)
            slash = next_slash.find(pos + 1)
            if tag_end > pos + 1 and (slash == -1 or slash > tag_end):
                yield "TAG_OPEN", pos, tag_end + 1
                pos = tag_end + 1
                continue

        # No token starts at this "<", so skip it like re.finditer() would
        pos += 1


def tokenize(markup: str) -> list[Token]:
    """
    Tokenizes the given markup string into a list of tokens.

    Runs in time linear in the length of the markup, whatever its content.

    Args:
        markup (str): The markup string to tokenize.

    Returns:
        list[Token]: A list of Token objects representing the tokens in the markup string.
    """
    line_num = 1
    line_start = 0
    tokens: list[Token] = []

    for kind, start, end in _scan(markup):
        value = markup[start:end]
        filters = []  # Initialize filters for each token

        if kind == "COMMENT":
            # Comments are ignored, no need to add them to the token list
            continue
        elif kind == "ESCAPE":
            # Instead of skipping, you append the escaped value as a text token
            tokens.append(Token("ESCAPE", value, line_num, start - line_start))
            continue
        elif kind == "TEXT":
            value = value.strip()
        # Cleanup the OPEN and CLOSE
        elif kind == "TAG_OPEN" or kind == "TAG_CLOSE":
            # Drop the </> from the outside, raise if not there
            if kind == "TAG_OPEN" and value[0] == "<" and value[-1] == ">":
                value = value[1:-1]
                # Parse filters for TAG_OPEN
                value, filters = parse_tag_with_filters(value)
            elif (
                kind == "TAG_CLOSE"
                and value[0] == "<"
                and value[1] == "/"
                and value[-1] == ">"
            ):
                value = value[2:-1]
            else:
                print(value)
                raise ValueError("Value must start with '<' and end with '>'")
            # drop extra whitespace on outside
            value = value.strip()
            # convert whitespace to _
            value = re.sub(r"\s+", "_", value)
            # convert to lower case
            value = value.lower()

        column = start - line_start
        if value == "\n":
            line_start = end
            line_num += 1
            continue

        # dont populate empty tokens (like new lines)
        if value:
            # Pass filters only for TAG_OPEN tokens
            if kind == "TAG_OPEN" and filters:
                tokens.append(Token(kind, value, line_num, column, filters))
            else:
                tokens.append(Token(kind, value, line_num, column))
        continue

    return tokens
