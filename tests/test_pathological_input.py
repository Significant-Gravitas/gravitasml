import random
import re
import time
import unittest

from gravitasml.parser import parse_markup
from gravitasml.token import _scan, tokenize

# The regex the tokenizer used up to 0.1.4. It takes quadratic or cubic time on
# some inputs, which is why it was replaced, but it is still the reference for
# what the tokenizer must produce, and it is fast on the short inputs used here.
REFERENCE_PATTERN = re.compile(
    r"(?P<ESCAPE>\\.)"
    r"|(?P<COMMENT><!--.*?-->)"
    r"|(?P<TAG_OPEN><\s*[^>/]+\s*>)"
    r"|(?P<TAG_CLOSE></\s*[^>]+\s*>)"
    r"|(?P<TEXT>[^<]+(?!\\.))",
    re.DOTALL,
)

EDGE_CASES = [
    "",
    "\\",
    "\\\\",
    "a\\",
    "<",
    "<>",
    "</>",
    "< >",
    "</ >",
    "<!-->",
    "<!--->",
    "<!---->",
    "<!--a>",
    "<!--</a>",
    "<a<b>",
    "</a<b>",
    "<a/b>",
    "<a|no_parse></a>",
    "x<!--y-->z",
    "\\<a>",
    "<a>\\",
    "<a>\n</a>",
    "<a> <!-- </a> --> </a>",
]

PIECES = [
    "<", ">", "/", "!", "-", "\\", " ", "\n", "\t", "a", "B", "|", "é",
    "<!--", "-->", "</", "<a>", "</a>", "<a|no_parse>",
]  # fmt: skip

# These inputs take milliseconds now. With the old tokenizer, each took from
# several seconds to minutes, so the limit is generous for slow CI machines.
TIME_LIMIT_SECONDS = 2.0


class TestScannerMatchesReferenceRegex(unittest.TestCase):
    def assert_same_as_reference(self, markup):
        expected = [
            (match.lastgroup, match.start(), match.end())
            for match in REFERENCE_PATTERN.finditer(markup)
        ]
        self.assertEqual(list(_scan(markup)), expected, msg=repr(markup))

    def test_edge_cases(self):
        for markup in EDGE_CASES:
            self.assert_same_as_reference(markup)

    def test_random_inputs(self):
        rng = random.Random(0)
        for _ in range(20_000):
            pieces = rng.choices(PIECES, k=rng.randint(0, 25))
            self.assert_same_as_reference("".join(pieces))


class TestTokenizerRunsInLinearTime(unittest.TestCase):
    def assert_fast(self, markup):
        start = time.perf_counter()
        tokenize(markup)
        elapsed = time.perf_counter() - start
        self.assertLess(elapsed, TIME_LIMIT_SECONDS, f"took {elapsed:.2f}s")

    def test_unmatched_open_brackets(self):
        self.assert_fast("<" * 30_000)

    def test_unmatched_close_brackets(self):
        self.assert_fast("</" * 30_000)

    def test_unclosed_comments(self):
        self.assert_fast("<!--" * 15_000)

    def test_whitespace_in_unclosed_tag(self):
        self.assert_fast("<" + " " * 3_000)

    def test_whitespace_before_slash(self):
        self.assert_fast("<a><" + " " * 3_000 + "/>")


class TestParserHandlesLargeInput(unittest.TestCase):
    def test_deep_nesting(self):
        depth = 10_000
        result = parse_markup("<a>" * depth + "x" + "</a>" * depth)

        # Walk the result without recursion, then check the innermost value
        for _ in range(depth - 1):
            self.assertEqual(list(result), ["a"])
            result = result["a"]
        self.assertEqual(result, {"a": "x"})

    def test_text_in_many_fragments(self):
        markup = "<a>" + "x<!-- -->" * 50_000 + "</a>"
        self.assertEqual(parse_markup(markup), {"a": "x" * 50_000})

    def test_many_no_parse_tags(self):
        markup = "<r>" + "<a|no_parse><b>v</b></a>" * 20_000 + "</r>"
        self.assertEqual(parse_markup(markup), {"r": [{"a": "<b>v</b>"}] * 20_000})


if __name__ == "__main__":
    unittest.main()
