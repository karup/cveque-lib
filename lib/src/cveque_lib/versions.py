"""Version comparison and the verdict for one product row.

`compare_versions` is the function from the research note "Version ranges"
(section "The function"): it gives -1, 0 or 1, or None when two texts
cannot be compared safely. `judge` turns one `affects` row and one version
the user gave into one of the three answers the API contract allows:
affected, maybe (with a reason) or no.

Nothing here is a priority rule: priorities come from the scoring library.
"""

import re
from functools import lru_cache
from typing import NamedTuple

# A CPE version text is split on these separators (and on stray backslashes).
_SEP = re.compile(r"[._+\-~()]+|\\")

# The CPE version field that means "every version" and the one that means
# "no version information at all". They are different answers.
_ANY_VERSIONS = ("", "*")
_NO_VERSION = "-"

# A leading v before a digit is how people write "1.25.3".
_LEADING_V_RE = re.compile(r"^[vV](?=\d)")

# A leading word "build" or "version" before a digit is the same kind of
# prefix ("Build 11305", "version 1.2"); it is removed like the leading v.
_LEADING_WORD_RE = re.compile(r"^(?:build|version)\s*(?=\d)", re.IGNORECASE)

# A build number and a small-numbered version are two numberings; the line
# between them sits at 1000 (a build such as 11305 is one whole number of
# 1000 or more, a version such as 11.3 has a first number below 1000).
_NUMBERING_LIMIT = 1000

# A version text an answer gives out is cleaned of the CPE writing: the
# backslashes and a separator the text ends in. The parentheses of the version
# notation are kept (a text ending in `)` is a version, not a dangling
# separator), so only `. _ + - ~` and the backslash are stripped at the end.
_TRAILING_SEP_RE = re.compile(r"[._+\-~\\]+$")

AFFECTED = "affected"
MAYBE = "maybe"
NO = "no"

WHY_PLATFORM = "platform"
WHY_UPDATE = "update"
WHY_VERSION = "version"

# The reasons in the order the contract reports them.
WHY_ORDER = (WHY_PLATFORM, WHY_UPDATE, WHY_VERSION)

# How good an answer is, best first.
_RANK = {AFFECTED: 2, MAYBE: 1, NO: 0}


class Judgement(NamedTuple):
    """What one row says about one version.

    `verdict` is affected, maybe or no; `why` is set for maybe only;
    `fixed_in` is this row's own versionEndExcluding candidate, so the
    caller can pick the smallest one that is greater than the version;
    `last_affected` is this row's versionEndIncluding end, the last
    version the range names, when the end is inclusive and it is at or
    above the version the user runs. The two are different kinds of
    bound: `fixed_in` is the version that fixes it, `last_affected` the
    last one it reaches.
    """

    verdict: str
    why: str | None
    fixed_in: str | None
    last_affected: str | None


# A number with a mark: digits, 1 to 6 letters, digits ("7p1", "4rc1",
# "0u3"). OpenSSH writes its releases so (9.7p1), sudo (1.9.5p2) and NTP
# (4.2.8p15). A token with more parts ("3f2a1b", a commit) is not of this
# kind, and neither is a number with a letter only ("1k", "1rc").
_MARK_RE = re.compile(r"^(\d+)([A-Za-z]{1,6})(\d+)$")


def _cmp_whole(a, b):
    """Two digit strings read as whole numbers, of any length: -1, 0 or 1.
    No int(), so a very long run of digits never raises."""
    a = a.lstrip("0") or "0"
    b = b.lstrip("0") or "0"
    if len(a) != len(b):
        return -1 if len(a) < len(b) else 1
    if a == b:
        return 0
    return -1 if a < b else 1


def _classify(tok):
    """One token as (kind, number, letters, marks); "x" means not comparable.
    `number` is an int for "n", "nl" and "ln", None for the rest. `marks` is
    the (leading, trailing) digit strings of a number with a mark ("7p1"),
    kept as text so any length reads, and "" for every other kind."""
    if tok.isdigit():
        try:
            return ("n", int(tok), "", "")
        except ValueError:
            # More digits than int() takes (Python's limit is 4300 by
            # default). Such a token is not comparable, like any other odd
            # one; never let it raise.
            return ("x", None, "", "")
    m = _MARK_RE.match(tok)
    if m:
        return ("nm", None, m.group(2).lower(), (m.group(1), m.group(3)))
    m = re.match(r"^(\d+)([A-Za-z]+)$", tok)
    if m:
        return ("nl", int(m.group(1)), m.group(2).lower(), "")
    m = re.match(r"^([A-Za-z]+)(\d+)$", tok)
    if m:
        return ("ln", int(m.group(2)), m.group(1).lower(), "")
    if tok.isalpha():
        return ("l", None, tok.lower(), "")
    return ("x", None, "", "")


def compare_versions(a, b):
    """-1, 0 or 1, or None when the two texts cannot be compared safely.

    Letter case never decides: the tokens are compared in lower case, so
    `15.2(5)E` and `15.2(5)e` are the same version."""
    if not isinstance(a, str) or not isinstance(b, str):
        return None
    a, b = a.strip(), b.strip()
    if a in ("", "*", "-") or b in ("", "*", "-"):
        return None
    if a == b:
        return 0
    ta = [t.lower() for t in _SEP.split(a) if t]
    tb = [t.lower() for t in _SEP.split(b) if t]
    if not ta or not tb:
        return None
    n = max(len(ta), len(tb))
    ta += ["0"] * (n - len(ta))
    tb += ["0"] * (n - len(tb))
    seen_equal = False  # an earlier token pair was compared and equal
    for x, y in zip(ta, tb):
        if x == y:
            seen_equal = True
            continue
        cx, cy = _classify(x), _classify(y)
        kx, ky = cx[0], cy[0]
        if kx == "nm" or ky == "nm":
            # A number with a mark ("7p1") against a number with a mark, a
            # whole number or a number with a letter ("1k").
            other = ky if kx == "nm" else kx
            if other not in ("nm", "n", "nl") or not seen_equal:
                # As the first token, or against a kind this does not cover
                # ("ln", "l", "x"), it stays None: another numbering (a
                # Windows "22h2" against "10.0.19045"), nobody knows.
                return None
            found = _cmp_whole(
                cx[3][0] if kx == "nm" else str(cx[1]),
                cy[3][0] if ky == "nm" else str(cy[1]),
            )
            if found != 0:
                # The leading numbers differ: they decide. "9.7p1" > "9.6",
                # "9.7p1" < "9.8", "3.4rc1" > "3.3", "6.0u3" < "6.5".
                return found
            if kx == "nm" and ky == "nm":
                if cx[2] != cy[2]:
                    # Different marks ("3.4rc1" against "3.4p1"): nobody
                    # knows here whether the mark means before or after.
                    return None
                found = _cmp_whole(cx[3][1], cy[3][1])
                if found != 0:
                    # The leading numbers are equal and the letters are the
                    # same: the last numbers decide. "9.7p1" < "9.7p2".
                    return found
                # The last numbers are equal too ("7p1" and "7p01"): the two
                # tokens are one number, like "01" and "1".
                seen_equal = True
                continue
            # A mark against a whole number or a number with a letter, with
            # equal leading numbers ("9.7p1" against "9.7", "3.4rc1" against
            # "3.4"): stays None, the exact row "9.3, update p1" must keep
            # fitting "9.3p1".
            return None
        if kx in ("n", "nl") and ky in ("n", "nl"):
            if cx[1] != cy[1]:
                return -1 if cx[1] < cy[1] else 1
            lx = cx[2] if kx == "nl" else ""
            ly = cy[2] if ky == "nl" else ""
            if lx != ly:
                if lx == "":
                    return -1
                if ly == "":
                    return 1
                return -1 if lx < ly else 1
        elif kx == "ln" and ky == "ln":
            if cx[2] != cy[2]:
                return None
            if cx[1] != cy[1]:
                return -1 if cx[1] < cy[1] else 1
        else:
            return None
        # The two tokens differ as text but are one number ("01" and "1"):
        # that pair was compared and equal, so go on.
        seen_equal = True
    return 0


def normalize_version(value):
    """The version text a user gave, or None.

    Trimmed; an empty text is none; a leading v before a digit, and a leading
    word "build" or "version" before a digit ("Build 11305"), are removed.
    Anything that is not text is none.
    """
    if not isinstance(value, str):
        return None
    text = value.strip()
    if not text:
        return None
    text = _LEADING_V_RE.sub("", text)
    text = _LEADING_WORD_RE.sub("", text)
    return text or None


def version_form_fits(text, starts, add):
    """Whether a version text fits a product's declared version form, and the
    form it takes when it does. Returns ``(fits, normalized)``.

    ``starts`` are the prefixes a version in the product's own form begins
    with; ``add`` are the prefixes put in front of a shorter, everyday form
    to reach it (a Windows build such as "22631.3000" with the add "10.0.").
    A version that begins with one of ``starts`` is taken as it is; otherwise
    each text of ``add`` is put in front and tried again; if neither reaches
    a ``starts`` prefix the version does not fit the form and the caller
    answers "maybe", never "no". With no ``starts`` there is no form to check
    against, so any version fits. Only string prefixes, no regular
    expressions."""
    starts = [s for s in (starts or ()) if isinstance(s, str) and s]
    if not starts:
        return True, text
    if not isinstance(text, str) or not text:
        return True, text
    prefixes = tuple(starts)
    if text.startswith(prefixes):
        return True, text
    for a in add or ():
        if not isinstance(a, str) or not a:
            continue
        candidate = a + text
        if candidate.startswith(prefixes):
            return True, candidate
    return False, None


# A model number is not a version: a person writes the model of the box in
# the version field ("FortiGate 60F", version "60f"; "SMA 410", "Catalyst
# 9300"). The model form is ONE number of 2 to 6 digits, with at most two
# letters directly behind it and at most "-" and one letter after that
# ("60F", "9300", "410", "2000s", "5506-x"). A dot, a second number or any
# other sign is a version and never a model ("9.0", "22h2", "8u351",
# "2024-10-05").
_MODEL_FORM_RE = re.compile(r"([0-9]{2,6})([A-Za-z]{0,2})(-[A-Za-z])?")

# A bare number from 1990 to 2100 is a year, not a model ("2023"); with a
# letter behind it ("2000s") it is no year.
_MODEL_YEAR_LO = 1990
_MODEL_YEAR_HI = 2100

# A model is more than twice the biggest number the records name for the
# product, and at least 20 above it: 60 against 8 is a model; 19c against
# 23, Chrome 170 against 159 and 30 against 21 are versions.
_MODEL_DOUBLED = 2
_MODEL_ABOVE = 20


def is_model_number(version, known):
    """True when `version` is a model number, not a version.

    `known` is the biggest first number of the versions the records name
    for the product, or None. True when ALL of this holds:

    - the text, trimmed and without a leading `v`, is ONE number of 2 to
      6 digits, with at most two letters directly behind it and at most
      `-` and one letter after that ("60F", "9300", "410", "2000s",
      "5506-x"). Anything with a dot, a second number or other signs is a
      version and never a model ("9.0", "22h2", "8u351", "2024-10-05");
    - it is not a bare year from 1990 to 2100 ("2023"; "2000s" with its
      letter is no year);
    - `known` is a number, the first number is more than twice `known`,
      and at least 20 above it.

    No product is named in the rule. A text that is no model against 0 is
    no model against any `known`: the first number of a version is never
    below 0, and the form and the year do not depend on `known` at all."""
    if not isinstance(version, str):
        return False
    text = version.strip()
    if not text:
        return False
    text = _LEADING_V_RE.sub("", text)
    m = _MODEL_FORM_RE.fullmatch(text)
    if m is None:
        return False
    number = int(m.group(1))
    if not m.group(2) and not m.group(3):
        # one bare number: a year from 1990 to 2100 is a year, not a model
        if _MODEL_YEAR_LO <= number <= _MODEL_YEAR_HI:
            return False
    if not isinstance(known, int) or isinstance(known, bool):
        return False
    return (
        number > _MODEL_DOUBLED * known
        and number >= known + _MODEL_ABOVE
    )


# One user version meets the many rows of a product over and over, and the
# same two texts come back again. The cache is small and bounded;
# compare_versions is pure, so a lost or repeated entry only costs one more
# comparison, never a wrong one.
_COMPARE_CACHE_SIZE = 8192


@lru_cache(maxsize=_COMPARE_CACHE_SIZE)
def _compare(a, b):
    """compare_versions, so the same two texts are not compared twice."""
    return compare_versions(a, b)


def _version_tokens(version):
    """The tokens of a version text, or empty when it is not text."""
    if not isinstance(version, str):
        return []
    return [t for t in _SEP.split(version.strip()) if t]


def begins_whole(prefix, whole):
    """True when `prefix` is a whole-number beginning of `whole`: its tokens
    are the first tokens of `whole`, and every token of both is a whole
    number. "8.0" begins "8.0.2"; "8.0" does not begin "8.01" (the second
    token differs) nor "8.0.rc1" (not a whole number). A version that is
    only the beginning of another is a maybe, never a "no"."""
    if not isinstance(prefix, str) or not isinstance(whole, str):
        return False
    a = [t for t in _SEP.split(prefix) if t]
    b = [t for t in _SEP.split(whole) if t]
    if not a or not b or len(a) >= len(b):
        return False
    if not all(token.isdigit() for token in b):
        return False
    return a == b[:len(a)]


def fixed_in_line(version, row):
    """True when this row names a repaired version (an exclusive end) in the
    line of `version`'s first number, and `version` is at it or above it.
    Firefox ESR 140.12.0 against a CVE "before 140.12.0 and from 141 before
    152.0": the ESR line has its repair, whatever the other lines say. Used
    for the near relatives (`see`) of a joined product only."""
    end = _text(row.get("end"))
    if end is None or row.get("end_incl") or not isinstance(version, str):
        return False
    a, b = _version_tokens(version), _version_tokens(end)
    if not a or not b or a[0] != b[0] or not a[0].isdigit():
        return False
    return _compare(version, end) in (0, 1)


def _leading_number(token):
    """One token as a whole number, or None when it is not a whole number."""
    if token.isdigit():
        try:
            return int(token)
        except ValueError:
            # more digits than int() takes; not a number we can place
            return None
    return None


def _numbering(tokens):
    """(the first number, the count of whole-number tokens) of a version's
    tokens; the first number is the first token when that is a whole number,
    else None."""
    if not tokens:
        return None, 0
    count = sum(1 for token in tokens if token.isdigit())
    return _leading_number(tokens[0]), count


def other_numbering(text, limit):
    """True when `text` and `limit` are in another numbering, so comparing
    them says nothing about the version.

    Two version texts are in another numbering when their first numbers do not
    belong together. It is true when
    - `text` has a first number below 1000 and at least two numbers (`11.3`,
      `15.1.2`), and `limit` has a first number of 1000 or more (`10509`,
      `2023.0.6`); or
    - `text` is one whole number of 1000 or more (`11305`), and `limit` has a
      first number below 1000 and at least two numbers.
    A year numbering against an old small one (`2023.1` typed, `0.77` in the
    data) is **not** in it: years follow small numbers, that "no" stays. A
    build number typed against the version it is a build of is the case this
    is for; the answer stays a maybe, never a wrong "no"."""
    if not isinstance(text, str) or not isinstance(limit, str):
        return False
    t_tokens = _version_tokens(text)
    l_tokens = _version_tokens(limit)
    t_first, t_count = _numbering(t_tokens)
    l_first, l_count = _numbering(l_tokens)
    if t_first is None or l_first is None:
        return False
    # a small-numbered version against a numbering of 1000 or more
    if (t_first < _NUMBERING_LIMIT and t_count >= 2
            and l_first >= _NUMBERING_LIMIT):
        return True
    # one whole number of 1000 or more against a small-numbered version
    if (len(t_tokens) == 1 and t_first >= _NUMBERING_LIMIT
            and l_first < _NUMBERING_LIMIT and l_count >= 2):
        return True
    return False


def foreign_numbering(candidate, version):
    """True when `candidate` is numbered like another product: from the
    second place on it carries a whole number of 1000 or more where
    `version` carries a whole number below 100. Splunk Enterprise 9.0.0
    against 9.2.2403.100 (Splunk Cloud) is this: the third place holds
    2403 against a 0. Windows 10.0.26100 against 10.0.26100.2314 is not
    touched: at the place the two differ the version holds no number at all
    (it is shorter), and a missing place counts for none; where the version
    does hold a number, both are large. The first number is not looked at:
    a large first number (an Android patch level such as 2024-10-05 against
    13) is the business of `other_numbering`, not of this rule. Only
    whole-number tokens count, and a candidate that is no text is never
    flagged."""
    if not isinstance(candidate, str) or not isinstance(version, str):
        return False
    c_tokens = _version_tokens(candidate)
    v_tokens = _version_tokens(version)
    for i, token in enumerate(c_tokens):
        if i == 0:
            continue  # the first number is other_numbering's business
        if i >= len(v_tokens):
            break  # the version is shorter: its missing places count for none
        number = _leading_number(token)
        if number is None or number < _NUMBERING_LIMIT:
            continue
        own = _leading_number(v_tokens[i])
        if own is not None and own < 100:
            return True
    return False


def answer_version(text):
    """A version text as an answer shows it, not as the row stores it: no
    backslashes of the CPE writing and no dangling separator it ends in.
    `12.3.2.4465.` becomes `12.3.2.4465`; `15.2\\(6\\)e0a` becomes
    `15.2(6)e0a`. The parentheses of the version notation stay, so a version
    ending in `)` is not cut. Comparing is not changed by it (a separator is a
    separator already), so this is only how the answer reads. Anything that is
    not text is given back as it is."""
    if not isinstance(text, str):
        return text
    text = text.replace("\\", "")
    return _TRAILING_SEP_RE.sub("", text)


def _named_more_precisely(field, precise_exact):
    """True when the CVE names, besides the exact version `field`, another
    exact version that is more precise and in the same line (it lists 1.2,
    1.2.1 and 1.2.2). Then a version that is only the beginning of `field`
    is outside, a "no", not a maybe: the CVE has said which versions it
    means. The same version in another writing (7.0.0 beside 7.0) says
    nothing more. `precise_exact` is the set of the CVE's exact versions for
    the product name the row is read under, or None when the caller does not
    carry it (no exception)."""
    if not precise_exact:
        return False
    for other in precise_exact:
        if other == field:
            continue
        if (begins_whole(field, other) and same_version_line(other, field)
                and _compare(other, field) != 0):
            return True
    return False


def _line_width(version):
    """How many numbers a version line holds: three when the version has
    four or more numbers (a Windows build such as 10.0.26100.1 is one
    line), two otherwise, and one when it has a single number."""
    tokens = _version_tokens(version)
    if len(tokens) >= 4:
        return 3
    if len(tokens) >= 2:
        return 2
    return 1


def version_line(version, width=None):
    """The version line of a version text, or None when it names none.

    The line is the first `width` numbers; `width` defaults to the rule
    above and can be fixed from another version, so a lone "9" and 9.1.0
    share the line of their single major.
    """
    tokens = _version_tokens(version)
    if not tokens:
        return None
    if width is None:
        width = _line_width(version)
    return ".".join(tokens[:width])


def same_version_line(version, line_version):
    """True when `version` is in the same version line as `line_version`.

    `line_version` sets the width of the line (three numbers for a four
    number build, two otherwise, one for a lone major); `version` is read
    with that same width, so 9.0.80 and 9.1.0 are both in the line of a
    lone "9". The lines are compared with compare_versions, so 8.0 and
    8.0.0 are one line and 8.0 and 8.4 are not.
    """
    if not _version_tokens(line_version):
        return False
    width = _line_width(line_version)
    a = version_line(version, width)
    b = version_line(line_version, width)
    if a is None or b is None:
        return False
    return _compare(a, b) == 0


def same_walk_line(version, line_version):
    """True when `version` is in the version line the update walk uses.

    The walk of the update reads a version with exactly two numbers (14.23,
    2.588) one number wide, so its line is the first number and PostgreSQL
    goes on from 14.23 to 14.24 and 14.25; every other version keeps the
    normal `_line_width`. Only the update walk uses this; `same_version_line`
    itself and the near stay as they are.
    """
    if not _version_tokens(line_version):
        return False
    tokens = _version_tokens(line_version)
    width = 1 if len(tokens) == 2 else _line_width(line_version)
    a = version_line(version, width)
    b = version_line(line_version, width)
    if a is None or b is None:
        return False
    return _compare(a, b) == 0


def _text(value):
    """A stored text field, or None when it names nothing."""
    if not isinstance(value, str):
        return None
    text = value.strip()
    return text or None


def _bound(value, inclusive):
    """One range limit as (text, inclusive), or None when there is none."""
    text = _text(value)
    if text is None:
        return None
    return (text, bool(inclusive))


def _limit(text, bound, *, lower, past=False):
    """True, False or None for one range limit. `past` reads the version as
    one just after `text`, so an equal limit lies below it."""
    if bound is None:
        return True  # no limit here
    value, inclusive = bound
    found = _compare(text, value)
    if found is None:
        return None
    if past and found == 0:
        found = 1
    if lower:
        result = found >= 0 if inclusive else found > 0
    else:
        result = found <= 0 if inclusive else found < 0
    if result is False and (begins_whole(text, value)
                            or other_numbering(text, value)):
        # the version is outside only because it is a mere beginning of this
        # bound or because it is in another numbering: the data cannot decide,
        # so unknown (a maybe), never a wrong "no"
        return None
    return result


def _fixed_in(text, end):
    """The version that fixes it, from this row's excluding end limit."""
    if text is None or end is None or end[1]:
        return None  # no version, no limit, or an inclusive one
    if _compare(text, end[0]) == -1:
        return end[0]  # the limit is newer than what the user runs
    return None


def _last_affected(text, end):
    """The last affected version, from this row's inclusive end limit.

    The inclusive end is the last version the range names; it is a bound
    only when the end is inclusive and it is at or above the version the
    user runs (or the user gave no version and the row names none), so it
    never names a version below what they run. An excluding end names no
    last affected version; the first version outside it is `fixed_in`.
    """
    if text is None or end is None or not end[1]:
        return None  # no version, no limit, or an excluding one
    found = _compare(text, end[0])
    if found is not None and found <= 0:
        return end[0]  # the inclusive end is at or above the version
    return None


# The letter p in a version mark always means "patch, after the plain
# version": OpenSSH 9.7p1, sudo 1.9.5p2, NTP 4.2.8p15, FreeBSD 13.2-p4,
# Adobe Commerce 2.4.7-p3. rc, u, b, sp, r and the rest stay as they are.
# A version is "base and patch" when it ends in a number, the letter p and a
# number; the base is the part before and the patch the number after the p.
_BASE_PATCH_RE = re.compile(r"^(.*\d)[._+\-~()]*p(\d{1,9})$", re.IGNORECASE)

# A row's update that names a patch of the base: p<n> or patch<n> ("p"), or
# p<n>-<something> ("s", a release candidate and the like).
# At most 9 digits in both: a longer run is no patch number, and int() would
# raise on a very long one.
_UPDATE_PATCH_RE = re.compile(r"^(p|patch)(\d{1,9})(-.+)?$", re.IGNORECASE)


def _base_and_patch(text):
    """(base, patch) when `text` is "base p<number>" - the letter p in any
    case, any or no separator before it, the base ending in a number - and
    None otherwise. "9.7p1" is ("9.7", 1), "4.2.8p15" ("4.2.8", 15),
    "2.4.7-p3" ("2.4.7", 3), "13.2-P4" ("13.2", 4). A token with more parts
    is not of this form, and neither is a mark whose letters are not p."""
    if not isinstance(text, str):
        return None
    m = _BASE_PATCH_RE.match(text.strip())
    if m is None:
        return None
    return (m.group(1), int(m.group(2)))


def _update_patch(update):
    """("p", n) when a row's update is p<n> or patch<n> (any case, zeros
    ignored), ("s", n) when it is p<n>-<something> ("p2-rc1", "p1-beta1"),
    and None when it names no patch."""
    if not isinstance(update, str):
        return None
    m = _UPDATE_PATCH_RE.match(update.strip())
    if m is None:
        return None
    return ("s" if m.group(3) else "p", int(m.group(2)))


def _patch_exact(field, update, base_patch, patched_bases):
    """The answer of the patch rule for an exact row (no range) whose version
    is the base of a "base and patch" version, as (inside, update_ok), or
    None when the rule does not reach this row and today's rules answer.

    - the version equal to the base and an update p<n>/patch<n>: the same
      number is inside (and the update is the patch the version carries),
      the user's number above it is outside, the user's number below it is a
      maybe (reason update): the row can mean "before p<n+1>", and a lower
      patch is then affected, so it is never a wrong "no";
    - an update p<n>-<something>: the user's number above it is outside, the
      same or a lower number a maybe, as today;
    - no update: outside when the CVE names a patch of this base in a row of
      its own (`patched_bases`), else a maybe, as today;
    - any other update, or a version that is not the base: None, as today."""
    base, patch = base_patch
    if _compare(base, field) != 0:
        return None  # the row's version is not the base: as today
    if update is None:
        if patched_bases and field in patched_bases:
            return (False, False)
        return (None, False)
    up = _update_patch(update)
    if up is None:
        return None  # any other update: as today
    kind, number = up
    if kind == "p":
        if number == patch:
            return (True, True)
        if patch > number:
            return (False, False)  # the user's patch is above: outside
        return (None, False)  # below: a maybe, reason update
    # p<n>-<something>: above outside, same or below maybe
    return (False, False) if patch > number else (None, False)


def _patch_low(text, start, base_patch, past):
    """The lower limit of a range for a version that may be base and patch:
    a start equal to the base is met (base+patch is above the base), else
    today's `_limit`."""
    if (base_patch is not None and start is not None
            and _compare(base_patch[0], start[0]) == 0):
        return True
    return _limit(text, start, lower=True, past=past)


def _patch_high(text, end, base_patch, past):
    """The upper limit of a range for a version that may be base and patch:
    an excluded end equal to the base is outside (base+patch comes after it),
    an included end equal to the base a maybe, as today; else today's
    `_limit`."""
    if base_patch is not None and end is not None:
        if _compare(base_patch[0], end[0]) == 0:
            return False if not end[1] else None
    return _limit(text, end, lower=False, past=past)


# A hyphen that is followed by a digit: the mark of a package version, where
# the part from the hyphen on is the number of the package, not of the
# program ("2.4.52-1ubuntu4", "2.4.52-3.el9", "2.4.52-1~deb12u1").
_PACKAGE_HYPHEN_RE = re.compile(r"-(?=\d)")
# A date at the beginning ("2024-10-05", an Android patch level): its hyphens
# are part of it.
_DATE_RE = re.compile(r"^\d{4}-\d{2}(?:-\d{2})?(?!\d)")


def _package_base(text):
    """The version before the first hyphen that is followed by a digit, or
    None when the text holds no such hyphen: "2.4.52-1ubuntu4" gives
    "2.4.52". A patch mark ("2.4.7-p3", a letter after the hyphen), a longer
    number ("5.2.14.1"), a letter ("1.0.2k") and a date ("2024-10-05") give
    none."""
    if not isinstance(text, str):
        return None
    date = _DATE_RE.match(text)
    found = _PACKAGE_HYPHEN_RE.search(text, date.end() if date else 0)
    if found is None:
        return None
    return text[:found.start()].strip() or None


def judge(row, version, precise_exact=None, past=False, patched_bases=None):
    """One `affects` row against one version.

    `row` is a mapping with the affects columns; `version` is the text the
    user gave, already normalised (None when there is none). The answer is
    affected when the version is the exact one, inside the range, or the
    row means every version; maybe when the data cannot decide, with the
    reason platform, update or version; no otherwise.

    `precise_exact` is the set of the exact versions the same CVE names for
    the product name the row is read under (or None): the names of one
    `same` group share one set, and the exact versions of another product
    name are not in it. It carries one exception: when an exact row's
    version is only the beginning of the user's version the answer is a
    maybe, but when the CVE also names a more precise exact version in the
    same line, that beginning is outside and the answer is "no".

    `patched_bases` is the set of version texts the same CVE names a patch
    (`p<n>`, `patch<n>`) for, in an exact row of its own (or None). It is
    read for a version that is "base and patch" ("9.7p1", the letter p a
    patch after the plain version): an exact row whose version is the base
    and has no update is outside when this set holds the base, else a maybe.
    The other patch rules (an update p<n>, a range end or start at the base)
    need no other rows.

    `past` judges the range limits for a version just after `version` (an
    update "later than 5.2.14"), so an inclusive end there is outside.

    A version that carries a package part ("2.4.52-1ubuntu4": the part from
    the first hyphen before a digit on is the number of the package, not of
    the program) is never outside a row that holds the version it packages:
    whether the package holds the repair cannot be known, so the answer is a
    maybe, reason update. A row the packaged version is outside of (it ends
    before it) stays a no, and a `past` judgement knows no package part. A
    row that writes the same version with such a hyphen ("before 13.1-49.15",
    NetScaler, or "7.1.1-15", ImageMagick) counts it as its maker does: it
    decides."""
    text = _text(version)
    platform = bool(row.get("platform"))
    update = _text(row.get("version_update"))
    if update in _ANY_VERSIONS or update == _NO_VERSION:
        update = None  # "*" and "-" name no update
    start = _bound(row.get("start"), row.get("start_incl"))
    end = _bound(row.get("end"), row.get("end_incl"))
    # a version that is "base and patch" ("9.7p1"): the letter p is a patch
    # after the plain version, so a row is read against the base and the
    # patch number, before today's rules
    base_patch = _base_and_patch(text)
    patch_update_ok = False  # the row's update is the patch the version has

    if start is not None or end is not None:
        # a range decides; the version field of the CPE names nothing here
        if text is None:
            inside = None
        else:
            low = _patch_low(text, start, base_patch, past)
            high = _patch_high(text, end, base_patch, past)
            if low is False or high is False:
                # one limit already says outside, whatever the other says
                inside = False
            elif low is None or high is None:
                inside = None
            else:
                inside = True
    else:
        field = row.get("version")
        field = field.strip() if isinstance(field, str) else ""
        if field in _ANY_VERSIONS:
            inside = True  # every version
        elif field == _NO_VERSION:
            inside = None  # no version information at all
        elif text is None:
            inside = None
        else:
            answer = None
            if base_patch is not None:
                answer = _patch_exact(field, update, base_patch, patched_bases)
            if answer is not None:
                inside, patch_update_ok = answer
            else:
                found = _compare(text, field)
                if found is None:
                    inside = None
                elif found == 0:
                    inside = True
                elif begins_whole(text, field) or begins_whole(field, text):
                    # one version is only the beginning of the other, so the
                    # data cannot put the version outside: a maybe, unless the
                    # CVE names a more precise exact version in this line
                    inside = (
                        False if _named_more_precisely(field, precise_exact)
                        else None
                    )
                elif other_numbering(text, field):
                    # a version in another numbering is a maybe, never a wrong
                    # "no"; unless this row's update is exactly the text typed,
                    # which names the version and fits the update: affected
                    inside = True if (update is not None and text == update) \
                        else None
                else:
                    inside = False

    fix = _fixed_in(text, end)
    last = _last_affected(text, end)
    if inside is False:
        # a package version is not outside a row that holds the version it
        # packages, see above; only this one step, the base has no package part
        packaged = None if past else _package_base(text)
        if packaged is not None and not any(
                _compare(packaged, _package_base(_text(row.get(name)))) == 0
                for name in ("version", "end")
        ) and judge(
                row, packaged, precise_exact, past, patched_bases
        ).verdict != NO:
            return Judgement(
                MAYBE, WHY_PLATFORM if platform else WHY_UPDATE, fix, last)
        return Judgement(NO, None, None, None)
    if platform:
        return Judgement(MAYBE, WHY_PLATFORM, fix, last)
    if (update is not None and not patch_update_ok
            and not (text is not None and text.endswith(update))):
        # the row's update is the patch the version carries (patch_update_ok)
        # it is not a second update to be unsure of
        return Judgement(MAYBE, WHY_UPDATE, fix, last)
    if inside is None:
        return Judgement(MAYBE, WHY_VERSION, fix, last)
    return Judgement(AFFECTED, None, fix, last)


def _max_last(x, y):
    """The larger of two last_affected texts; the other when one is none."""
    if x is None:
        return y
    if y is None:
        return x
    found = _compare(y, x)
    if found is not None and found > 0:
        return y
    return x


def better(a, b):
    """The better of two judgements of one CVE.

    affected beats maybe, maybe beats no; of two maybes the reason comes in
    the contract's order: platform, update, version. The winner keeps its
    own verdict and reason; `fixed_in` keeps the winner's candidate, or the
    smaller of the two (or the only one) when the verdict and the reason
    are equal, so the
    answer names the first fix; `last_affected` keeps the larger of the
    two, the widest inclusive end.
    """
    last = _max_last(a.last_affected, b.last_affected)
    if _RANK[b.verdict] > _RANK[a.verdict]:
        return Judgement(b.verdict, b.why, b.fixed_in, last)
    if _RANK[b.verdict] < _RANK[a.verdict]:
        return Judgement(a.verdict, a.why, a.fixed_in, last)
    if a.verdict == MAYBE:
        if a.why is None:
            return Judgement(b.verdict, b.why, b.fixed_in, last)
        if b.why is not None and WHY_ORDER.index(b.why) < WHY_ORDER.index(a.why):
            return Judgement(b.verdict, b.why, b.fixed_in, last)
    if b.fixed_in and (
        not a.fixed_in or _compare(b.fixed_in, a.fixed_in) == -1
    ):
        # the smaller of the two, or the only one there is: the answer does
        # not depend on the order of the rows
        return Judgement(a.verdict, a.why, b.fixed_in, last)
    return Judgement(a.verdict, a.why, a.fixed_in, last)