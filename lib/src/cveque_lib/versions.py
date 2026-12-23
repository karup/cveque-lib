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


def _classify(tok):
    """One token as (kind, number, letters); "x" means not comparable."""
    if tok.isdigit():
        try:
            return ("n", int(tok), "")
        except ValueError:
            # More digits than int() takes (Python's limit is 4300 by
            # default). Such a token is not comparable, like any other odd
            # one; never let it raise.
            return ("x", None, "")
    m = re.match(r"^(\d+)([A-Za-z]+)$", tok)
    if m:
        return ("nl", int(m.group(1)), m.group(2).lower())
    m = re.match(r"^([A-Za-z]+)(\d+)$", tok)
    if m:
        return ("ln", int(m.group(2)), m.group(1).lower())
    if tok.isalpha():
        return ("l", None, tok.lower())
    return ("x", None, "")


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
    for x, y in zip(ta, tb):
        if x == y:
            continue
        cx, cy = _classify(x), _classify(y)
        kx, ky = cx[0], cy[0]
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
    means. `precise_exact` is the set of the CVE's exact versions for these
    products, or None when the caller does not carry it (no exception)."""
    if not precise_exact:
        return False
    for other in precise_exact:
        if other == field:
            continue
        if begins_whole(field, other) and same_version_line(other, field):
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


def judge(row, version, precise_exact=None, past=False):
    """One `affects` row against one version.

    `row` is a mapping with the affects columns; `version` is the text the
    user gave, already normalised (None when there is none). The answer is
    affected when the version is the exact one, inside the range, or the
    row means every version; maybe when the data cannot decide, with the
    reason platform, update or version; no otherwise.

    `precise_exact` is the set of the exact versions the same CVE names for
    these products (or None). It carries one exception: when an exact row's
    version is only the beginning of the user's version the answer is a
    maybe, but when the CVE also names a more precise exact version in the
    same line, that beginning is outside and the answer is "no".

    `past` judges the range limits for a version just after `version` (an
    update "later than 5.2.14"), so an inclusive end there is outside."""
    text = _text(version)
    platform = bool(row.get("platform"))
    update = _text(row.get("version_update"))
    if update in _ANY_VERSIONS or update == _NO_VERSION:
        update = None  # "*" and "-" name no update
    start = _bound(row.get("start"), row.get("start_incl"))
    end = _bound(row.get("end"), row.get("end_incl"))

    if start is not None or end is not None:
        # a range decides; the version field of the CPE names nothing here
        if text is None:
            inside = None
        else:
            low = _limit(text, start, lower=True, past=past)
            high = _limit(text, end, lower=False, past=past)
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
        return Judgement(NO, None, None, None)
    if platform:
        return Judgement(MAYBE, WHY_PLATFORM, fix, last)
    if update is not None and not (text is not None and text.endswith(update)):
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


def best_of(judgements):
    """The best answer over all rows of one CVE, as (verdict, why,
    fixed_in, last_affected).

    No rows at all means "no", which is what a CVE with nothing to say
    about this version is.
    """
    best = None
    for judgement in judgements:
        best = judgement if best is None else better(best, judgement)
    if best is None or best.verdict == NO:
        return NO, None, None, None
    return best.verdict, best.why, best.fixed_in, best.last_affected