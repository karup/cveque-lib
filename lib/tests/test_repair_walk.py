"""The repair advice: the walk, the next real version, own and own_urgent,
the another-product's-numbering rule, the wide line of the update walk, the
leave-the-line step and the near's next real version in its line.

Rows written by hand for each point, plus a test that compares the answer
with a slow, simple one (every candidate judged by hand, no estimate) on 300
made-up products. No network, no real data.
"""

import random

import pytest

from cveque_lib import service, store, versions


def _arow(cve, version="", start="", start_incl=0, end="", end_incl=0,
          platform=0, update=""):
    """One affects row carrying its CVE, for the repair rule tests."""
    return {
        "cve": cve, "version": version, "version_update": update,
        "start": start, "start_incl": start_incl, "end": end,
        "end_incl": end_incl, "platform": platform,
    }


# ---------------------------------------------------------------- the walk


def test_walk_zero_steps_nothing_affects_the_advised_version():
    # CVE-A is repaired at 2.0.5; nothing else affects 2.0.5, so the walk
    # has no CVEs to take candidates from and stays where the update is
    rows = {"CVE-A": [_arow("CVE-A", start="1.0.0", start_incl=1,
                            end="2.0.5", end_incl=0)]}
    update, _near, _rep = service._repair_from_rows(rows, 1, "1.0.0")
    assert update["version"] == "2.0.5"
    assert update["repairs"] == 1
    assert update["own"] == 0
    assert update["own_urgent"] is None


def test_walk_one_step():
    # CVE-B [2.0.0, 2.0.6) affects the advised 2.0.5; its own candidate
    # 2.0.6 in the 2.0 line still repairs CVE-A, so the walk moves there
    rows = {"CVE-A": [_arow("CVE-A", start="1.0.0", start_incl=1,
                            end="2.0.5", end_incl=0)]}
    all_rows = dict(rows)
    all_rows["CVE-B"] = [_arow("CVE-B", start="2.0.0", start_incl=1,
                               end="2.0.6", end_incl=0)]
    update, _near, repaired = service._repair_from_rows(
        rows, 1, "1.0.0", all_rows=all_rows,
    )
    assert update["version"] == "2.0.6"  # walked one step up
    assert update["repairs"] == 1       # CVE-A still repaired
    assert update["own"] == 0           # nothing affects 2.0.6
    assert repaired["CVE-A"]["update"] is True


def test_walk_three_steps():
    # each advised version is affected by exactly one CVE whose own
    # candidate in the 2.0 line is the next version; the walk climbs
    # 2.0.5 -> 2.0.6 -> 2.0.7 -> 2.0.8 and stops when nothing affects it
    rows = {"CVE-A": [_arow("CVE-A", start="1.0.0", start_incl=1,
                            end="2.0.5", end_incl=0)]}
    all_rows = dict(rows)
    chain = [
        ("CVE-B", "2.0.0", "2.0.6"),
        ("CVE-C", "2.0.6", "2.0.7"),
        ("CVE-D", "2.0.7", "2.0.8"),
    ]
    for cve, start, end in chain:
        all_rows[cve] = [_arow(cve, start=start, start_incl=1,
                               end=end, end_incl=0)]
    update, _near, _rep = service._repair_from_rows(
        rows, 1, "1.0.0", all_rows=all_rows,
    )
    assert update["version"] == "2.0.8"  # three steps up
    assert update["repairs"] == 1
    assert update["own"] == 0


def test_walk_stops_when_a_step_would_lose_a_repair():
    # CVE-H is repaired at 2.0.5 by both of its rows, but its second row
    # [2.0.6, ...) is inside at 2.0.6: moving there would lose a repair
    # (1 of 2), so the walk stops at 2.0.5
    rows = {
        "CVE-A": [_arow("CVE-A", start="1.0.0", start_incl=1,
                        end="2.0.5", end_incl=0)],
        "CVE-H": [
            _arow("CVE-H", start="1.0.0", start_incl=1,
                  end="2.0.5", end_incl=0),
            _arow("CVE-H", start="2.0.6", start_incl=1),
        ],
    }
    all_rows = dict(rows)
    all_rows["CVE-B"] = [_arow("CVE-B", start="2.0.0", start_incl=1,
                               end="2.0.6", end_incl=0)]
    update, _near, _rep = service._repair_from_rows(
        rows, 2, "1.0.0", all_rows=all_rows,
    )
    assert update["version"] == "2.0.5"  # the walk stopped here
    assert update["repairs"] == 2


def test_walk_ends_when_the_line_cannot_end():
    # a dense line where every step finds a candidate and passes the guard:
    # the walk runs to its cap of 8 steps and ends, it never runs forever
    rows = {"CVE-A": [_arow("CVE-A", start="1.0.0", start_incl=1,
                            end="2.0.1", end_incl=0)]}
    all_rows = dict(rows)
    for i in range(1, 13):
        cve = f"CVE-{i}"
        all_rows[cve] = [
            _arow(cve, start=f"2.0.{i}", start_incl=1,
                  end=f"2.0.{i + 1}", end_incl=0)
        ]
    update, _near, _rep = service._repair_from_rows(
        rows, 1, "1.0.0", all_rows=all_rows,
    )
    # 8 steps up from 2.0.1: the cap ends the walk at 2.0.9
    assert update["version"] == "2.0.9"
    assert update["repairs"] == 1


def test_walk_of_the_near_stays_inside_the_systems_line():
    # the update jumps to 8.4.0; the near stays in the 8.0 line and its
    # walk does too: 8.0.45 -> 8.0.46, never out of the line
    rows = {
        "CVE-A": [_arow("CVE-A", start="8.0.0", start_incl=1,
                        end="8.0.45", end_incl=0)],
        "CVE-B": [_arow("CVE-B", start="8.0.0", start_incl=1,
                        end="8.4.0", end_incl=0)],
    }
    all_rows = dict(rows)
    all_rows["CVE-C"] = [_arow("CVE-C", start="8.0.40", start_incl=1,
                               end="8.0.46", end_incl=0)]
    all_rows["CVE-D"] = [_arow("CVE-D", start="8.0.0", start_incl=1,
                               end="9.0.0", end_incl=0)]
    update, near, _rep = service._repair_from_rows(
        rows, 2, "8.0.34", all_rows=all_rows,
    )
    assert update["version"] == "8.4.0"
    # the near walks inside the 8.0 line: 8.0.45 repairs CVE-A, and the
    # candidate 8.0.46 of CVE-C still repairs CVE-A, so it moves there
    assert near["version"] == "8.0.46"
    assert near["repairs"] == 1


# ------------------------------------------------- later than, with and without an N


def test_later_than_without_an_N_stays_as_it_is_and_own_is_null():
    # no real version above 2.0.5 in the rows: the candidate stays the
    # "just past" judgement and own, own_urgent stay null
    rows = {"CVE-A": [_arow("CVE-A", start="1.0.0", start_incl=1,
                            end="2.0.5", end_incl=1)]}
    update, _near, repaired = service._repair_from_rows(rows, 1, "1.0.0")
    assert update == {"version": "2.0.5", "later_than": True,
                      "repairs": 1, "maybe": 0, "of": 1,
                      "own": None, "own_urgent": None}
    assert repaired["CVE-A"]["update"] is True


def test_later_than_with_an_N_is_the_worse_of_the_two_judgements():
    # the only candidate is the inclusive end 2.0.5; the rows name the real
    # version 2.0.6 above it (CVE-A's second row). "Just past 2.0.5" repairs
    # both CVEs; at 2.0.6 CVE-A is inside (its second row), so the answer is
    # the worse judgement: the single repair, and CVE-A is repaired only
    # when both judgements say so
    rows = {
        "CVE-A": [
            _arow("CVE-A", start="1.0.0", start_incl=1,
                  end="2.0.5", end_incl=1),
            _arow("CVE-A", start="2.0.6", start_incl=1),
        ],
        "CVE-B": [_arow("CVE-B", start="1.0.0", start_incl=1,
                        end="2.0.5", end_incl=1)],
    }
    update, _near, repaired = service._repair_from_rows(rows, 2, "1.0.0")
    assert update == {"version": "2.0.5", "later_than": True,
                      "repairs": 1, "maybe": 0, "of": 2,
                      "own": 1, "own_urgent": None}
    # CVE-A: repaired by "just past 2.0.5" but not at N=2.0.6, so not
    # repaired; CVE-B: both say so
    assert repaired["CVE-A"]["update"] is False
    assert repaired["CVE-B"]["update"] is True


def test_later_than_with_an_N_that_repairs_fewer():
    # the inclusive end 2.0.5; the real version above it, 2.0.9, is the
    # only other candidate. "Just past 2.0.5" repairs CVE-A (both rows
    # outside); at N=2.0.6 CVE-A's second row is inside, so the worse
    # judgement gives the 2.0.5 candidate no repair at all and it drops
    # out; 2.0.9 (no real version above it) is the answer
    rows = {
        "CVE-A": [
            _arow("CVE-A", start="1.0.0", start_incl=1,
                  end="2.0.5", end_incl=1),
            _arow("CVE-A", start="2.0.6", start_incl=1,
                  end="2.0.9", end_incl=1),
        ],
    }
    update, _near, repaired = service._repair_from_rows(rows, 1, "1.0.0")
    # without the N rule the two candidates tie at one repair and the
    # lower version (2.0.5) would win; with it, 2.0.5 has no repair
    assert update["version"] == "2.0.9"
    assert update["later_than"] is True
    assert update["repairs"] == 1
    assert repaired["CVE-A"]["update"] is True


def test_an_inclusive_end_is_a_candidate_at_itself():
    # OpenSSL 1.0.1f: two CVEs end at 1.0.1s, one at 1.0.1u, and all three
    # are back in 1.0.2; a fourth names 1.0.1f and 1.0.1t alone. "Later than
    # 1.0.1s" is judged at 1.0.1t and "later than 1.0.1u" at 1.0.2; 1.0.1u
    # itself repairs the most
    def back(cve):
        return _arow(cve, start="1.0.2", start_incl=1, end="1.0.2k",
                     end_incl=1)

    rows = {
        "CVE-A": [_arow("CVE-A", end="1.0.1s", end_incl=1), back("CVE-A")],
        "CVE-B": [_arow("CVE-B", end="1.0.1s", end_incl=1), back("CVE-B")],
        "CVE-C": [_arow("CVE-C", end="1.0.1u", end_incl=1),
                  _arow("CVE-C", start="1.0.2", start_incl=1)],
        "CVE-D": [_arow("CVE-D", version="1.0.1f"),
                  _arow("CVE-D", version="1.0.1t")],
    }
    update, _near, repaired = service._repair_from_rows(rows, 4, "1.0.1f")
    assert (update["version"], update["later_than"]) == ("1.0.1u", False)
    assert (update["repairs"], update["own"]) == (3, 1)
    assert repaired["CVE-C"]["update"] is False


# ------------------------------------------------- equal candidates, rule 1


def test_equal_candidates_the_lowest_version_wins():
    # 1.26.3 and 1.27.0 both repair CVE-X (its two rows are outside at
    # both) and leave no maybe, so they are equal; the lowest version wins
    # (the own tie-break is gone, the walk takes care of own): 1.26.3 is
    # chosen even though 1.27.0 has no CVE of its own. The
    # walk then looks at 1.26.3's own CVE (CVE-Z) but moving to its
    # candidate 1.26.4 would lose the repair of CVE-X, so it stays
    rows = {"CVE-X": [
        _arow("CVE-X", start="1.0", start_incl=1, end="1.26.3", end_incl=0),
        _arow("CVE-X", start="1.26.4", start_incl=1,
              end="1.27.0", end_incl=0),
    ]}
    all_rows = dict(rows)
    all_rows["CVE-Z"] = [_arow("CVE-Z", start="1.26.0", start_incl=1,
                               end="1.26.4", end_incl=0)]
    update, _near, _rep = service._repair_from_rows(
        rows, 1, "1.0", all_rows=all_rows,
    )
    assert update["version"] == "1.26.3"  # the lowest of the equal two
    assert update["repairs"] == 1
    assert update["own"] == 1  # CVE-Z affects 1.26.3; the walk could not move


# --------------------------------------------- another product's numbering


def test_another_numbering_is_taken_only_without_an_alternative():
    # 9.2.2403.100 is numbered like another product (2403 where the
    # system's version 9.0.0 has a 0); 9.1.0 repairs the CVE too and is
    # not foreign, so it is taken and the foreign candidate is left out
    rows = {"CVE-1": [_arow("CVE-1", start="9.0.0", start_incl=1,
                            end="9.1.0", end_incl=0)],
            "CVE-2": [_arow("CVE-2", start="9.0.0", start_incl=1,
                            end="9.2.2403.100", end_incl=0)]}
    update, _near, _rep = service._repair_from_rows(rows, 2, "9.0.0")
    # 9.1.0 repairs CVE-1 only; 9.2.2403.100 repairs both but is foreign;
    # another candidate (9.1.0) repairs at least one, so the foreign one
    # is not taken
    assert update["version"] == "9.1.0"
    assert update["repairs"] == 1


def test_another_numbering_is_taken_when_nothing_else_repairs():
    # the only candidate that repairs is the foreign one: it is taken
    rows = {"CVE-1": [_arow("CVE-1", start="9.0.0", start_incl=1,
                            end="9.2.2403.100", end_incl=0)]}
    update, _near, _rep = service._repair_from_rows(rows, 1, "9.0.0")
    assert update["version"] == "9.2.2403.100"
    assert update["repairs"] == 1


def test_foreign_numbering_leaves_a_same_place_large_number_alone():
    # Windows 10.0.26100 against 10.0.26100.2314: at the place the two
    # differ the version holds no number (it is shorter), so this is not
    # another product's numbering and the candidate is taken
    assert versions.foreign_numbering("10.0.26100.2314", "10.0.26100") \
        is False
    assert versions.foreign_numbering("9.2.2403.100", "9.0.0") is True
    assert versions.foreign_numbering("9.0.2305.200", "9.0.0") is True
    rows = {"CVE-1": [_arow("CVE-1", start="10.0.26100", start_incl=1,
                            end="10.0.26100.2314", end_incl=0)]}
    update, _near, _rep = service._repair_from_rows(
        rows, 1, "10.0.26100",
    )
    assert update["version"] == "10.0.26100.2314"


def test_a_large_first_number_is_not_another_product_s_numbering():
    # Android 13 against the patch level 2024-10-05: the large first number
    # is other_numbering's business, not foreign_numbering's, so the patch
    # level is no candidate of another product and the advice keeps it (task
    # 57 round 2). The second place still decides: 9.2.2403.100 against
    # 9.0.0 stays foreign
    assert versions.foreign_numbering("2024-10-05", "13") is False
    assert versions.foreign_numbering("9.2.2403.100", "9.0.0") is True
    rows = {"CVE-1": [_arow("CVE-1", start="13", start_incl=1,
                            end="2024-10-05", end_incl=0)],
            "CVE-2": [_arow("CVE-2", start="13", start_incl=1,
                            end="16.0", end_incl=0)]}
    update, _near, _rep = service._repair_from_rows(rows, 2, "13")
    # 2024-10-05 repairs both CVEs, 16.0 repairs CVE-2 only; the patch level
    # is no foreign candidate, so it is the answer
    assert update["version"] == "2024-10-05"
    assert update["repairs"] == 2


# ------------------------------------------- the wide line of the update walk


def test_the_update_walk_reads_a_two_number_version_one_number_wide():
    # PostgreSQL-like: the advised 14.23 has exactly two numbers, so the
    # walk reads its line one number wide (the 14 line) and goes on to the
    # newest 14.x; the narrow same_version_line would have stopped at 14.23
    rows = {"CVE-A": [_arow("CVE-A", start="14.0", start_incl=1,
                            end="14.23", end_incl=0)]}
    all_rows = dict(rows)
    all_rows["CVE-B"] = [_arow("CVE-B", start="14.0", start_incl=1,
                               end="14.24", end_incl=0)]
    all_rows["CVE-C"] = [_arow("CVE-C", start="14.0", start_incl=1,
                               end="14.25", end_incl=0)]
    update, _near, _rep = service._repair_from_rows(
        rows, 1, "14.0", all_rows=all_rows,
    )
    assert update["version"] == "14.25"  # the walk crossed to the newest 14.x
    assert update["repairs"] == 1


# -------------------------------------------------- leaving the attacked line


def test_the_advice_leaves_the_line_when_it_is_attacked_there():
    # the update 2.0 has an urgent CVE of its own (CVE-U, the only one the
    # scorer names); a candidate in another line (3.0) still repairs the
    # affected CVE and has no urgent CVE of its own, so the advice leaves the
    # line for it. Without a scorer this step is skipped
    # and the update would stay at 2.0, attacked
    rows = {"CVE-A": [_arow("CVE-A", start="1.0", start_incl=1,
                            end="2.0", end_incl=0)]}
    all_rows = dict(rows)
    all_rows["CVE-U"] = [_arow("CVE-U", start="1.0", start_incl=1,
                               end="3.0", end_incl=0)]

    def scorer(ids):
        return [c for c in ids if c == "CVE-U"]

    update, _near, _rep = service._repair_from_rows(
        rows, 1, "1.0", all_rows=all_rows, own_scorer=scorer,
    )
    assert update["version"] == "3.0"  # left the line for a calm version
    assert update["repairs"] == 1
    assert update["own_urgent"] == 0
    # without the scorer the step is skipped: the update stays attacked
    plain, _near2, _rep2 = service._repair_from_rows(
        rows, 1, "1.0", all_rows=all_rows,
    )
    assert plain["version"] == "2.0"
    assert plain["own_urgent"] is None


# ------------------------------------- the near's next real version in its line


def test_the_near_reads_its_next_real_version_in_its_line():
    # the near stays in the 9.20 line: the inclusive end 9.20.24 is a
    # "later than" candidate, and the next real version above it (9.21.0) is
    # in another line, so the near has no next real version in its line: its
    # own is null and the count is the "just past" judgement. The update
    # reads 9.21.0 too, and the candidate 9.22.0 repairs
    # more, so the update leaves the 9.20 line and the two differ
    rows = {
        "CVE-A": [_arow("CVE-A", start="9.0", start_incl=1,
                        end="9.20.24", end_incl=1)],
        "CVE-C": [_arow("CVE-C", start="9.0", start_incl=1,
                        end="9.22.0", end_incl=0)],
    }
    all_rows = dict(rows)
    all_rows["CVE-B"] = [_arow("CVE-B", version="9.21.0")]
    all_texts = service.named_version_texts(
        row for rws in all_rows.values() for row in rws
    )
    update, near, _rep = service._repair_from_rows(
        rows, 2, "9.20.0", all_rows=all_rows, all_texts=all_texts,
    )
    assert near["version"] == "9.20.24"
    assert near["later_than"] is True
    assert near["repairs"] == 1
    assert near["own"] is None  # no next real version in the 9.20 line
    assert update["version"] == "9.22.0"


def test_near_equal_to_update_stays_null_after_the_walk():
    # the one candidate is the update and the near; both walks stop at it
    # (nothing affects it) and the near stays null
    rows = {"CVE-1": [_arow("CVE-1", start="9.0.0", start_incl=1,
                            end="9.0.1", end_incl=0)]}
    update, near, _rep = service._repair_from_rows(rows, 1, "9.0.0")
    assert update["version"] == "9.0.1"
    assert near is None


# ---------------------------------------------------- the slow, simple comparison


def _slow_repair(rows_by_cve, of, version):
    """The update and the near the slow, simple way: every candidate judged
    by hand against every row - no difference array, no estimate, no
    pruning. The same rule as `service._repair_from_rows` over the affected
    rows alone (no all_rows, no own_scorer, so the leave-the-line step is
    skipped), written out long hand: the next real version of a "later than"
    candidate (from anywhere for the update, in the system's line for the
    near), the another-product's-numbering tiers, the wide line of the
    update walk and the walks included."""
    from cveque_lib import versions as v

    text = v.normalize_version(version)
    if of == 0 or not rows_by_cve:
        return None, None

    # the version texts the rows name anywhere, for the next real version
    texts = set()
    for rows in rows_by_cve.values():
        for row in rows:
            for field in ("version", "start", "end"):
                value = row.get(field)
                value = value.strip() if isinstance(value, str) else ""
                if value and value not in ("", "*", "-"):
                    texts.add(value)

    # the candidates: the ends above the version, in the same numbering
    ends_excl = set()
    ends_incl = set()
    for rows in rows_by_cve.values():
        for row in rows:
            end = row.get("end")
            end = end.strip() if isinstance(end, str) else ""
            if not end:
                continue
            if text is not None:
                if v._compare(end, text) != 1:
                    continue
                if v.other_numbering(end, text):
                    continue
            (ends_incl if row.get("end_incl") else ends_excl).add(end)
    # an inclusive end is a real version: a candidate at itself too
    candidates = (
        [(e, False)
         for e in sorted(ends_excl | ends_incl, key=service._VERSION_SORT)]
        + [(e, True) for e in sorted(ends_incl, key=service._VERSION_SORT)]
    )

    def next_real(above, in_line):
        """The lowest text above `above`; from anywhere, or in the version
        line of the system's version when `in_line`; None when there is
        none."""
        best = None
        for t in texts:
            if v._compare(t, above) != 1:
                continue
            if text is not None:
                if in_line:
                    if not v.same_version_line(t, text):
                        continue
                elif v.other_numbering(t, text):
                    continue
            if best is None or v._compare(t, best) == -1:
                best = t
        return best

    def judge_one(cand, past):
        """(repairs, maybe, ids) over the affected CVEs, every row judged
        by hand at `cand` (`past` judges a version just past it)."""
        repairs = maybe = 0
        ids = set()
        for cve, rows in rows_by_cve.items():
            # the rows carry no product number here: one set for them all
            precise = service._exact_versions(rows).get(None)
            best = None
            for row in rows:
                judged = v.judge(row, cand, precise, past=past)
                best = judged if best is None else v.better(best, judged)
            verdict = v.NO if best is None else best.verdict
            if verdict == v.NO:
                repairs += 1
                ids.add(cve)
            elif verdict == v.MAYBE:
                maybe += 1
        return repairs, maybe, ids

    def judge_at(cand, later, next_v):
        """The judgment of one candidate, the worse of the two for a
        "later than" one with a next real version."""
        if not later:
            return judge_one(cand, False)
        rep, may, ids = judge_one(cand, True)
        if next_v is None:
            return rep, may, ids
        rep_n, may_n, ids_n = judge_one(next_v, False)
        if rep_n < rep or (rep_n == rep and may_n > may):
            return rep_n, may_n, ids & ids_n
        return rep, may, ids & ids_n

    def affected_at(at, past):
        """{cve: rows} judged affected at `at`, by hand: a CVE is affected
        when any of its rows is."""
        out = {}
        for cve, rows in rows_by_cve.items():
            for row in rows:
                if v.judge(row, at, past=past).verdict == v.AFFECTED:
                    out[cve] = rows
                    break
        return out

    def own_of(cand, later, next_v):
        """How many of these rows judge affected at the version the
        candidate stands for."""
        if later:
            eff, past = (next_v, False) if next_v else (cand, True)
        else:
            eff, past = cand, False
        return len(affected_at(eff, past))

    def lower_version(cand, later, other, other_later):
        """The lower of the two candidates by the answer's order."""
        found = v._compare(cand, other)
        if found is not None and found != 0:
            return found < 0
        if found == 0:
            return (not later) and bool(other_later)
        return False

    def pick_tier(tier, in_line):
        """The best of one tier, every candidate judged by hand; equal on
        repairs and maybes, the lowest version wins (the walk takes care of
        the own CVEs). `in_line` reads the next real
        version of a "later than" candidate in the system's line (the
        near)."""
        scored = []
        for cand, later in tier:
            next_v = next_real(cand, in_line) if later else None
            rep, may, _ids = judge_at(cand, later, next_v)
            if rep == 0:
                continue
            scored.append((rep, may, cand, later, next_v))
        if not scored:
            return None
        top_rep = max(s[0] for s in scored)
        tied = [s for s in scored if s[0] == top_rep]
        top_may = min(s[1] for s in tied)
        tied = [s for s in tied if s[1] == top_may]
        best = tied[0]
        for s in tied[1:]:
            if lower_version(s[2], s[3], best[2], best[3]):
                best = s
        return best

    def walk(chosen, line, follow, wide, in_line):
        """The slow walk: the CVEs that affect the advised version, their
        candidates in the line, the one that repairs the most of them, and
        the guard; at most 8 steps, a candidate seen before stops it.
        `wide` reads a two-number version one number wide (the update's
        walk); `in_line` reads the next real version of a "later than"
        candidate in the system's line (the near's walk)."""
        rep, may, cand, later, next_v = chosen
        line_check = v.same_walk_line if wide else v.same_version_line
        seen = {(cand, later)}
        for _ in range(8):
            if later:
                eff, past = (next_v, False) if next_v else (cand, True)
            else:
                eff, past = cand, False
            affected = affected_at(eff, past)
            if not affected:
                break
            excl = set()
            incl = set()
            for rows in affected.values():
                for row in rows:
                    end = row.get("end")
                    end = end.strip() if isinstance(end, str) else ""
                    if not end or v._compare(end, eff) != 1:
                        continue
                    if v.other_numbering(end, eff):
                        continue
                    (incl if row.get("end_incl") else excl).add(end)
            cands = [(e, False) for e in excl] + [(e, True) for e in incl]
            cands = [
                (e, l) for e, l in cands
                if line_check(e, line)
                and not v.foreign_numbering(e, text)
            ]
            if not cands:
                break
            scored = []
            for e, l in cands:
                next_v2 = next_real(e, in_line) if l else None
                r2, m2, _ids = judge_at(e, l, next_v2)
                scored.append((r2, m2, e, l, next_v2))
            top_rep = max(s[0] for s in scored)
            top_may = min(s[1] for s in scored if s[0] == top_rep)
            top = [s for s in scored if s[0] == top_rep and s[1] == top_may]
            step = top[0]
            for s in top[1:]:
                if lower_version(s[2], s[3], step[2], step[3]):
                    step = s
            g_rep, g_may, _ids = judge_at(step[2], step[3], step[4])
            if g_rep < rep or g_may > may:
                break
            if (step[2], step[3]) in seen:
                break
            seen.add((step[2], step[3]))
            rep, may = g_rep, g_may
            cand, later, next_v = step[2], step[3], step[4]
            if follow:
                line = cand
        return (rep, may, cand, later, next_v)

    def final_answer(chosen):
        rep, may, cand, later, next_v = chosen
        if later and next_v is None:
            own = None
        else:
            own = own_of(cand, later, next_v)
        return {"version": cand, "later_than": later, "repairs": rep,
                "maybe": may, "of": of, "own": own, "own_urgent": None}

    normal = [c for c in candidates if not v.foreign_numbering(c[0], text)]
    foreign = [c for c in candidates if v.foreign_numbering(c[0], text)]
    chosen = pick_tier(normal, False)
    if chosen is None:
        chosen = pick_tier(foreign, False)
    if chosen is None:
        return None, None
    update = walk(chosen, chosen[2], True, True, False)
    near_chosen = None
    if text is not None:
        in_line = [c for c in candidates if v.same_version_line(c[0], text)]
        near_normal = [
            c for c in in_line if not v.foreign_numbering(c[0], text)
        ]
        near_foreign = [
            c for c in in_line if v.foreign_numbering(c[0], text)
        ]
        near_chosen = pick_tier(near_normal, True)
        if near_chosen is None:
            near_chosen = pick_tier(near_foreign, True)
    near = None if near_chosen is None else walk(
        near_chosen, text, False, False, True
    )
    if (
        near is not None
        and update is not None
        and v._compare(near[2], update[2]) == 0
        and near[3] == update[3]
    ):
        near = None
    return final_answer(update), (None if near is None else final_answer(near))


def _made_up_product(rng):
    """One made-up product: {cve: [row, ...]} and a version, built with
    the fixed seed. The rows are odd on purpose: ranges, exact versions,
    inclusive ends, a platform row and foreign numberings."""
    pool = ["1.0", "1.1", "1.2", "2.0", "2.1", "9.0.0", "9.1.0",
            "9.2.2403.100", "10.0.26100", "10.0.26100.2314", "3.5.1"]
    rows_by_cve = {}
    for i in range(rng.randint(1, 4)):
        cve = f"CVE-{i}"
        roll = rng.random()
        if roll < 0.2:
            rows_by_cve[cve] = [_arow(cve, version=rng.choice(pool))]
        elif roll < 0.3:
            rows_by_cve[cve] = [
                _arow(cve, version=rng.choice(pool), platform=1)
            ]
        else:
            start = rng.choice(pool)
            end = rng.choice(pool)
            rows_by_cve[cve] = [
                _arow(cve, start=start, start_incl=rng.randint(0, 1),
                      end=end, end_incl=rng.randint(0, 1))
            ]
    version = rng.choice(pool + [None])
    return rows_by_cve, version


def test_the_answer_agrees_with_the_slow_simple_one():
    """300 made-up products: the fast rule (the difference array, the
    estimate, the pruning) gives the same update and near as the slow,
    simple one (every candidate judged by hand), counts and own counts
    included."""
    rng = random.Random(57)
    for index in range(300):
        rows_by_cve, version = _made_up_product(rng)
        of = len(rows_by_cve)
        text = versions.normalize_version(version)
        update, near, _rep = service._repair_from_rows(
            rows_by_cve, of, text,
        )
        slow_update, slow_near = _slow_repair(rows_by_cve, of, text)
        where = (index, rows_by_cve, version)
        assert (update is None) == (slow_update is None), where
        if update is not None:
            assert update == slow_update, where
        assert (near is None) == (slow_near is None), where
        if near is not None:
            assert near == slow_near, where


# --- the same answer in every run -----------------------------------------


def test_two_spellings_of_one_version_are_read_in_text_order():
    # "4.24.11M" and "4.24.11m" are one version to the version order; which
    # one an answer names must not depend on the order of a set or of the rows
    rows = [
        _arow("CVE-A", end="4.24.11m", end_incl=1),
        _arow("CVE-B", end="4.24.11M", end_incl=1),
        _arow("CVE-C", version="4.24.10"),
    ]
    for given in (rows, rows[::-1]):
        by_cve = {row["cve"]: [row] for row in given}
        assert service.named_version_texts(given) == [
            "4.24.10", "4.24.11M", "4.24.11m",
        ]
        _excl, incl = service._repair_candidates(by_cve, "4.24.9")
        assert incl == ["4.24.11M", "4.24.11m"]
        update, _near, _rep = service._repair_from_rows(
            by_cve, 3, "4.24.9",
        )
        assert update["version"] == "4.24.11M"
