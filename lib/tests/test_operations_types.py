"""Every operation answers wrong types with LibraryError("validation").

The library is used directly as well as through ``Library.run``; a value of
the wrong type used to raise ``AttributeError`` in a few places (``lib.cve(5)``,
a ``limit`` that is not a number). This walks the operations table: for
every field of every operation, a value of the wrong type gives a
validation error, never another exception. The checks happen before the
snapshot is opened, so no data is needed here. No network.
"""

import pytest

from cve_prioritizer_lib import Library, Settings
from cve_prioritizer_lib.errors import LibraryError
from cve_prioritizer_lib.operations import operations


class Wrong:
    """A value that is no type the library accepts: not text, no number,
    no bool, no list, no dict, not None."""


WRONG = Wrong()

# The smallest valid values the required fields need; every field is then
# replaced by the wrong one, one at a time.
BASE = {
    "health": {},
    "meta": {},
    "sources": {},
    "environment": {},
    "overview": {},
    "score": {"cves": ["CVE-2021-44228"]},
    "lookup": {"systems": [{"ref": "t1", "products": ["f5:nginx"]}]},
    "products": {"q": "ngin"},
    "cve": {"cve_id": "CVE-2021-44228"},
}


@pytest.fixture
def lib():
    # a data dir that holds nothing: the checks under test run before the
    # snapshot is opened, so no_data never comes up
    return Library(Settings(data_dir="definitely-not-here"))


def test_every_field_of_every_operation_rejects_a_wrong_type(lib):
    for op in operations():
        base = BASE[op.name]
        for field in op.fields:
            values = dict(base)
            values[field.name] = WRONG
            with pytest.raises(LibraryError) as excinfo:
                lib.run(op.name, values)
            assert excinfo.value.code == "validation", (
                f"{op.name}.{field.name}: {excinfo.value.code}"
            )


def test_the_wrong_type_is_never_an_attribute_error(lib):
    # the point of the task: a wrong type used to raise AttributeError
    for op in operations():
        for field in op.fields:
            values = dict(BASE[op.name])
            values[field.name] = WRONG
            try:
                lib.run(op.name, values)
            except LibraryError:
                continue
            except Exception as exc:  # noqa: BLE001 - the test fails here
                pytest.fail(
                    f"{op.name}.{field.name} raised {type(exc).__name__}: {exc}"
                )
            pytest.fail(f"{op.name}.{field.name} answered")


# ---------------------------------------------------------------- direct calls
# The methods called directly, the way another project uses the library.

def test_direct_calls_with_wrong_types(lib):
    with pytest.raises(LibraryError) as excinfo:
        lib.cve(5)
    assert excinfo.value.code == "validation"

    with pytest.raises(LibraryError):
        lib.cve(None)

    with pytest.raises(LibraryError):
        lib.cve(b"CVE-2021-44228")

    with pytest.raises(LibraryError):
        lib.products(q=5, limit=20)

    with pytest.raises(LibraryError):
        lib.products(q="ngin", limit=True)

    with pytest.raises(LibraryError):
        lib.products(q="ngin", limit=1.5)

    with pytest.raises(LibraryError):
        lib.products(q="ngin", limit=[])

    with pytest.raises(LibraryError):
        lib.overview(period=5)

    with pytest.raises(LibraryError):
        lib.score(cves=5)

    with pytest.raises(LibraryError):
        lib.score(cves=["CVE-2021-44228"], cvss_threshold=WRONG)

    with pytest.raises(LibraryError):
        lib.score(cves=["CVE-2021-44228"], metrics=WRONG)

    with pytest.raises(LibraryError):
        lib.score(cves=["CVE-2021-44228"], facts=WRONG)

    with pytest.raises(LibraryError):
        lib.lookup(systems=5)

    with pytest.raises(LibraryError):
        lib.lookup(
            systems=[{"ref": "t1", "products": ["f5:nginx"]}],
            epss_threshold=WRONG,
        )

    with pytest.raises(LibraryError):
        lib.lookup(
            systems=[{"ref": "t1", "products": ["f5:nginx"], "version": 5}],
        )


def test_a_number_as_text_still_works_the_query_way(lib):
    # a query string has nothing else: "20" is a valid limit, "5" a valid
    # threshold; the checks run before the snapshot, so the answer here is
    # no_data, not a validation error
    with pytest.raises(LibraryError) as excinfo:
        lib.products(q="ngin", limit="20")
    assert excinfo.value.code == "no_data"
    with pytest.raises(LibraryError) as excinfo:
        lib.score(
            cves=["CVE-2021-44228"], cvss_threshold="6.0", cvss_version="3"
        )
    assert excinfo.value.code == "no_data"