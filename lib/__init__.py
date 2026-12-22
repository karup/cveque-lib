# The lib project root. The __init__.py makes lib.tests a package, so the
# two test suites can hold files of the same name (test_boundaries.py in
# both) without pytest import collisions. Nothing here is shipped: the
# package is cve_prioritizer_lib, under src/.