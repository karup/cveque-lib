"""What a product or a package is: the kinds, the jobs and the names.

The data lives in ``environment/places.json`` (the kinds, the jobs, the
role map and the name exceptions) and the products of
``environment/entities.json`` give a product its kind through its role.
``Places.place()`` answers what a product is; ``Places.product_name()``
gives the display name the contract shows. The patterns are compiled once
when the data loads; the checker of ``environment.py`` has already seen
that they compile.
"""

import re


def _whole_words(pattern, text, limit):
    """The first match of a pattern in the first `limit` characters of a
    sentence that starts and ends at a word, or None. A name inside a
    longer word is another word: "crafted" is not Craft, "Unified" is not
    Unifi. A plural s may follow ("routers")."""
    for match in pattern.finditer(text[:limit]):
        start, end = match.span()
        if start and text[start - 1].isalnum() and text[start].isalnum():
            continue
        rest = text[end:end + 2]
        if rest[:1].isalnum() and text[end - 1].isalnum() and not (
            rest[0] == "s" and not rest[1:].isalnum()
        ):
            continue
        return match.group(0)
    return None


class Places:
    """The compiled places data of one environment."""

    def __init__(self, places_data, products):
        places_data = places_data if isinstance(places_data, dict) else {}
        self._kinds = self._compile(places_data.get("kinds"))
        self._jobs = self._compile(places_data.get("jobs"))
        roles = places_data.get("roles")
        self._roles = roles if isinstance(roles, dict) else {}
        names = places_data.get("names")
        self._names = names if isinstance(names, dict) else {}
        # the products of entities.json: a name or a CPE name to its role
        self._by_name = {}
        self._by_cpe = {}
        for product in products if isinstance(products, list) else []:
            if not isinstance(product, dict):
                continue
            role = product.get("role")
            name = product.get("name")
            if isinstance(name, str) and name:
                self._by_name.setdefault(name.lower(), role)
            cpe_list = product.get("cpe")
            for cpe in cpe_list if isinstance(cpe_list, list) else []:
                if isinstance(cpe, str) and cpe:
                    self._by_cpe.setdefault(cpe.lower(), role)

    @staticmethod
    def _compile(rows):
        """[(id, compiled pattern)] of one table; a broken pattern is
        skipped (the checker reported it)."""
        compiled = []
        for row in rows if isinstance(rows, list) else []:
            if not isinstance(row, dict):
                continue
            row_id = row.get("id")
            if not isinstance(row_id, str):
                continue
            patterns = row.get("patterns")
            for pattern in patterns if isinstance(patterns, list) else []:
                if not isinstance(pattern, str):
                    continue
                try:
                    compiled.append((row_id, re.compile(pattern, re.I)))
                except re.error:
                    continue
        return compiled

    def place(self, product, packages, text, cpe=None):
        """(kind, matched text) a product with these packages is, or
        (None, None). The order: the products of entities.json first (a
        product there has the kind of its role), then the product against
        the kinds, the packages against the jobs and the kinds, the
        product against the jobs, "lib" when there are packages, and
        finally the first 150 characters of the description against the
        kinds, whole words only. The description never makes something a library with a
        job: a kind is what the product is, not where someone put it.
        Null is an honest answer."""
        # the entities go first: a product there has the kind of its role
        role = None
        if cpe:
            role = self._by_cpe.get(cpe.lower())
        if role is None and product:
            role = self._by_name.get(product.lower())
        if role is not None:
            kind = self._roles.get(role)
            if isinstance(kind, str) and kind:
                return kind, None
        # the patterns, in the order the task names them
        package_list = [p for p in packages if isinstance(p, str) and p] \
            if isinstance(packages, list) else []
        for table, hays in (
            (self._kinds, [product] if product else []),
            (self._jobs, package_list),
            (self._kinds, package_list),
            (self._jobs, [product] if product else []),
        ):
            for hay in hays:
                for row_id, pattern in table:
                    match = pattern.search(hay)
                    if match:
                        return row_id, match.group(0)
        if package_list:
            return "lib", package_list[0]
        # the description: a kind, never a job
        if isinstance(text, str) and text:
            for row_id, pattern in self._kinds:
                hit = _whole_words(pattern, text, 150)
                if hit:
                    return row_id, hit
        return None, None

    def product_name(self, kev_vendor, kev_product, cve_vendor, cve_product):
        """The display name of a CVE's product.

        The exceptions of the names table come first, keyed by the lower
        case "vendor product". Then the KEV fields: "Multiple Products"
        gives the vendor alone; a product that starts with the vendor (or
        the other way round) is not doubled, so "PHP Group" with "PHP" is
        "PHP". Without a KEV vendor the product, else the vendor, with
        every word capitalized; "No product named" when there is neither.
        """
        if kev_vendor:
            vendor, product = kev_vendor, kev_product or ""
        else:
            vendor, product = cve_vendor, cve_product
        if vendor and product:
            hit = self._names.get(f"{vendor} {product}".lower())
            if isinstance(hit, str) and hit:
                return hit
        if kev_vendor:
            item = kev_product or ""
            if item == "Multiple Products":
                return kev_vendor
            if not item:
                return kev_vendor
            if item.lower().startswith(kev_vendor.lower()) or (
                kev_vendor.lower().startswith(item.lower())
            ):
                return item  # not doubled
            return f"{kev_vendor} {item}"
        text = cve_product or cve_vendor or ""
        if not text:
            return "No product named"
        return " ".join(
            word.capitalize() for word in text.replace("_", " ").split()
        )
