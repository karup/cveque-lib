"""The library's errors: a code and a message, and never an HTTP status.

The API maps each code to a status; the library knows nothing of HTTP. The
message never contains anything the user sent (a CVE list, a product name),
so it is safe to show.
"""

# The error codes of the API contract. The API turns each into a status.
CODES = frozenset({
    "validation",
    "too_many_cves",
    "too_many_results",
    "not_found",
    "no_data",
    "internal",
})


class LibraryError(Exception):
    """One error of the contract: a ``code`` and a safe ``message``.

    ``code`` is one of :data:`CODES`; the API maps it to a status number.
    The message never quotes what the user sent.
    """

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message