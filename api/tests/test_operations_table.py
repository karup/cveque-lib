"""A new operation is one table entry plus one line in the route table.

GET /overview and layouts come with a later task; the operations table must
make them a small addition. This test adds one operation and takes it all
the way through: the library runs it, the API serves it with one line in
the route table, and its schema is valid JSON Schema for an MCP tool.
"""

import json

from fastapi.testclient import TestClient

from cve_prioritizer_serve import app as api
from cve_prioritizer_serve.settings import Settings as ApiSettings
from cve_prioritizer_lib import Library
from cve_prioritizer_lib import operations
from cve_prioritizer_lib.config import Settings as LibSettings

# The JSON Schema draft the schemas follow: a type per keyword, as used here.
_SCHEMA_TYPES = {"object", "array", "string", "number", "integer", "boolean"}


def _assert_valid_json_schema(schema, field_names):
    """The shape of the JSON Schema the operations emit, checked without a
    schema library: an object with one property per field, each a valid
    subschema, and no unknown required names."""
    assert schema["type"] == "object"
    assert schema["additionalProperties"] is False
    properties = schema["properties"]
    assert set(properties) == set(field_names)
    for name, subschema in properties.items():
        assert subschema["type"] in _SCHEMA_TYPES, name
        assert isinstance(subschema.get("description", ""), str), name
    for name in schema.get("required", []):
        assert name in properties, name


def test_a_test_operation_runs_from_the_library_and_the_api(tmp_path, monkeypatch):
    def ping(self, echo="pong"):
        return {"echo": echo}

    op = operations.Operation(
        "ping", "Echo a test value",
        (operations.Field("echo", "string", where="query",
                          help="The value to echo back"),),
        "ping",
    )
    monkeypatch.setattr(
        operations, "_BY_NAME", {**operations._BY_NAME, "ping": op}
    )
    monkeypatch.setattr(operations, "OPERATIONS", operations.OPERATIONS + (op,))
    monkeypatch.setattr(Library, "ping", ping, raising=False)

    # The library runs it; unknown fields are ignored, as always.
    lib = Library(LibSettings(data_dir=tmp_path))
    assert lib.run("ping", {}) == {"echo": "pong"}
    assert lib.run("ping", {"echo": "hi", "junk": 1}) == {"echo": "hi"}
    assert any(item.name == "ping" for item in lib.operations())

    # One line in the route table is all the API needs.
    monkeypatch.setattr(
        api, "ROUTES", api.ROUTES + ((("GET",), "/api/v1/ping", "ping"),)
    )
    settings = ApiSettings(lib=LibSettings(data_dir=tmp_path))
    app = api.create_app(settings)
    with TestClient(app) as client:
        assert client.get("/api/v1/ping").json() == {"echo": "pong"}
        assert client.get("/api/v1/ping?echo=hi").json() == {"echo": "hi"}

    # Its schema is valid JSON Schema, and JSON-serialisable as it stands.
    schema = op.json_schema()
    assert json.loads(json.dumps(schema)) == schema
    _assert_valid_json_schema(schema, {"echo"})
    assert schema["properties"]["echo"]["description"] == "The value to echo back"