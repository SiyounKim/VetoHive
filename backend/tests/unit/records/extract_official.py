"""Makes ``official.json``: what the providers' published API descriptions say about the objects and
operations that ``honeybee.records`` and the mock services use. Run it again for a newer version::

    python -m tests.unit.records.extract_official <stripe/openapi> <intercom/intercom-openapi>

with the two repositories checked out at the commits to describe. The descriptions are under the MIT
licence (``NOTICE.txt``). Nothing here talks to a provider.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

import yaml

OUT = Path(__file__).with_name("official.json")
DEPTH = 3  # how far nested objects are described; anything deeper may be anything


class Description:
    def __init__(self, repository: Path, file: str) -> None:
        self.file = file
        raw = (repository / file).read_text()
        self.document: dict[str, Any] = json.loads(raw) if file.endswith(".json") else yaml.safe_load(raw)
        git = ["git", "-C", str(repository), "log", "-1", "--format=%H %cs"]
        self.commit, self.date = subprocess.run(  # noqa: S603 - fixed arguments
            git, check=True, capture_output=True, text=True
        ).stdout.split()

    def resolve(self, schema: dict[str, Any]) -> dict[str, Any]:
        while "$ref" in schema:
            node: Any = self.document
            for part in schema["$ref"].removeprefix("#/").split("/"):
                node = node[part]
            schema = node
        return schema

    def json_schema(self, schema: dict[str, Any], depth: int = DEPTH) -> dict[str, Any]:
        """OpenAPI 3.0 as JSON Schema, with the parts that matter for whether an object fits."""
        schema = self.resolve(schema)
        choices = schema.get("anyOf") or schema.get("oneOf")
        out: dict[str, Any] = {}
        if choices:
            out["anyOf"] = [self.json_schema(c, depth - 1) for c in choices]
        elif "type" in schema:
            out["type"] = schema["type"]
            if "enum" in schema:
                out["enum"] = [v for v in schema["enum"] if v is not None]
            if schema["type"] == "object" and "properties" in schema and depth > 0:
                out["properties"] = {
                    name: self.json_schema(value, depth - 1) for name, value in schema["properties"].items()
                }
                out["required"] = schema.get("required", [])
            if schema["type"] == "array" and depth > 0:
                out["items"] = self.json_schema(schema.get("items", {}), depth - 1)
        if schema.get("nullable") and out:
            return {"anyOf": [out, {"type": "null"}]}
        return out

    def operation(self, method: str, path: str) -> dict[str, Any]:
        found = self.document["paths"][path][method]
        out: dict[str, Any] = {
            "parameters": sorted(self.resolve(p)["name"] for p in found.get("parameters", [])),
            "responses": sorted(found["responses"]),
        }
        for media, content in found.get("requestBody", {}).get("content", {}).items():
            schema = self.resolve(content["schema"])
            parts = [schema, *(self.resolve(part) for part in schema.get("allOf", []))]
            fields = {name for part in parts for name in part.get("properties", {})}
            out["body"] = {"media": media, "fields": sorted(fields)}
        # Which permission it takes, where the description says so: "Requires the `...` OAuth scope."
        scopes = re.findall(r"Requires the ([^\n]*) OAuth scope", found.get("description", ""))
        if scopes:
            out["scopes"] = re.findall(r"`(\w+)`", scopes[0])
        return out


def stripe(repository: Path) -> dict[str, Any]:
    spec = Description(repository, "openapi/spec3.json")
    schemas = spec.document["components"]["schemas"]
    examples = json.loads((repository / "openapi/fixtures3.json").read_text())["resources"]
    return {
        "source": f"github.com/stripe/openapi, {spec.file}",
        "commit": spec.commit,
        "date": spec.date,
        "version": spec.document["info"]["version"],
        "server": spec.document["servers"][0]["url"],
        "schemas": {n: spec.json_schema(schemas[n]) for n in ("charge", "payment_intent", "refund", "error")},
        "expandable": {n: schemas[n]["x-expandableFields"] for n in ("charge", "payment_intent")},
        "examples": {n: examples[n] for n in ("charge", "payment_intent", "refund")},
        "operations": {
            f"{method.upper()} {path}": spec.operation(method, path)
            for method, path in (
                ("get", "/v1/charges/{charge}"),
                ("get", "/v1/payment_intents/{intent}"),
                ("get", "/v1/refunds"),
                ("post", "/v1/refunds"),
                ("post", "/v1/payment_intents"),  # this and the next one: only to set up the sandbox tests
                ("post", "/v1/customers"),
            )
        },
    }


def intercom(repository: Path) -> dict[str, Any]:
    spec = Description(repository, "descriptions/2.19/api.intercom.io.yaml")
    get = spec.document["paths"]["/tickets/{ticket_id}"]["get"]

    def examples(operation: dict[str, Any]) -> dict[str, Any]:
        found = {}
        for status, response in operation["responses"].items():
            for content in response.get("content", {}).values():
                for example in content.get("examples", {}).values():
                    found.setdefault(status, example["value"])
        return found

    changed = spec.document["paths"]["/tickets/{ticket_id}"]["put"]
    return {
        "source": f"github.com/intercom/intercom-openapi, {spec.file}",
        "commit": spec.commit,
        "date": spec.date,
        "version": spec.document["info"]["version"],
        "servers": [s["url"] for s in spec.document["servers"]],
        "schemas": {"ticket": spec.json_schema(spec.document["components"]["schemas"]["ticket"], 5)},
        "examples": {"get": examples(get), "put": examples(changed)},
        "operations": {
            f"{method.upper()} {path}": spec.operation(method, path)
            for method, path in (
                ("get", "/tickets/{ticket_id}"),
                ("put", "/tickets/{ticket_id}"),
                ("get", "/me"),  # this and the next ones: only to set up the sandbox tests
                ("post", "/contacts"),
                ("post", "/tickets"),
            )
        },
    }


if __name__ == "__main__":
    result = {"stripe": stripe(Path(sys.argv[1])), "intercom": intercom(Path(sys.argv[2]))}
    OUT.write_text(json.dumps(result, indent=1, sort_keys=True, default=str) + "\n")
    print(f"{OUT}: {OUT.stat().st_size} bytes")
