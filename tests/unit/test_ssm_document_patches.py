"""Manual patch constraints on AWS::SSM::Document."""

from __future__ import annotations

import json

import pytest
from jsonschema import Draft7Validator, validators

from cfn_schemas.assembly import apply_patches, translate_custom_keywords

from .test_manual_patches import _load_manual, _regex_pattern

Validator = validators.extend(Draft7Validator, {"pattern": _regex_pattern})

_STR = {"type": "string"}


def _obj(**props):
    return {"type": "object", "properties": props}


def _list(item):
    return {"type": "array", "items": item}


def _errors(base, resource_dir, instance):
    patched = apply_patches(json.loads(json.dumps(base)), _load_manual(resource_dir))
    return list(Validator(translate_custom_keywords(patched)).iter_errors(instance))


DOCUMENT = _obj(
    Content={"type": ["object", "string"]},
    DocumentFormat=_STR,
    DocumentType=_STR,
    Name=_STR,
    Requires=_list(_obj(Name=_STR)),
)
CALENDAR = "BEGIN:VCALENDAR\r\nEND:VCALENDAR\r\n"


def _step(name="run"):
    return {"name": name, "action": "aws:sleep", "inputs": {"Duration": "PT1S"}}


def _content(version, *steps, **content):
    body = {"schemaVersion": version, **content}
    if steps:
        body["mainSteps"] = list(steps)
    return body


RUNTIME_CONFIG = {"aws:runShellScript": {"properties": []}}
COMMAND = _content("2.2", _step())
AUTOMATION = _content("0.3", _step())


def _doc(content, document_type=None, **props):
    if document_type:
        props["DocumentType"] = document_type
    return {"Content": content, **props}


@pytest.mark.parametrize(
    "props",
    [
        pytest.param(_doc(COMMAND, "Command", Name="awspfesv-ok"), id="command"),
        pytest.param(_doc(json.dumps(COMMAND), "Command"), id="content as a string"),
        pytest.param(_doc(json.dumps(COMMAND)), id="content as a string without type"),
        pytest.param(_doc(AUTOMATION, "Automation"), id="automation"),
        pytest.param(_doc(_content("0.3", _step("1_a"), _step("1_A")), "Automation"), id="names"),
        pytest.param(_doc(_content("1.2", runtimeConfig=RUNTIME_CONFIG)), id="1.2 without type"),
        pytest.param(
            _doc(_content("1.2", runtimeConfig=RUNTIME_CONFIG), "Command"), id="1.2 command"
        ),
        pytest.param(_doc(_content("2.0", _step()), "Command"), id="2.0 command"),
        pytest.param(_doc(_content("1.0", inputs={}), "Session"), id="session"),
        pytest.param(_doc(CALENDAR, "ChangeCalendar", DocumentFormat="TEXT"), id="calendar"),
        pytest.param(
            _doc({"key": "v"}, "ApplicationConfiguration", Requires=[{"Name": "schema"}]),
            id="application configuration",
        ),
    ],
)
def test_document_valid(props):
    assert _errors(DOCUMENT, "aws_ssm_document", props) == []


@pytest.mark.parametrize(
    "props",
    [
        # Invalid document name aws-cdkpf-probe
        pytest.param(_doc(COMMAND, "Command", Name="aws-x"), id="aws- name"),
        pytest.param(_doc(COMMAND, "Command", Name="AWS-x"), id="AWS- name"),
        pytest.param(_doc(COMMAND, "Command", Name="amazon-x"), id="amazon name"),
        pytest.param(_doc(COMMAND, "Command", Name="amzn-x"), id="amzn name"),
        # Document type is required for schema version 2.2
        pytest.param(_doc(COMMAND), id="2.2 without type"),
        pytest.param(_doc(_content("2.0", _step())), id="2.0 without type"),
        # 2.2 is not a valid schema version for Automation document type
        pytest.param(_doc(COMMAND, "Automation"), id="2.2 automation"),
        pytest.param(_doc(_content("1.2", _step()), "Automation"), id="1.2 automation"),
        pytest.param(_doc(COMMAND, "Session"), id="2.2 session"),
        # 0.3 is not a valid schema version for Command document type
        pytest.param(_doc(AUTOMATION), id="0.3 without type"),
        pytest.param(_doc(AUTOMATION, "Command"), id="0.3 command"),
        # Document format 'JSON' is not supported.
        pytest.param(_doc(CALENDAR, "ChangeCalendar"), id="calendar without format"),
        pytest.param(_doc(CALENDAR, "ChangeCalendar", DocumentFormat="YAML"), id="yaml calendar"),
        # Invalid document format: TEXT
        pytest.param(_doc(COMMAND, "Command", DocumentFormat="TEXT"), id="text command"),
        pytest.param(_doc(AUTOMATION, "Automation", DocumentFormat="TEXT"), id="text automation"),
        # DocumentRequires cannot be empty when creating a document of type
        # ApplicationConfiguration
        pytest.param(_doc({"key": "v"}, "ApplicationConfiguration"), id="no requires"),
        # Missing "mainSteps" in the document.
        pytest.param(_doc(_content("2.2"), "Command"), id="command without steps"),
        pytest.param(_doc(_content("0.3"), "Automation"), id="automation without steps"),
        # Unknown property "runtimeConfig".
        pytest.param(
            _doc(_content("2.2", _step(), runtimeConfig=RUNTIME_CONFIG), "Command"),
            id="2.2 with runtimeConfig",
        ),
        # Missing "runtimeConfig" in the document.
        pytest.param(_doc(_content("1.2"), "Command"), id="1.2 without runtimeConfig"),
        # Missing "name" in step detail.
        pytest.param(
            _doc(_content("2.2", {"action": "aws:runShellScript"}), "Command"),
            id="step without name",
        ),
        # Missing "action" in step detail.
        pytest.param(_doc(_content("2.2", {"name": "run"}), "Command"), id="step without action"),
        # StepName: run-1 is invalid.
        pytest.param(_doc(_content("2.2", _step("run-1")), "Command"), id="step name"),
        pytest.param(_doc(_content("0.3", _step("s-1")), "Automation"), id="automation step name"),
    ],
)
def test_document_invalid(props):
    assert _errors(DOCUMENT, "aws_ssm_document", props)


# Duplicate step names found in mainSteps of the document.
def test_document_step_names_are_unique():
    rules = next(p for p in _load_manual("aws_ssm_document") if p["path"] == "/allOf")["value"]
    contents = [rule["then"].get("properties", {}).get("Content", {}) for rule in rules]
    steps = [c["properties"]["mainSteps"] for c in contents if "mainSteps" in c.get("required", [])]
    assert [s["uniqueKeys"] for s in steps] == [["name"], ["name"]]
