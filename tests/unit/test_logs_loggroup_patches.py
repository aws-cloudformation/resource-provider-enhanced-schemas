"""Manual patch constraints on AWS::Logs::LogGroup and AWS::Logs::Transformer."""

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


LOG_GROUP = _obj(
    DataProtectionPolicy={"type": "object"},
    FieldIndexPolicies=_list({"type": "object"}),
    LogGroupName=_STR,
)
EMAIL = "arn:aws:dataprotection::aws:data-identifier/EmailAddress"


def _statement(operation, ids):
    settings = {"Audit": {"FindingsDestination": {}}, "Deidentify": {"MaskConfig": {}}}
    return {"DataIdentifier": ids, "Operation": {operation: settings[operation]}}


def _policy(ids=(EMAIL,), **props):
    statements = [_statement("Audit", list(ids)), _statement("Deidentify", list(ids))]
    policy = {"Version": "2021-06-01", "Statement": statements, **props}
    return {"DataProtectionPolicy": policy}


def _index(**policy):
    return {"FieldIndexPolicies": [policy]}


@pytest.mark.parametrize(
    "props",
    [
        pytest.param({"LogGroupName": "/aws/lambda/f"}, id="/aws/ name"),
        pytest.param({"LogGroupName": "awscdk-x"}, id="aws without a slash"),
        pytest.param(_index(Fields=["requestId"]), id="one field"),
        pytest.param(_index(Fields=["f" * 100]), id="100 characters"),
        pytest.param(
            _index(Fields=[], FieldsV2={"traceId": {"type": "FIELD_INDEX"}}), id="FieldsV2 only"
        ),
        pytest.param(_policy(), id="data protection"),
        pytest.param(
            _policy(
                [EMAIL, "EmployeeId"],
                Configuration={"CustomDataIdentifier": [{"Name": "EmployeeId", "Regex": "E-1"}]},
            ),
            id="custom data identifier",
        ),
    ],
)
def test_log_group_valid(props):
    assert _errors(LOG_GROUP, "aws_logs_loggroup", props) == []


@pytest.mark.parametrize(
    "props",
    [
        # Log groups starting with AWS/ are reserved for AWS.
        pytest.param({"LogGroupName": "aws/x"}, id="aws/ name"),
        pytest.param({"LogGroupName": "AWS/x"}, id="AWS/ name"),
        pytest.param({"LogGroupName": "Aws/x"}, id="Aws/ name"),
        # Policy document should contain at least 1 field.
        pytest.param(_index(Fields=[]), id="empty fields"),
        pytest.param(_index(), id="no fields"),
        # Policy document should not contain field name(s) longer than 100 characters.
        pytest.param(_index(Fields=["f" * 101]), id="101 characters"),
        # Policy Version must be 2021-06-01
        pytest.param(_policy(Version="2012-10-17"), id="IAM policy version"),
        # Policy Version is required
        pytest.param(
            {"DataProtectionPolicy": {"Statement": _policy()["DataProtectionPolicy"]["Statement"]}},
            id="no policy version",
        ),
        # Policy can only have two statements. One for Audit Operation and one for
        # Deidentify Operation
        pytest.param(_policy(Statement=[_statement("Audit", [EMAIL])]), id="one statement"),
        # EmailAddress is not a valid Data Identifier
        pytest.param(_policy(["EmailAddress"]), id="bare data identifier"),
        # MaskWith is not a valid field
        pytest.param(
            _policy(
                Statement=[
                    _statement("Audit", [EMAIL]),
                    {
                        "DataIdentifier": [EMAIL],
                        "Operation": {"Deidentify": {"MaskConfig": {"MaskWith": "*"}}},
                    },
                ]
            ),
            id="mask config",
        ),
    ],
)
def test_log_group_invalid(props):
    assert _errors(LOG_GROUP, "aws_logs_loggroup", props)


TRANSFORMER = {
    **_obj(TransformerConfig=_list({"$ref": "#/definitions/Processor"})),
    "definitions": {
        "Processor": _obj(
            ListToMap=_obj(Flatten={"type": ["boolean", "string"]}, FlattenedElement=_STR)
        )
    },
}


@pytest.mark.parametrize(
    "list_to_map, valid",
    [
        pytest.param({}, True, id="no flatten"),
        pytest.param({"Flatten": False}, True, id="flatten false"),
        pytest.param({"Flatten": True, "FlattenedElement": "first"}, True, id="element"),
        # Field 'flattenedElement' should be set to either 'first' or 'last' when 'flatten'
        # is set to true
        pytest.param({"Flatten": True}, False, id="flatten without element"),
        pytest.param({"Flatten": "true"}, False, id="flatten as a string"),
        # Field 'flattenedElement' can only be used when 'flatten' is set to true
        pytest.param({"FlattenedElement": "first"}, False, id="element without flatten"),
        pytest.param(
            {"Flatten": False, "FlattenedElement": "first"}, False, id="element and flatten false"
        ),
    ],
)
def test_transformer(list_to_map, valid):
    props = {"TransformerConfig": [{"ListToMap": list_to_map}]}
    assert (_errors(TRANSFORMER, "aws_logs_transformer", props) == []) is valid
