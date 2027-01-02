"""Manual patch constraints on AWS::DynamoDB::Table."""

from __future__ import annotations

import json

import pytest
from jsonschema import Draft7Validator, validators

from cfn_schemas.assembly import apply_patches, translate_custom_keywords

from .test_manual_patches import _load_manual, _regex_pattern

Validator = validators.extend(Draft7Validator, {"pattern": _regex_pattern})

_STR = {"type": "string"}
_INT = {"type": "integer"}
_BOOL = {"type": ["boolean", "string"]}
_JSON = {"type": ["object", "string"]}


def _obj(**props):
    return {"type": "object", "properties": props}


def _list(item):
    return {"type": "array", "items": item}


def _validator(base, resource_dir):
    patched = apply_patches(json.loads(json.dumps(base)), _load_manual(resource_dir))
    return Validator(translate_custom_keywords(patched))


def _errors(validator, instance):
    return list(validator.iter_errors(instance))


_ref = "#/definitions/"

# The parts of the registry schema that the patches touch.
TABLE = {
    **_obj(
        BillingMode=_STR,
        GlobalSecondaryIndexes=_list({"$ref": _ref + "GlobalSecondaryIndex"}),
        ImportSourceSpecification={"$ref": _ref + "ImportSourceSpecification"},
        LocalSecondaryIndexes=_list({"$ref": _ref + "LocalSecondaryIndex"}),
        OnDemandThroughput={"type": "object"},
        PointInTimeRecoverySpecification={"$ref": _ref + "PointInTimeRecoverySpecification"},
        SSESpecification={"$ref": _ref + "SSESpecification"},
        TableName=_STR,
        TimeToLiveSpecification={"$ref": _ref + "TimeToLiveSpecification"},
    ),
    "definitions": {
        "Csv": _obj(Delimiter=_STR),
        "GlobalSecondaryIndex": _obj(IndexName=_STR, Projection={"type": "object"}),
        "ImportSourceSpecification": _obj(
            InputFormat=_STR, InputFormatOptions=_obj(Csv={"$ref": _ref + "Csv"})
        ),
        "LocalSecondaryIndex": _obj(IndexName=_STR, Projection={"type": "object"}),
        "PointInTimeRecoverySpecification": _obj(
            PointInTimeRecoveryEnabled=_BOOL, RecoveryPeriodInDays=_INT
        ),
        "SSESpecification": _obj(SSEEnabled=_BOOL, SSEType=_STR),
        "TimeToLiveSpecification": _obj(AttributeName=_STR, Enabled=_BOOL),
    },
}

ON_DEMAND = {"BillingMode": "PAY_PER_REQUEST"}
PROVISIONED = {"BillingMode": "PROVISIONED"}
CAPACITY = {"ReadCapacityUnits": 1, "WriteCapacityUnits": 1}
KEYS_ONLY = {"ProjectionType": "KEYS_ONLY"}


def _projection(kind, attributes=None):
    projection = {"ProjectionType": kind}
    if attributes is not None:
        projection["NonKeyAttributes"] = [f"a{i}" for i in range(attributes)]
    return projection


def _index(list_name, projection=KEYS_ONLY, count=1, **props):
    index = {"Projection": projection, **props}
    return {**ON_DEMAND, list_name: [{"IndexName": f"index{i}", **index} for i in range(count)]}


def _gsi(projection=KEYS_ONLY, **props):
    return _index("GlobalSecondaryIndexes", projection, **props)


def _lsi(projection=KEYS_ONLY, count=1):
    return _index("LocalSecondaryIndexes", projection, count)


def _import(input_format, delimiter=None):
    source = {"InputFormat": input_format}
    if delimiter is not None:
        source["InputFormatOptions"] = {"Csv": {"Delimiter": delimiter}}
    return {"ImportSourceSpecification": source}


@pytest.fixture(scope="module")
def table():
    return _validator(TABLE, "aws_dynamodb_table")


@pytest.mark.parametrize(
    "props",
    [
        pytest.param({"TableName": "a_.-"}, id="name characters"),
        pytest.param({"TableName": "abc"}, id="3 character name"),
        pytest.param({"TableName": "a" * 255}, id="255 character name"),
        pytest.param(
            {"TableName": "arn:aws:dynamodb:us-east-1:123456789012:table/t"}, id="ARN as name"
        ),
        pytest.param(_gsi(), id="on-demand index"),
        pytest.param(
            _gsi(ProvisionedThroughput={"ReadCapacityUnits": 0, "WriteCapacityUnits": 0}),
            id="on-demand index with zero capacity",
        ),
        *[
            pytest.param(
                _gsi(ProvisionedThroughput={"ReadCapacityUnits": r, "WriteCapacityUnits": 1 - r}),
                id=f"on-demand index with {r}/{1 - r} capacity is not judged",
            )
            for r in (0, 1)
        ],
        pytest.param(_gsi(OnDemandThroughput={"MaxReadRequestUnits": 1}), id="index on-demand cap"),
        pytest.param(
            {**_gsi(ProvisionedThroughput=CAPACITY), **PROVISIONED}, id="provisioned index"
        ),
        pytest.param(
            {**_gsi(ProvisionedThroughput=CAPACITY, OnDemandThroughput={}), **PROVISIONED},
            id="empty on-demand throughput on a provisioned index",
        ),
        pytest.param({**PROVISIONED, "GlobalSecondaryIndexes": []}, id="empty index list"),
        pytest.param({**ON_DEMAND, "OnDemandThroughput": {"MaxReadRequestUnits": 1}}, id="cap"),
        pytest.param({**PROVISIONED, "OnDemandThroughput": {}}, id="empty on-demand throughput"),
        pytest.param(_gsi(_projection("ALL")), id="GSI ALL"),
        pytest.param(_gsi(_projection("ALL", 0)), id="GSI ALL with an empty list"),
        pytest.param(_gsi(_projection("INCLUDE", 1)), id="GSI INCLUDE"),
        pytest.param(_lsi(_projection("ALL")), id="LSI ALL"),
        pytest.param(_lsi(_projection("INCLUDE", 1)), id="LSI INCLUDE"),
        pytest.param(
            {"PointInTimeRecoverySpecification": {"PointInTimeRecoveryEnabled": False}},
            id="recovery off",
        ),
        pytest.param(
            {
                "PointInTimeRecoverySpecification": {
                    "PointInTimeRecoveryEnabled": True,
                    "RecoveryPeriodInDays": 7,
                }
            },
            id="recovery period",
        ),
        pytest.param({"SSESpecification": {"SSEEnabled": False}}, id="encryption off"),
        pytest.param(
            {"SSESpecification": {"SSEEnabled": True, "SSEType": "KMS"}}, id="encryption on"
        ),
        pytest.param({"TimeToLiveSpecification": {"Enabled": False}}, id="TTL off"),
        pytest.param(
            {"TimeToLiveSpecification": {"Enabled": False, "AttributeName": ""}},
            id="TTL off with an empty attribute",
        ),
        pytest.param(
            {"TimeToLiveSpecification": {"Enabled": True, "AttributeName": "t" * 255}},
            id="255 character TTL attribute",
        ),
        *[pytest.param(_import("CSV", d), id=f"delimiter {d!r}") for d in ",;:|\t "],
        pytest.param(_import("DYNAMODB_JSON"), id="JSON import"),
        pytest.param(_import("ION"), id="ION import"),
        pytest.param(
            {"ImportSourceSpecification": {"InputFormat": "ION", "InputFormatOptions": {}}},
            id="ION import with empty options",
        ),
    ],
)
def test_table_valid(table, props):
    assert _errors(table, props) == []


@pytest.mark.parametrize(
    "props",
    [
        # Value at 'tableName' failed to satisfy constraint: Member must satisfy regular
        # expression pattern: [a-zA-Z0-9_.-]+
        pytest.param({"TableName": "my table"}, id="name characters"),
        # Member must have length greater than or equal to 3
        pytest.param({"TableName": "ab"}, id="2 character name"),
        pytest.param({"TableName": "a" * 256}, id="256 character name"),
        # Property ProvisionedThroughput can't be used with PAY_PER_REQUEST BillingMode.
        pytest.param(_gsi(ProvisionedThroughput=CAPACITY), id="capacity on an on-demand index"),
        # Property ProvisionedThroughput cannot be empty
        pytest.param({**_gsi(), **PROVISIONED}, id="provisioned index without capacity"),
        pytest.param(
            {"GlobalSecondaryIndexes": _gsi()["GlobalSecondaryIndexes"]},
            id="default billing mode, index without capacity",
        ),
        # Property MaxReadRequestUnits for OnDemandThroughput can't be used with PROVISIONED
        # BillingMode.
        *[
            pytest.param({**mode, "OnDemandThroughput": {name: 10}}, id=f"{name}, {label}")
            for name in ("MaxReadRequestUnits", "MaxWriteRequestUnits")
            for label, mode in (("PROVISIONED", PROVISIONED), ("default billing mode", {}))
        ],
        *[
            pytest.param(
                {
                    **_gsi(ProvisionedThroughput=CAPACITY, OnDemandThroughput={name: 10}),
                    **PROVISIONED,
                },
                id=f"{name} on a provisioned index",
            )
            for name in ("MaxReadRequestUnits", "MaxWriteRequestUnits")
        ],
        # ProjectionType is INCLUDE, but NonKeyAttributes is not specified
        pytest.param(_gsi(_projection("INCLUDE")), id="GSI INCLUDE without attributes"),
        pytest.param(_gsi(_projection("INCLUDE", 0)), id="GSI INCLUDE with an empty list"),
        pytest.param(_lsi(_projection("INCLUDE")), id="LSI INCLUDE without attributes"),
        # ProjectionType is ALL, but NonKeyAttributes is specified
        pytest.param(_gsi(_projection("ALL", 1)), id="GSI ALL with attributes"),
        pytest.param(_gsi(_projection("KEYS_ONLY", 1)), id="GSI KEYS_ONLY with attributes"),
        pytest.param(_lsi(_projection("ALL", 1)), id="LSI ALL with attributes"),
        pytest.param(_lsi(_projection("KEYS_ONLY", 1)), id="LSI KEYS_ONLY with attributes"),
        # Cannot set RecoveryPeriodInDays property when PointInTimeRecoveryEnabled is false
        pytest.param(
            {
                "PointInTimeRecoverySpecification": {
                    "PointInTimeRecoveryEnabled": False,
                    "RecoveryPeriodInDays": 7,
                }
            },
            id="recovery period with recovery off",
        ),
        pytest.param(
            {
                "PointInTimeRecoverySpecification": {
                    "PointInTimeRecoveryEnabled": "false",
                    "RecoveryPeriodInDays": 7,
                }
            },
            id="recovery period with recovery off as a string",
        ),
        # SSEType can not be specified if Enabled is false
        pytest.param(
            {"SSESpecification": {"SSEEnabled": False, "SSEType": "KMS"}},
            id="SSEType with encryption off",
        ),
        pytest.param(
            {"SSESpecification": {"SSEEnabled": "false", "SSEType": "KMS"}},
            id="SSEType with encryption off as a string",
        ),
        # AttributeName property of TimeToLiveSpecification is required when TTL status is enabled
        # or when enabling TTL.
        pytest.param({"TimeToLiveSpecification": {"Enabled": True}}, id="TTL without attribute"),
        pytest.param(
            {"TimeToLiveSpecification": {"Enabled": "true"}}, id="TTL as a string, no attribute"
        ),
        # Member must have length greater than or equal to 1
        pytest.param(
            {"TimeToLiveSpecification": {"Enabled": True, "AttributeName": ""}},
            id="empty TTL attribute",
        ),
        # Member must have length less than or equal to 255
        pytest.param(
            {"TimeToLiveSpecification": {"Enabled": True, "AttributeName": "t" * 256}},
            id="256 character TTL attribute",
        ),
        # Value at 'inputFormatOptions.csv.delimiter' failed to satisfy constraint: Member must
        # satisfy regular expression pattern: [,;:|\t ]
        pytest.param(_import("CSV", "##"), id="two character delimiter"),
        pytest.param(_import("CSV", "."), id="unknown delimiter"),
        # Unsupported InputFormatOptions for the given input format: DYNAMODB_JSON.
        pytest.param(_import("DYNAMODB_JSON", ","), id="CSV options on a JSON import"),
        pytest.param(_import("ION", ","), id="CSV options on an ION import"),
        pytest.param(
            {
                "ImportSourceSpecification": {
                    "InputFormat": "ION",
                    "InputFormatOptions": {"Csv": {}},
                }
            },
            id="empty CSV options on an ION import",
        ),
    ],
)
def test_table_invalid(table, props):
    assert _errors(table, props)
