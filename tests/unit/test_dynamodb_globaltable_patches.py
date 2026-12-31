"""Manual patch constraints on AWS::DynamoDB::GlobalTable."""

from __future__ import annotations

import json

import pytest
from jsonschema import Draft7Validator, validators

from cfn_schemas.assembly import apply_patches, translate_custom_keywords

from .test_manual_patches import _load_manual, _regex_pattern

Validator = validators.extend(Draft7Validator, {"pattern": _regex_pattern})

_STR = {"type": "string"}
_INT = {"type": "integer"}


def _obj(**props):
    return {"type": "object", "properties": props}


def _list(item):
    return {"type": "array", "items": item}


def _validator(base, resource_dir):
    patched = apply_patches(json.loads(json.dumps(base)), _load_manual(resource_dir))
    return Validator(translate_custom_keywords(patched))


def _errors(validator, instance):
    return list(validator.iter_errors(instance))


# The parts of the registry schema that the patches touch.
GLOBAL_TABLE = {
    **_obj(
        BillingMode=_STR,
        GlobalSecondaryIndexes=_list({"$ref": "#/definitions/GlobalSecondaryIndex"}),
        GlobalTableSourceArn=_STR,
        GlobalTableWitnesses=_list(_obj(Region=_STR)),
        LocalSecondaryIndexes=_list({"$ref": "#/definitions/LocalSecondaryIndex"}),
        MultiRegionConsistency=_STR,
        Replicas=_list({"$ref": "#/definitions/ReplicaSpecification"}),
        StreamSpecification=_obj(StreamViewType=_STR),
        TableName=_STR,
        WriteOnDemandThroughputSettings=_obj(MaxWriteRequestUnits=_INT),
        WriteProvisionedThroughputSettings={"type": "object"},
    ),
    "definitions": {
        "GlobalSecondaryIndex": _obj(Projection={"type": "object"}),
        "LocalSecondaryIndex": _obj(Projection={"type": "object"}),
        "ReplicaSpecification": _obj(Region=_STR),
    },
}

STREAM = {"StreamSpecification": {"StreamViewType": "NEW_AND_OLD_IMAGES"}}
SCALING = {
    "MinCapacity": 1,
    "MaxCapacity": 10,
    "TargetTrackingScalingPolicyConfiguration": {"TargetValue": 70},
}
WRITE = {"WriteProvisionedThroughputSettings": {"WriteCapacityAutoScalingSettings": SCALING}}
READ = {"ReadProvisionedThroughputSettings": {"ReadCapacityUnits": 1}}
WITNESS = {"GlobalTableWitnesses": [{"Region": "us-west-2"}]}


def _replicas(*regions, **props):
    return {"Replicas": [{"Region": region, **props} for region in regions]}


def _on_demand(*regions, **props):
    return {"BillingMode": "PAY_PER_REQUEST", **_replicas(*(regions or ("us-east-1",))), **props}


def _provisioned(replica=READ, **props):
    return {"BillingMode": "PROVISIONED", **_replicas("us-east-1", **replica), **WRITE, **props}


def _without(props, name):
    return {k: v for k, v in props.items() if k != name}


def _strong(*regions, **props):
    return _on_demand(*regions, MultiRegionConsistency="STRONG", **props)


def _projection(kind, *attributes):
    return {"Projection": {"ProjectionType": kind, "NonKeyAttributes": list(attributes)}}


INCLUDE_NOTHING = {"Projection": {"ProjectionType": "INCLUDE"}}
KEYS_ONLY = {"Projection": {"ProjectionType": "KEYS_ONLY"}}


@pytest.fixture(scope="module")
def global_table():
    return _validator(GLOBAL_TABLE, "aws_dynamodb_globaltable")


@pytest.mark.parametrize(
    "props",
    [
        pytest.param(_on_demand(), id="on-demand"),
        pytest.param(_on_demand(TableName="abc"), id="3 character name"),
        pytest.param(_on_demand(TableName="a" * 255), id="255 character name"),
        pytest.param(
            _on_demand(WriteOnDemandThroughputSettings={"MaxWriteRequestUnits": 10}),
            id="on-demand write cap",
        ),
        pytest.param(_provisioned(), id="provisioned"),
        pytest.param(_without(_provisioned(), "BillingMode"), id="default billing mode"),
        pytest.param(
            _provisioned(
                {"ReadProvisionedThroughputSettings": {"ReadCapacityAutoScalingSettings": SCALING}}
            ),
            id="provisioned with read scaling",
        ),
        pytest.param(
            _provisioned(GlobalSecondaryIndexes=[{**KEYS_ONLY, **WRITE}]), id="provisioned index"
        ),
        pytest.param(
            {"GlobalTableSourceArn": "arn:aws:dynamodb:us-west-2:1:table/t", **_replicas("a")},
            id="replica of a table in another account",
        ),
        pytest.param(_on_demand("us-east-1", "us-west-2", **STREAM), id="two replicas"),
        pytest.param(
            {
                "GlobalTableSourceArn": "arn:aws:dynamodb:us-west-2:1:table/t",
                "MultiRegionConsistency": "EVENTUAL",
                **_replicas("a"),
            },
            id="consistency of a replica of a table in another account",
        ),
        pytest.param(
            _provisioned({}, ReadProvisionedThroughputSettings={"ReadCapacityUnits": 1}),
            id="read settings on the table are not judged",
        ),
        pytest.param(
            {"GlobalTableSourceArn": "arn:aws:dynamodb:us-west-2:1:table/t", **_replicas("a", "b")},
            id="two replicas of a table in another account",
        ),
        pytest.param(
            _provisioned(
                {**READ, "ReadOnDemandThroughputSettings": {}}, WriteOnDemandThroughputSettings={}
            ),
            id="empty on-demand settings are not judged",
        ),
        pytest.param(_strong("us-east-1", "us-east-2", "us-west-2"), id="three strong replicas"),
        pytest.param(_strong("us-east-1", "us-east-2", **WITNESS), id="witness"),
        pytest.param(
            _on_demand("a", "b", MultiRegionConsistency="EVENTUAL", **STREAM),
            id="two eventual replicas",
        ),
        pytest.param(
            _on_demand(GlobalSecondaryIndexes=[_projection("INCLUDE", "a")]), id="GSI INCLUDE"
        ),
        pytest.param(
            _on_demand(GlobalSecondaryIndexes=[_projection("ALL")]), id="GSI ALL with an empty list"
        ),
        pytest.param(
            _on_demand(LocalSecondaryIndexes=[_projection("INCLUDE", "a")]), id="LSI INCLUDE"
        ),
    ],
)
def test_global_table_valid(global_table, props):
    assert _errors(global_table, props) == []


@pytest.mark.parametrize(
    "props",
    [
        # Value at 'tableName' failed to satisfy constraint: Member must satisfy regular
        # expression pattern: [a-zA-Z0-9_.-]+
        pytest.param(_on_demand(TableName="my table"), id="name characters"),
        # Provided Arn is not a DynamoDB resource arn
        pytest.param(
            _on_demand(TableName="arn:aws:dynamodb:us-east-1:123456789012:table/t"),
            id="ARN as name",
        ),
        # Member must have length greater than or equal to 3
        pytest.param(_on_demand(TableName="ab"), id="2 character name"),
        pytest.param(_on_demand(TableName="a" * 256), id="256 character name"),
        # Read or Write ProvisionedThroughputSettings cannot be used with PAY_PER_REQUEST
        # BillingMode.
        pytest.param(_on_demand(**WRITE), id="write settings on demand"),
        pytest.param({**_on_demand(), **_replicas("a", **READ)}, id="read settings on demand"),
        pytest.param(
            _on_demand(WriteProvisionedThroughputSettings={}), id="empty write settings on demand"
        ),
        pytest.param(
            {**_on_demand(), **_replicas("a", ReadProvisionedThroughputSettings={})},
            id="empty read settings on demand",
        ),
        pytest.param(
            _on_demand(GlobalSecondaryIndexes=[{**KEYS_ONLY, **WRITE}]),
            id="index write settings on demand",
        ),
        pytest.param(
            _on_demand(
                GlobalSecondaryIndexes=[{**KEYS_ONLY, "WriteProvisionedThroughputSettings": {}}]
            ),
            id="empty index write settings on demand",
        ),
        # You must specify write AutoScale settings for the global table and each of its GSIs when
        # BillingMode is Provisioned
        pytest.param(
            _without(_provisioned(), "WriteProvisionedThroughputSettings"),
            id="provisioned without write settings",
        ),
        pytest.param(
            _replicas("us-east-1", **READ), id="default billing mode without write settings"
        ),
        pytest.param(
            _provisioned(GlobalSecondaryIndexes=[KEYS_ONLY]),
            id="provisioned index without write settings",
        ),
        # You must specify ReadCapacityUnits or ReadCapacityAutoScalingSettings for each global
        # table replica and each of its GSIs when BillingMode is Provisioned
        pytest.param(_provisioned({}), id="provisioned replica without read settings"),
        pytest.param(
            _provisioned({"ReadProvisionedThroughputSettings": {}}),
            id="provisioned replica with empty read settings",
        ),
        # You cannot specify both ReadCapacityUnits and ReadCapacityAutoScalingSettings at the same
        # time for one replica or GSI.
        pytest.param(
            _provisioned(
                {
                    "ReadProvisionedThroughputSettings": {
                        "ReadCapacityUnits": 1,
                        "ReadCapacityAutoScalingSettings": SCALING,
                    }
                }
            ),
            id="fixed and scaled read capacity",
        ),
        # WriteOnDemandThroughputSettings cannot be specified for table when BillingMode is
        # PROVISIONED
        pytest.param(
            _provisioned(WriteOnDemandThroughputSettings={"MaxWriteRequestUnits": 10}),
            id="provisioned with an on-demand write cap",
        ),
        pytest.param(
            _provisioned(
                {**READ, "ReadOnDemandThroughputSettings": {"MaxReadRequestUnits": 10}},
            ),
            id="provisioned with an on-demand read cap",
        ),
        # You must specify StreamSpecification for a global table.
        pytest.param(_on_demand("us-east-1", "us-west-2"), id="two replicas without a stream"),
        pytest.param(
            _on_demand("us-east-1", "us-west-2", MultiRegionConsistency="EVENTUAL"),
            id="two eventual replicas without a stream",
        ),
        # You cannot specify the MultiRegionConsistency property for a GlobalTable resource with
        # only one region
        pytest.param(_strong("us-east-1", **STREAM), id="one strong replica"),
        pytest.param(_on_demand(MultiRegionConsistency="EVENTUAL"), id="one eventual replica"),
        # Witnesses are not supported for global tables with MultiRegionConsistency set to EVENTUAL
        pytest.param(_on_demand("a", "b", **STREAM, **WITNESS), id="witness without STRONG"),
        pytest.param(
            _on_demand("a", "b", MultiRegionConsistency="EVENTUAL", **STREAM, **WITNESS),
            id="witness with EVENTUAL",
        ),
        # ProjectionType is INCLUDE, but NonKeyAttributes is not specified
        pytest.param(
            _on_demand(GlobalSecondaryIndexes=[INCLUDE_NOTHING]),
            id="GSI INCLUDE without attributes",
        ),
        pytest.param(
            _on_demand(LocalSecondaryIndexes=[INCLUDE_NOTHING]), id="LSI INCLUDE without attributes"
        ),
        # ProjectionType is ALL, but NonKeyAttributes is specified
        *[
            pytest.param(_on_demand(**{name: [_projection(kind, "a")]}), id=f"{name} {kind}")
            for name, kind in (
                ("GlobalSecondaryIndexes", "ALL"),
                ("GlobalSecondaryIndexes", "KEYS_ONLY"),
                ("LocalSecondaryIndexes", "ALL"),
                ("LocalSecondaryIndexes", "KEYS_ONLY"),
            )
        ],
    ],
)
def test_global_table_invalid(global_table, props):
    assert _errors(global_table, props)
