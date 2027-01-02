"""Manual patch constraints on AWS::RDS::DBSubnetGroup, DBParameterGroup and EventSubscription."""

from __future__ import annotations

import json

import pytest

from cfn_schemas.assembly import apply_patches, translate_custom_keywords

from .test_manual_patches import RegexValidator, _load_manual


def _validator(properties, resource_dir):
    base = {"type": "object", "properties": properties}
    patched = apply_patches(json.loads(json.dumps(base)), _load_manual(resource_dir))
    return RegexValidator(translate_custom_keywords(patched))


@pytest.fixture(scope="module")
def subnet_group():
    return _validator(
        {"DBSubnetGroupDescription": {"type": "string"}, "DBSubnetGroupName": {"type": "string"}},
        "aws_rds_dbsubnetgroup",
    )


@pytest.fixture(scope="module")
def parameter_group():
    return _validator({"Description": {"type": "string"}}, "aws_rds_dbparametergroup")


@pytest.fixture(scope="module")
def event_subscription():
    return _validator(
        {
            "EventCategories": {"type": "array", "items": {"type": "string"}},
            "SourceIds": {"type": "array", "items": {"type": "string"}},
            "SourceType": {"type": "string"},
        },
        "aws_rds_eventsubscription",
    )


@pytest.mark.parametrize(
    "props",
    [
        {"DBSubnetGroupDescription": "Subnets for the database (private) - v2"},
        {"DBSubnetGroupDescription": "café"},
        {"DBSubnetGroupDescription": "\x80\xa0\xa9\xff"},
        {"DBSubnetGroupName": "my-db subnets_1.0"},
        {"DBSubnetGroupName": "default-2"},
    ],
)
def test_subnet_group_accepts(subnet_group, props):
    assert list(subnet_group.iter_errors(props)) == []


@pytest.mark.parametrize(
    "props",
    [
        # The parameter DBSubnetGroupDescription must not contain non-printable control characters.
        {"DBSubnetGroupDescription": "テスト用"},
        {"DBSubnetGroupDescription": "\u0101"},
        # Invalid subnet group name
        {"DBSubnetGroupName": "テスト用"},
        {"DBSubnetGroupName": "café"},
        # Subnet group name default is reserved. Please specify another name.
        {"DBSubnetGroupName": "default"},
    ],
)
def test_subnet_group_rejects(subnet_group, props):
    assert list(subnet_group.iter_errors(props)) != []


@pytest.mark.parametrize("text", ["Custom parameters", "café", "\x80\xa0\xa9\xff"])
def test_parameter_group_description_accepts(parameter_group, text):
    assert list(parameter_group.iter_errors({"Description": text})) == []


@pytest.mark.parametrize("text", ["テスト用", "\u0101", "a \u2013 b"])
def test_parameter_group_description_rejects(parameter_group, text):
    # The parameter Description must not contain non-printable control characters.
    assert list(parameter_group.iter_errors({"Description": text})) != []


@pytest.mark.parametrize(
    "props",
    [
        {},
        {"SourceType": "db-instance", "SourceIds": ["db1"], "EventCategories": ["failover"]},
        {"SourceIds": [], "EventCategories": []},
    ],
)
def test_event_subscription_accepts(event_subscription, props):
    assert list(event_subscription.iter_errors(props)) == []


@pytest.mark.parametrize(
    "props",
    [
        # If SourceType is null, SourceId must also be null.
        {"SourceIds": ["db1"]},
        # If SourceType is null, Categories must also be null.
        {"EventCategories": ["failover"]},
    ],
)
def test_event_subscription_rejects(event_subscription, props):
    assert list(event_subscription.iter_errors(props)) != []
