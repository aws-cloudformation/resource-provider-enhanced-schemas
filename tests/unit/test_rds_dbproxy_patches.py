"""Manual patch constraints on AWS::RDS::DBProxy and AWS::RDS::DBProxyTargetGroup."""

from __future__ import annotations

import json

import pytest

from cfn_schemas.assembly import apply_patches, translate_custom_keywords

from .test_manual_patches import RegexValidator, _load_manual

# The properties the patches touch, typed as in the registry schemas.
PROXY = {
    "type": "object",
    "definitions": {
        "AuthFormat": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "AuthScheme": {"type": "string"},
                "ClientPasswordAuthType": {"type": "string"},
                "IAMAuth": {"type": "string"},
                "SecretArn": {"type": "string"},
            },
        }
    },
    "properties": {
        "Auth": {"type": "array", "items": {"$ref": "#/definitions/AuthFormat"}},
        "EngineFamily": {"type": "string"},
        "IdleClientTimeout": {"type": "integer"},
        "RequireTLS": {"type": "boolean"},
    },
}
TARGET_GROUP = {
    "type": "object",
    "definitions": {
        "ConnectionPoolConfigurationInfoFormat": {
            "type": "object",
            "properties": {
                "MaxConnectionsPercent": {"type": "integer", "minimum": 0, "maximum": 100},
            },
        }
    },
    "properties": {
        "ConnectionPoolConfigurationInfo": {
            "$ref": "#/definitions/ConnectionPoolConfigurationInfoFormat"
        },
    },
}


def _validator(base, resource_dir):
    patched = apply_patches(json.loads(json.dumps(base)), _load_manual(resource_dir))
    return RegexValidator(translate_custom_keywords(patched))


@pytest.fixture(scope="module")
def proxy():
    return _validator(PROXY, "aws_rds_dbproxy")


@pytest.fixture(scope="module")
def target_group():
    return _validator(TARGET_GROUP, "aws_rds_dbproxytargetgroup")


def _proxy(family, auth=None, **props):
    return {"EngineFamily": family, "Auth": [{"AuthScheme": "SECRETS", **(auth or {})}], **props}


@pytest.mark.parametrize(
    "instance",
    [
        _proxy("MYSQL"),
        _proxy("MYSQL", {"ClientPasswordAuthType": "MYSQL_NATIVE_PASSWORD"}),
        _proxy("MYSQL", {"ClientPasswordAuthType": "MYSQL_CACHING_SHA2_PASSWORD"}),
        _proxy("POSTGRESQL", {"ClientPasswordAuthType": "POSTGRES_SCRAM_SHA_256"}),
        _proxy("MYSQL", {"IAMAuth": "DISABLED"}),
        _proxy("MYSQL", {"IAMAuth": "REQUIRED"}, RequireTLS=True),
        _proxy("SQLSERVER", {"IAMAuth": "ENABLED"}),
        _proxy("SQLSERVER", {"IAMAuth": "REQUIRED"}, RequireTLS=True),
        _proxy("MYSQL", IdleClientTimeout=1),
        _proxy("MYSQL", IdleClientTimeout=28800),
    ],
)
def test_proxy_accepts(proxy, instance):
    assert list(proxy.iter_errors(instance)) == []


@pytest.mark.parametrize(
    "instance",
    [
        # The client password auth type POSTGRES_SCRAM_SHA_256 that you specified isn't valid.
        # The engine family MYSQL supports only the following types: [...]
        _proxy("MYSQL", {"ClientPasswordAuthType": "POSTGRES_SCRAM_SHA_256"}),
        _proxy("MYSQL", {"ClientPasswordAuthType": "SQL_SERVER_AUTHENTICATION"}),
        # Unsupported IAM Auth mode ENABLED, need to be in [DISABLED, REQUIRED]
        _proxy("MYSQL", {"IAMAuth": "ENABLED"}),
        _proxy("POSTGRESQL", {"IAMAuth": "ENABLED"}),
        # Must enable TLS, when IAM Auth is required
        _proxy("MYSQL", {"IAMAuth": "REQUIRED"}),
        _proxy("MYSQL", {"IAMAuth": "REQUIRED"}, RequireTLS=False),
        # Invalid IdleClientTimeout - valid range is 1 - 28800
        _proxy("MYSQL", IdleClientTimeout=28801),
        _proxy("MYSQL", IdleClientTimeout=0),
    ],
)
def test_proxy_rejects(proxy, instance):
    assert list(proxy.iter_errors(instance)) != []


@pytest.mark.parametrize("percent", [1, 50, 100])
def test_target_group_accepts(target_group, percent):
    pool = {"ConnectionPoolConfigurationInfo": {"MaxConnectionsPercent": percent}}
    assert list(target_group.iter_errors(pool)) == []


@pytest.mark.parametrize("percent", [0, 101])
def test_target_group_rejects(target_group, percent):
    # MaxConnectionsPercent 0 is beyond supported range 1-100
    pool = {"ConnectionPoolConfigurationInfo": {"MaxConnectionsPercent": percent}}
    assert list(target_group.iter_errors(pool)) != []
