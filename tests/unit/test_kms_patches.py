"""Manual patch constraints on AWS::KMS::Key and AWS::KMS::Alias."""

from __future__ import annotations

import json

import pytest
from jsonschema import Draft7Validator, validators

from cfn_schemas.assembly import apply_patches, translate_custom_keywords

from .test_manual_patches import _load_manual, _regex_pattern

Validator = validators.extend(Draft7Validator, {"pattern": _regex_pattern})

_STR = {"type": "string"}


# The properties the patches touch, typed as in the registry schema.
KEY = {
    "properties": {
        "EnableKeyRotation": {"type": "boolean"},
        "KeySpec": _STR,
        "KeyUsage": _STR,
        "Origin": _STR,
        "PendingWindowInDays": {"type": "integer"},
    }
}
ALIAS = {"properties": {"AliasName": _STR, "TargetKeyId": _STR}}


def _is_valid(base, resource_dir, instance):
    patched = apply_patches(json.loads(json.dumps(base)), _load_manual(resource_dir))
    return Validator(translate_custom_keywords(patched)).is_valid(instance)


@pytest.mark.parametrize(
    "key",
    [
        {},
        {"EnableKeyRotation": True},
        {"EnableKeyRotation": True, "KeySpec": "SYMMETRIC_DEFAULT", "Origin": "AWS_KMS"},
        {"EnableKeyRotation": False, "KeySpec": "HMAC_256", "KeyUsage": "GENERATE_VERIFY_MAC"},
        {"Origin": "EXTERNAL"},
        {"KeySpec": "HMAC_512", "KeyUsage": "GENERATE_VERIFY_MAC"},
        {"KeySpec": "RSA_2048"},
        {"KeySpec": "RSA_2048", "KeyUsage": "SIGN_VERIFY"},
        {"KeySpec": "ECC_NIST_P256", "KeyUsage": "KEY_AGREEMENT"},
        {"KeySpec": "ML_DSA_44", "KeyUsage": "SIGN_VERIFY"},
    ],
)
def test_key_valid(key):
    assert _is_valid(KEY, "aws_kms_key", key)


@pytest.mark.parametrize(
    "key",
    [
        # You cannot set the EnableKeyRotation property to true on asymmetric or external keys.
        {"EnableKeyRotation": True, "KeySpec": "RSA_2048"},
        {"EnableKeyRotation": True, "KeySpec": "HMAC_256", "KeyUsage": "GENERATE_VERIFY_MAC"},
        {"EnableKeyRotation": True, "Origin": "EXTERNAL"},
        # KeyUsage ENCRYPT_DECRYPT is not compatible with KeySpec HMAC_256
        {"KeySpec": "HMAC_256"},
        {"KeySpec": "HMAC_256", "KeyUsage": "ENCRYPT_DECRYPT"},
        {"KeySpec": "HMAC_256", "KeyUsage": "SIGN_VERIFY"},
        # KeyUsage GENERATE_VERIFY_MAC is not compatible with KeySpec SYMMETRIC_DEFAULT
        {"KeyUsage": "GENERATE_VERIFY_MAC"},
        {"KeySpec": "RSA_2048", "KeyUsage": "GENERATE_VERIFY_MAC"},
        {"KeySpec": "ECC_NIST_P256", "KeyUsage": "GENERATE_VERIFY_MAC"},
        {"KeySpec": "SYMMETRIC_DEFAULT", "KeyUsage": "GENERATE_VERIFY_MAC"},
        {"KeyUsage": "SIGN_VERIFY"},
        {"KeySpec": "SYMMETRIC_DEFAULT", "KeyUsage": "SIGN_VERIFY"},
        {"KeyUsage": "KEY_AGREEMENT"},
        {"KeySpec": "SYMMETRIC_DEFAULT", "KeyUsage": "KEY_AGREEMENT"},
        {"KeySpec": "RSA_2048", "KeyUsage": "KEY_AGREEMENT"},
        {"KeySpec": "ECC_SECG_P256K1", "KeyUsage": "KEY_AGREEMENT"},
        {"KeySpec": "ECC_NIST_P256"},
        {"KeySpec": "ML_DSA_44"},
    ],
)
def test_key_invalid(key):
    assert not _is_valid(KEY, "aws_kms_key", key)


KEY_ARN = "arn:aws:kms:us-east-1:123456789012:key/11111111-1111-1111-1111-111111111111"


@pytest.mark.parametrize(
    "alias, valid",
    [
        ({"AliasName": "alias/app/x_1-a"}, True),
        ({"TargetKeyId": KEY_ARN}, True),
        ({"TargetKeyId": "11111111-1111-1111-1111-111111111111"}, True),
        # alias/a:b contains invalid characters for an alias
        ({"AliasName": "alias/a:b"}, False),
        # Aliases must refer to keys. Not aliases
        ({"TargetKeyId": "alias/x"}, False),
        ({"TargetKeyId": KEY_ARN.replace("key/", "alias/")}, False),
    ],
)
def test_alias(alias, valid):
    assert _is_valid(ALIAS, "aws_kms_alias", alias) is valid
