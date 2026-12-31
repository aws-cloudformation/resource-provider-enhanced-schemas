"""Manual patch constraints on CloudFront Function and PublicKey."""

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


def _ref(name):
    return {"$ref": f"#/definitions/{name}"}


def _list(item):
    return {"type": "array", "items": item}


def _is_valid(base, resource_dir, instance):
    patched = apply_patches(json.loads(json.dumps(base)), _load_manual(resource_dir))
    return Validator(translate_custom_keywords(patched)).is_valid(instance)


# The properties the patches touch, typed as in the registry schema.
FUNCTION = {
    "properties": {"FunctionCode": _STR, "FunctionConfig": _ref("FunctionConfig")},
    "definitions": {
        "FunctionConfig": _obj(KeyValueStoreAssociations=_list({"type": "object"}), Runtime=_STR)
    },
}
PUBLIC_KEY = {
    "properties": {"PublicKeyConfig": _ref("PublicKeyConfig")},
    "definitions": {"PublicKeyConfig": _obj(EncodedKey=_STR, Name=_STR)},
}


def test_function_code():
    assert _is_valid(FUNCTION, "aws_cloudfront_function", {"FunctionCode": "f"})
    # Value at 'functionCode' failed to satisfy constraint: Member must have length greater than
    # or equal to 1
    assert not _is_valid(FUNCTION, "aws_cloudfront_function", {"FunctionCode": ""})


@pytest.mark.parametrize(
    "runtime, stores, valid",
    [
        ("cloudfront-js-2.0", [{}], True),
        ("cloudfront-js-1.0", [], True),
        # The parameter KeyValueStoreAssociations is invalid; 'cloudfront-js-2.0' runtime and later
        # support KeyValueStore associations.
        ("cloudfront-js-1.0", [{}], False),
    ],
)
def test_function_key_value_store(runtime, stores, valid):
    config = {"Runtime": runtime, "KeyValueStoreAssociations": stores}
    instance = {"FunctionConfig": config}
    assert _is_valid(FUNCTION, "aws_cloudfront_function", instance) is valid


@pytest.mark.parametrize(
    "key, valid",
    [
        ("-----BEGIN PUBLIC KEY-----\nMIIB\n-----END PUBLIC KEY-----\n", True),
        ("-----BEGIN RSA PUBLIC KEY-----\nMIIB\n-----END RSA PUBLIC KEY-----\n", True),
        # Your request contains empty/invalid/out of limits RSA Encoded Key
        ("MIIB", False),
        ("", False),
        ("not-a-pem-key", False),
    ],
)
def test_public_key(key, valid):
    instance = {"PublicKeyConfig": {"EncodedKey": key}}
    assert _is_valid(PUBLIC_KEY, "aws_cloudfront_publickey", instance) is valid
