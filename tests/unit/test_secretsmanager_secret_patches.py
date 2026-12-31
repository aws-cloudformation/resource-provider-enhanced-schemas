"""Manual patch constraints on AWS::SecretsManager::Secret."""

from __future__ import annotations

import json

import pytest
from jsonschema import Draft7Validator, validators

from cfn_schemas.assembly import apply_patches, translate_custom_keywords

from .test_manual_patches import _load_manual, _regex_pattern

_BOOL = {"type": ["boolean", "string"]}
_STR = {"type": "string"}

SECRET = {
    "type": "object",
    "properties": {
        "GenerateSecretString": {"$ref": "#/definitions/GenerateSecretString"},
        "Name": _STR,
        "ReplicaRegions": {"type": "array", "items": {"$ref": "#/definitions/ReplicaRegion"}},
        "SecretString": _STR,
    },
    "definitions": {
        "GenerateSecretString": {
            "type": "object",
            "properties": {
                "ExcludeCharacters": _STR,
                "ExcludeLowercase": _BOOL,
                "ExcludeNumbers": _BOOL,
                "ExcludePunctuation": _BOOL,
                "ExcludeUppercase": _BOOL,
                "GenerateStringKey": _STR,
                "IncludeSpace": _BOOL,
                "PasswordLength": {"type": "integer"},
                "RequireEachIncludedType": _BOOL,
                "SecretStringTemplate": _STR,
            },
        },
        "ReplicaRegion": {"type": "object", "properties": {"Region": _STR}},
    },
}

ALL_EXCLUDED = {
    "ExcludeLowercase": True,
    "ExcludeNumbers": True,
    "ExcludePunctuation": True,
    "ExcludeUppercase": True,
}


@pytest.fixture(scope="module")
def secret():
    validator = validators.extend(Draft7Validator, {"pattern": _regex_pattern})
    patched = apply_patches(
        json.loads(json.dumps(SECRET)), _load_manual("aws_secretsmanager_secret")
    )
    return validator(translate_custom_keywords(patched))


def _generate(**props):
    return {"GenerateSecretString": props}


@pytest.mark.parametrize(
    "instance",
    [
        pytest.param({}, id="empty"),
        pytest.param({"Name": "app/a_+=.@-B1"}, id="name characters"),
        pytest.param({"Name": ""}, id="empty name"),
        pytest.param({"SecretString": "x"}, id="secret string"),
        pytest.param({"ReplicaRegions": [{"Region": "us-west-2"}]}, id="replica"),
        pytest.param({"ReplicaRegions": [{"Region": "us-gov-west-1"}]}, id="govcloud replica"),
        pytest.param(_generate(), id="generate defaults"),
        pytest.param(_generate(PasswordLength=4), id="length 4"),
        pytest.param(_generate(PasswordLength=4096), id="length 4096"),
        pytest.param(_generate(PasswordLength=3, ExcludeNumbers=True), id="three types"),
        pytest.param(
            _generate(PasswordLength=3, RequireEachIncludedType=False), id="types not required"
        ),
        pytest.param(
            _generate(
                PasswordLength=1,
                ExcludeLowercase=True,
                ExcludeNumbers="true",
                ExcludePunctuation=True,
            ),
            id="one character",
        ),
        pytest.param(_generate(PasswordLength=3, ExcludeNumbers="True"), id="True as a string"),
        pytest.param(
            _generate(PasswordLength=3, RequireEachIncludedType="False"), id="False as a string"
        ),
        pytest.param(
            _generate(**{**ALL_EXCLUDED, "ExcludePunctuation": "False"}), id="punctuation False"
        ),
        pytest.param(
            _generate(**{**ALL_EXCLUDED, "ExcludeLowercase": "FALSE"}), id="lowercase FALSE"
        ),
        pytest.param(_generate(ExcludeCharacters="a" * 4096), id="4096 excluded characters"),
        pytest.param(
            _generate(SecretStringTemplate='{"u":"a"}', GenerateStringKey="p"), id="template"
        ),
        pytest.param(_generate(SecretStringTemplate="", GenerateStringKey=""), id="both empty"),
        pytest.param(_generate(SecretStringTemplate=""), id="empty template alone"),
        pytest.param(_generate(GenerateStringKey=""), id="empty key alone"),
    ],
)
def test_secret_valid(secret, instance):
    assert list(secret.iter_errors(instance)) == []


@pytest.mark.parametrize(
    "instance",
    [
        # Invalid name. Must be a valid name containing alphanumeric characters, or any of the
        # following: -/_+=.@!
        pytest.param({"Name": "my secret"}, id="space in name"),
        # You provided an invalid name for the secret.
        pytest.param({"Name": "my!secret"}, id="exclamation mark in name"),
        # Can only specify either SecretString or GenerateSecretString.
        pytest.param(
            {"SecretString": "x", "GenerateSecretString": {"PasswordLength": 20}},
            id="string and generate",
        ),
        # Value 'US-WEST-2' at 'addReplicaRegions.1.member.region' failed to satisfy constraint:
        # Member must satisfy regular expression pattern: ^([a-z]+-)+\d+$
        pytest.param({"ReplicaRegions": [{"Region": "US-WEST-2"}]}, id="upper-case Region"),
        pytest.param({"ReplicaRegions": [{"Region": "tokyo"}]}, id="not a Region"),
        # Value '0' at 'passwordLength' failed to satisfy constraint: Member must have value
        # greater than or equal to 1
        pytest.param(_generate(PasswordLength=0, ExcludeNumbers=True), id="length 0"),
        # Value '4097' at 'passwordLength' failed to satisfy constraint: Member must have value
        # less than or equal to 4096
        pytest.param(_generate(PasswordLength=4097), id="length 4097"),
        # Password length is too short based on the required types.
        pytest.param(_generate(PasswordLength=3), id="length 3 with four types"),
        pytest.param(
            _generate(PasswordLength=3, ExcludeNumbers=False, RequireEachIncludedType="true"),
            id="length 3 with explicit types",
        ),
        # Value at 'excludeCharacters' failed to satisfy constraint: Member must have length less
        # than or equal to 4096
        pytest.param(_generate(ExcludeCharacters="a" * 4097), id="4097 excluded characters"),
        # All characters have been excluded from selection.
        pytest.param(_generate(**ALL_EXCLUDED), id="all types excluded"),
        pytest.param(_generate(**ALL_EXCLUDED, IncludeSpace=True), id="only space left"),
        # SecretStringTemplate and GenerateStringKey must both be set or removed.
        pytest.param(_generate(SecretStringTemplate='{"u":"a"}'), id="template without key"),
        pytest.param(_generate(GenerateStringKey="p"), id="key without template"),
        pytest.param(
            _generate(SecretStringTemplate='{"u":"a"}', GenerateStringKey=""),
            id="template with empty key",
        ),
    ],
)
def test_secret_invalid(secret, instance):
    assert list(secret.iter_errors(instance))


def test_secret_exclusion_names_both_properties():
    patches = {p["path"]: p["value"] for p in _load_manual("aws_secretsmanager_secret")}
    assert patches["/dependentExcluded"] == {
        "GenerateSecretString": ["SecretString"],
        "SecretString": ["GenerateSecretString"],
    }
