"""Manual patch constraints on AWS::ElasticLoadBalancingV2::TrustStore and TrustStoreRevocation."""

from __future__ import annotations

import json

import pytest
from jsonschema import Draft7Validator

from cfn_schemas.assembly import apply_patches, translate_custom_keywords

from .test_manual_patches import _load_manual

_STR = {"type": "string"}

TRUST_STORE = {
    "type": "object",
    "properties": {
        "CaCertificatesBundleS3Bucket": _STR,
        "CaCertificatesBundleS3Key": _STR,
        "Name": _STR,
    },
}

REVOCATION = {
    "type": "object",
    "properties": {
        "RevocationContents": {"type": "array", "items": {"type": "object"}},
        "TrustStoreArn": _STR,
    },
}


def _validator(base, resource_dir):
    patched = apply_patches(json.loads(json.dumps(base)), _load_manual(resource_dir))
    return Draft7Validator(translate_custom_keywords(patched))


@pytest.mark.parametrize(
    ("props", "ok"),
    [
        (
            {
                "Name": "ts",
                "CaCertificatesBundleS3Bucket": "b",
                "CaCertificatesBundleS3Key": "ca.pem",
            },
            True,
        ),
        ({"Name": "ts", "CaCertificatesBundleS3Key": "ca.pem"}, False),
        ({"Name": "ts", "CaCertificatesBundleS3Bucket": "b"}, False),
    ],
)
def test_trust_store_needs_bucket_and_key(props, ok):
    errors = list(
        _validator(TRUST_STORE, "aws_elasticloadbalancingv2_truststore").iter_errors(props)
    )
    assert (errors == []) is ok


@pytest.mark.parametrize(
    ("props", "ok"),
    [
        (
            {
                "TrustStoreArn": "arn:ts",
                "RevocationContents": [{"S3Bucket": "b", "S3Key": "crl.pem"}],
            },
            True,
        ),
        ({"TrustStoreArn": "arn:ts"}, False),
    ],
)
def test_revocation_needs_contents(props, ok):
    validator = _validator(REVOCATION, "aws_elasticloadbalancingv2_truststorerevocation")
    assert (list(validator.iter_errors(props)) == []) is ok
