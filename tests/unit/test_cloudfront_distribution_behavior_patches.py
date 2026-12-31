"""Manual patch constraints on the cache behaviors of AWS::CloudFront::Distribution."""

from __future__ import annotations

import json

import pytest
from jsonschema import Draft7Validator, validators

from cfn_schemas.assembly import apply_patches, translate_custom_keywords

from .test_manual_patches import _load_manual, _regex_pattern

Validator = validators.extend(Draft7Validator, {"pattern": _regex_pattern})

_STR = {"type": "string"}
_BOOL = {"type": "boolean"}


def _obj(**props):
    return {"type": "object", "properties": props}


def _ref(name):
    return {"$ref": f"#/definitions/{name}"}


def _list(item):
    return {"type": "array", "items": item}


_BEHAVIOR = {
    "AllowedMethods": _list(_STR),
    "CachePolicyId": _STR,
    "CachedMethods": _list(_STR),
    "ForwardedValues": {"type": "object"},
    "FunctionAssociations": _list(_ref("FunctionAssociation")),
    "GrpcConfig": _obj(Enabled=_BOOL),
    "MinTTL": {"type": "number"},
    "OriginRequestPolicyId": _STR,
    "TrustedKeyGroups": _list(_STR),
    "TrustedSigners": _list(_STR),
}

# The properties the patches touch, typed as in the registry schema.
BASE = {
    "type": "object",
    "properties": {"DistributionConfig": _ref("DistributionConfig")},
    "definitions": {
        "CacheBehavior": _obj(PathPattern=_STR, **_BEHAVIOR),
        "CustomErrorResponse": _obj(
            ErrorCode={"type": "integer"},
            ResponseCode={"type": "integer"},
            ResponsePagePath=_STR,
        ),
        "DefaultCacheBehavior": _obj(**_BEHAVIOR),
        "DistributionConfig": _obj(
            CacheBehaviors=_list(_ref("CacheBehavior")),
            DefaultCacheBehavior=_ref("DefaultCacheBehavior"),
            HttpVersion=_STR,
        ),
        "FunctionAssociation": _obj(EventType=_STR, FunctionARN=_STR),
        "GeoRestriction": _obj(Locations=_list(_STR)),
        "Origin": _obj(),
        "ViewerCertificate": _obj(),
    },
}

POLICY = "658327ea-f89d-4fab-a63d-7e88639e58f6"
ORIGIN_POLICY = "88a5eaf4-2fd4-4709-b370-b4c650ea3fcf"
FORWARDED = {"QueryString": False}
ALL = ["GET", "HEAD", "OPTIONS", "PUT", "PATCH", "POST", "DELETE"]
FUNCTION = "arn:aws:cloudfront::123456789012:function/f"
GRPC = {"AllowedMethods": ALL, "GrpcConfig": {"Enabled": True}}


def _function(*events):
    return {"FunctionAssociations": [{"EventType": e, "FunctionARN": FUNCTION} for e in events]}


@pytest.fixture(scope="module")
def validator():
    patched = apply_patches(
        json.loads(json.dumps(BASE)), _load_manual("aws_cloudfront_distribution")
    )
    return Validator(translate_custom_keywords(patched))


def _is_valid(validator, **config):
    return not list(validator.iter_errors({"DistributionConfig": config}))


# Every row is checked on DefaultCacheBehavior and on an item of CacheBehaviors.
def _placed(place, behavior):
    behavior = {k: v for k, v in {"CachePolicyId": POLICY, **behavior}.items() if v is not None}
    if place == "default":
        return {"DefaultCacheBehavior": behavior}
    return {
        "DefaultCacheBehavior": {"CachePolicyId": POLICY},
        "CacheBehaviors": [{"PathPattern": "/a/*", **behavior}],
    }


@pytest.mark.parametrize("place", ["default", "path"])
@pytest.mark.parametrize(
    "behavior",
    [
        pytest.param({}, id="cache policy"),
        pytest.param({"CachePolicyId": None, "ForwardedValues": FORWARDED}, id="forwarded values"),
        pytest.param({"ForwardedValues": FORWARDED}, id="both"),
        pytest.param({"AllowedMethods": ["HEAD", "GET"]}, id="two methods"),
        pytest.param(
            {
                "AllowedMethods": ["OPTIONS", "HEAD", "GET"],
                "CachedMethods": ["GET", "HEAD", "OPTIONS"],
            },
            id="three methods",
        ),
        pytest.param({"AllowedMethods": ["GET", "HEAD", "GET"]}, id="method listed twice"),
        pytest.param({"AllowedMethods": ALL[::-1]}, id="seven methods"),
        pytest.param({"CachedMethods": ["HEAD", "GET"]}, id="cached methods alone"),
        pytest.param({"GrpcConfig": {"Enabled": False}}, id="gRPC off"),
        pytest.param({"OriginRequestPolicyId": ORIGIN_POLICY}, id="origin request policy"),
        pytest.param(
            {
                "CachePolicyId": None,
                "ForwardedValues": FORWARDED,
                "OriginRequestPolicyId": "",
            },
            id="empty origin request policy",
        ),
        pytest.param(
            {"CachePolicyId": None, "ForwardedValues": FORWARDED, "MinTTL": 0}, id="zero MinTTL"
        ),
        # The service drops the fraction.
        pytest.param(
            {"CachePolicyId": None, "ForwardedValues": FORWARDED, "MinTTL": -0.5},
            id="fraction that becomes zero",
        ),
        pytest.param({"MinTTL": -1}, id="negative MinTTL that the cache policy overrides"),
        pytest.param({"TrustedSigners": ["self", "123456789012"]}, id="signers"),
        pytest.param({"TrustedSigners": ["1234-5678-9012"]}, id="signer with hyphens"),
        pytest.param({"TrustedKeyGroups": ["k"]}, id="key groups"),
        pytest.param(
            {"TrustedKeyGroups": [], "TrustedSigners": ["self"]}, id="signers and no key groups"
        ),
        pytest.param(
            {"TrustedKeyGroups": ["k"], "TrustedSigners": []}, id="key groups and no signers"
        ),
        pytest.param(_function("viewer-request", "viewer-response"), id="functions"),
        pytest.param(_function("viewer-request", "viewer-request"), id="function listed twice"),
    ],
)
def test_behavior_valid(validator, place, behavior):
    assert _is_valid(validator, **_placed(place, behavior))


@pytest.mark.parametrize("place", ["default", "path"])
@pytest.mark.parametrize(
    "behavior",
    [
        # The parameter ForwardedValues is required.
        pytest.param({"CachePolicyId": None}, id="no cache policy"),
        # The parameter AllowedMethods is invalid (must be: [HEAD, GET] or [HEAD, GET, OPTIONS]
        # or [HEAD, DELETE, POST, GET, OPTIONS, PUT, PATCH]).
        pytest.param({"AllowedMethods": ["GET"]}, id="GET only"),
        pytest.param({"AllowedMethods": ["HEAD", "OPTIONS"]}, id="no GET"),
        pytest.param({"AllowedMethods": ["GET", "OPTIONS"]}, id="no HEAD"),
        *(
            pytest.param({"AllowedMethods": ["GET", "HEAD", m]}, id=f"{m} without the rest")
            for m in ("DELETE", "PATCH", "POST", "PUT")
        ),
        pytest.param({"AllowedMethods": ALL[:-1]}, id="six methods"),
        # The parameter AllowedMethods is required.
        pytest.param({"AllowedMethods": []}, id="empty methods"),
        # The parameter CachedMethods OPTIONS does not exists in AllowedMethods.
        pytest.param(
            {"AllowedMethods": ["GET", "HEAD"], "CachedMethods": ["GET", "HEAD", "OPTIONS"]},
            id="OPTIONS cached but not allowed",
        ),
        pytest.param({"CachedMethods": ["GET", "HEAD", "OPTIONS"]}, id="OPTIONS cached alone"),
        # The parameter Origin request policy cannot be attached without a cache policy.
        pytest.param(
            {
                "CachePolicyId": None,
                "ForwardedValues": FORWARDED,
                "OriginRequestPolicyId": ORIGIN_POLICY,
            },
            id="origin request policy without cache policy",
        ),
        # The parameter MinTTL is not within allowed range.
        pytest.param(
            {"CachePolicyId": None, "ForwardedValues": FORWARDED, "MinTTL": -1},
            id="negative MinTTL",
        ),
        # The parameter Trusted Signers must contain a valid AWS account number: 12 digits with
        # no spaces.
        pytest.param({"TrustedSigners": ["12345"]}, id="short account number"),
        pytest.param({"TrustedSigners": [""]}, id="empty signer"),
        pytest.param({"TrustedSigners": ["SELF"]}, id="upper case self"),
        pytest.param({"TrustedSigners": [" self"]}, id="space before self"),
        # The parameter TrustedSigners|KeyGroups Both can't be enabled in cache behavior.
        pytest.param(
            {"TrustedKeyGroups": ["k"], "TrustedSigners": ["self"]}, id="signers and key groups"
        ),
        # Member must satisfy value set: [viewer-request, viewer-response]
        pytest.param(_function("origin-request"), id="function on an origin event"),
    ],
)
def test_behavior_invalid(validator, place, behavior):
    assert not _is_valid(validator, **_placed(place, behavior))


@pytest.mark.parametrize("place", ["default", "path"])
def test_grpc(validator, place):
    assert _is_valid(validator, HttpVersion="http2", **_placed(place, GRPC))
    assert _is_valid(validator, HttpVersion="http2and3", **_placed(place, GRPC))
    # The parameter gRPC only supports HTTP/2.
    assert not _is_valid(validator, HttpVersion="http1.1", **_placed(place, GRPC))
    assert not _is_valid(validator, HttpVersion="http3", **_placed(place, GRPC))
    assert not _is_valid(validator, **_placed(place, GRPC))
    # The parameter gRPC only supports the POST method.
    no_post = {"AllowedMethods": ["GET", "HEAD"], "GrpcConfig": {"Enabled": True}}
    assert not _is_valid(validator, HttpVersion="http2", **_placed(place, no_post))
    no_methods = {"GrpcConfig": {"Enabled": True}}
    assert not _is_valid(validator, HttpVersion="http2", **_placed(place, no_methods))


def test_unique_keys():
    patches = {p["path"]: p["value"] for p in _load_manual("aws_cloudfront_distribution")}
    # The parameter path pattern must be unique.
    path = "/definitions/DistributionConfig/properties/CacheBehaviors/uniqueKeys"
    assert patches[path] == ["PathPattern"]
