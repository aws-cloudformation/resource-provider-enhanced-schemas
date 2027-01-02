"""Manual patch constraints on the origins and settings of AWS::CloudFront::Distribution."""

from __future__ import annotations

import json

import pytest
from jsonschema import Draft7Validator, validators

from cfn_schemas.assembly import apply_patches, translate_custom_keywords

from .test_manual_patches import _load_manual, _regex_pattern


def _dependent_required(validator, dependent, instance, schema):
    # dependentRequired is a 2019-09 keyword that cfn-lint enforces; Draft 7 ignores it.
    if validator.is_type(instance, "object"):
        yield from validator.descend(instance, {"dependencies": dependent})


Validator = validators.extend(
    Draft7Validator, {"pattern": _regex_pattern, "dependentRequired": _dependent_required}
)

_STR = {"type": "string"}
_INT = {"type": "integer"}
_BOOL = {"type": "boolean"}


def _obj(**props):
    return {"type": "object", "properties": props}


def _ref(name):
    return {"$ref": f"#/definitions/{name}"}


def _list(item):
    return {"type": "array", "items": item}


# The properties the patches touch, typed as in the registry schema.
BASE = {
    "type": "object",
    "properties": {"DistributionConfig": _ref("DistributionConfig")},
    "definitions": {
        "CacheBehavior": _obj(),
        "CustomErrorResponse": _obj(ErrorCode=_INT, ResponseCode=_INT, ResponsePagePath=_STR),
        "CustomOriginConfig": _obj(
            HTTPPort=_INT, HTTPSPort=_INT, OriginProtocolPolicy=_STR, OriginReadTimeout=_INT
        ),
        "DistributionConfig": _obj(
            Aliases=_list(_STR),
            CustomErrorResponses=_list(_ref("CustomErrorResponse")),
            Logging=_ref("Logging"),
            Origins=_list(_ref("Origin")),
            Restrictions=_obj(GeoRestriction=_ref("GeoRestriction")),
            Staging=_BOOL,
        ),
        "GeoRestriction": _obj(Locations=_list(_STR), RestrictionType=_STR),
        "Logging": _obj(Bucket=_STR),
        "Origin": _obj(
            ConnectionAttempts=_INT,
            ConnectionTimeout=_INT,
            CustomOriginConfig=_ref("CustomOriginConfig"),
            DomainName=_STR,
            Id=_STR,
            OriginAccessControlId=_STR,
            OriginCustomHeaders=_list(_ref("OriginCustomHeader")),
            OriginPath=_STR,
            OriginShield=_ref("OriginShield"),
            S3OriginConfig=_obj(OriginAccessIdentity=_STR),
            VpcOriginConfig=_obj(VpcOriginId=_STR),
        ),
        "OriginCustomHeader": _obj(HeaderName=_STR, HeaderValue=_STR),
        "OriginShield": _obj(Enabled=_BOOL, OriginShieldRegion=_STR),
        "ViewerCertificate": _obj(),
    },
}

CUSTOM = {"OriginProtocolPolicy": "https-only"}
OAI = {"OriginAccessIdentity": "origin-access-identity/cloudfront/E2EXAMPLE"}
BUCKET = "b.s3.us-east-1.amazonaws.com"


def _origin(**extra):
    return {"Id": "o", "DomainName": "example.com", "CustomOriginConfig": CUSTOM, **extra}


def _custom(**extra):
    return _origin(CustomOriginConfig={**CUSTOM, **extra})


def _s3(config, domain=BUCKET, **extra):
    return {"Id": "o", "DomainName": domain, "S3OriginConfig": config, **extra}


def _headers(*names):
    return _origin(OriginCustomHeaders=[{"HeaderName": n, "HeaderValue": "v"} for n in names])


def _geo(**geo):
    return {"Restrictions": {"GeoRestriction": geo}}


@pytest.fixture(scope="module")
def validator():
    patched = apply_patches(
        json.loads(json.dumps(BASE)), _load_manual("aws_cloudfront_distribution")
    )
    return Validator(translate_custom_keywords(patched))


def _is_valid(validator, **config):
    return not list(validator.iter_errors({"DistributionConfig": config}))


@pytest.mark.parametrize(
    "origin",
    [
        pytest.param(_origin(), id="custom"),
        pytest.param(_s3({}), id="S3"),
        *[
            pytest.param(_s3({}, domain), id=domain)
            for domain in (
                "b.s3-website.s3.amazonaws.com",
                "b.s3-website.s3.us-east-1.amazonaws.com",
                "b.s3-website.s3-us-west-2.amazonaws.com",
                "b.s3-website-us-east-1.s3.amazonaws.com",
            )
        ],
        pytest.param(_s3({"OriginAccessIdentity": ""}, OriginAccessControlId="E1"), id="OAC"),
        pytest.param(_s3(OAI), id="OAI"),
        pytest.param(_s3(OAI, OriginAccessControlId=""), id="OAI and empty OAC"),
        pytest.param(
            _origin(DomainName="b.s3-website-us-east-1.amazonaws.com"), id="website as custom"
        ),
        pytest.param(
            {"Id": "o", "DomainName": "a.example.com", "VpcOriginConfig": {"VpcOriginId": "vo_1"}},
            id="VPC",
        ),
        pytest.param(_origin(ConnectionAttempts=1, ConnectionTimeout=1), id="lowest connection"),
        pytest.param(_origin(ConnectionAttempts=3, ConnectionTimeout=10), id="highest connection"),
        pytest.param(_custom(HTTPPort=80, HTTPSPort=443, OriginReadTimeout=1), id="80 and 443"),
        pytest.param(_custom(HTTPPort=443, HTTPSPort=80), id="443 and 80"),
        pytest.param(_custom(HTTPPort=1024, HTTPSPort=65535), id="1024 and 65535"),
        pytest.param(_custom(HTTPPort=65535, HTTPSPort=1024), id="65535 and 1024"),
        pytest.param(_custom(OriginProtocolPolicy="http-only"), id="http-only"),
        pytest.param(_custom(OriginProtocolPolicy="match-viewer"), id="match-viewer"),
        pytest.param(_origin(OriginPath=""), id="empty path"),
        pytest.param(_origin(OriginPath="/a/b"), id="path"),
        pytest.param(_origin(OriginPath="/ASSETS"), id="upper case path"),
        pytest.param(_headers("X-A", "X-B", "Hostname"), id="headers"),
        pytest.param(_origin(OriginShield={"Enabled": False}), id="shield off"),
        pytest.param(
            _origin(OriginShield={"Enabled": True, "OriginShieldRegion": "us-east-1"}),
            id="shield",
        ),
    ],
)
def test_origin_valid(validator, origin):
    assert _is_valid(validator, Origins=[origin])


@pytest.mark.parametrize(
    "origin",
    [
        # Exactly one of CustomOriginConfig, VpcOriginConfig and S3OriginConfig must be specified
        pytest.param({"Id": "o", "DomainName": "example.com"}, id="no origin type"),
        pytest.param(_origin(VpcOriginConfig={"VpcOriginId": "vo_1"}), id="custom and VPC"),
        pytest.param(_s3({}, VpcOriginConfig={"VpcOriginId": "vo_1"}), id="S3 and VPC"),
        # Cannot use both Origin Access Control and Origin Access Identity on an origin
        pytest.param(_s3(OAI, OriginAccessControlId="E1"), id="OAI and OAC"),
        # The parameter Origin DomainName does not refer to a valid S3 bucket.
        pytest.param(_s3({}, "b.s3-website-us-east-1.amazonaws.com"), id="website, dash"),
        pytest.param(_s3({}, "b.s3-website.us-east-1.amazonaws.com"), id="website, dot"),
        # The parameter Origin connection attempts out of range: [1,3].
        pytest.param(_origin(ConnectionAttempts=0), id="no attempts"),
        # The parameter Origin connection timeout out of range: [1,10].
        pytest.param(_origin(ConnectionTimeout=0), id="zero timeout"),
        # The parameter origin port is not within allowed range.
        pytest.param(_custom(HTTPPort=1023), id="HTTPPort 1023"),
        pytest.param(_custom(HTTPPort=65536), id="HTTPPort 65536"),
        pytest.param(_custom(HTTPSPort=1023), id="HTTPSPort 1023"),
        pytest.param(_custom(HTTPSPort=65536), id="HTTPSPort 65536"),
        # Your request of setting originReadTimeout is not within the valid range.
        pytest.param(_custom(OriginReadTimeout=0), id="zero read timeout"),
        # Member must satisfy enum value set: [https-only, http-only, match-viewer]
        pytest.param(_custom(OriginProtocolPolicy="https"), id="protocol policy"),
        # The parameter originPath contains one or more parameters that are not valid.
        pytest.param(_origin(OriginPath="a"), id="path without leading slash"),
        pytest.param(_origin(OriginPath="/a/"), id="path with trailing slash"),
        pytest.param(_origin(OriginPath="/"), id="slash"),
        # The parameter HeaderName : Host is not allowed.
        pytest.param(_headers("Host"), id="Host"),
        pytest.param(_headers("cookie"), id="cookie"),
        pytest.param(_headers("Connection"), id="Connection"),
        pytest.param(_headers("X-Amz-A"), id="X-Amz-"),
        pytest.param(_headers("x-edge-a"), id="x-edge-"),
        # The parameter region null does not exist!.
        pytest.param(_origin(OriginShield={"Enabled": True}), id="shield without Region"),
    ],
)
def test_origin_invalid(validator, origin):
    assert not _is_valid(validator, Origins=[origin])


@pytest.mark.parametrize(
    "config",
    [
        pytest.param({"CustomErrorResponses": [{"ErrorCode": 404}]}, id="error code"),
        pytest.param(
            {
                "CustomErrorResponses": [
                    {"ErrorCode": 404, "ResponseCode": 200, "ResponsePagePath": "/404.html"}
                ]
            },
            id="error page",
        ),
        pytest.param(_geo(RestrictionType="none"), id="no restriction"),
        pytest.param(_geo(RestrictionType="none", Locations=[]), id="empty locations"),
        pytest.param(_geo(RestrictionType="whitelist", Locations=["JP"]), id="whitelist"),
        pytest.param({"Logging": {"Bucket": "b.s3.amazonaws.com"}}, id="log bucket"),
        pytest.param({"Logging": {"Bucket": BUCKET}}, id="regional log bucket"),
        pytest.param(
            {"Logging": {"Bucket": "b.s3-us-east-1.amazonaws.com"}}, id="log bucket, dash form"
        ),
        pytest.param({"Logging": {"Bucket": ""}}, id="empty log bucket"),
        pytest.param({"Staging": True}, id="staging"),
        pytest.param({"Staging": True, "Aliases": []}, id="staging and empty aliases"),
        pytest.param({"Staging": False, "Aliases": ["a.example.com"]}, id="aliases"),
        pytest.param({"Aliases": ["a.example.com"]}, id="aliases alone"),
    ],
)
def test_config_valid(validator, config):
    assert _is_valid(validator, **config)


@pytest.mark.parametrize(
    "config",
    [
        # The parameter ResponsePagePath is invalid.
        pytest.param(
            {
                "CustomErrorResponses": [
                    {"ErrorCode": 404, "ResponseCode": 404, "ResponsePagePath": "404.html"}
                ]
            },
            id="error page without slash",
        ),
        # Both or neither of ResponseCode and ResponsePagePath must be specified
        pytest.param(
            {"CustomErrorResponses": [{"ErrorCode": 404, "ResponsePagePath": "/404.html"}]},
            id="error page without code",
        ),
        pytest.param(
            {"CustomErrorResponses": [{"ErrorCode": 404, "ResponseCode": 200}]},
            id="error code without page",
        ),
        # Your request contains invalid Restriction parameters.
        pytest.param(_geo(RestrictionType="none", Locations=["JP"]), id="none with locations"),
        # The parameter Logging Bucket does not refer to a valid S3 bucket.
        pytest.param({"Logging": {"Bucket": "my-logs"}}, id="bare bucket name"),
        pytest.param({"Logging": {"Bucket": "arn:aws:s3:::my-logs"}}, id="bucket ARN"),
        # The parameter Aliases is set for a staging distribution.
        pytest.param({"Staging": True, "Aliases": ["a.example.com"]}, id="staging and aliases"),
    ],
)
def test_config_invalid(validator, config):
    assert not _is_valid(validator, **config)


def test_unique_keys():
    patches = {p["path"]: p["value"] for p in _load_manual("aws_cloudfront_distribution")}
    # The parameter origin ID must be unique.
    path = "/definitions/DistributionConfig/properties/Origins/uniqueKeys"
    assert patches[path] == ["Id"]
    # The parameter HeaderName : X-A is invalid as it is a duplicate.
    path = "/definitions/Origin/properties/OriginCustomHeaders/uniqueKeys"
    assert patches[path] == ["HeaderName"]
