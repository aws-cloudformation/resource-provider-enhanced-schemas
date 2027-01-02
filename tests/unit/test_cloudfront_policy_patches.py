"""Manual patch constraints on the CloudFront cache, origin request and response headers policies."""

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


def _is_valid(base, resource_dir, instance):
    patched = apply_patches(json.loads(json.dumps(base)), _load_manual(resource_dir))
    return Validator(translate_custom_keywords(patched)).is_valid(instance)


# The properties the patches touch, typed as in the registry schema.
_COOKIES = _obj(CookieBehavior=_STR, Cookies=_list(_STR))
_HEADERS = _obj(HeaderBehavior=_STR, Headers=_list(_STR))
_QUERY_STRINGS = _obj(QueryStringBehavior=_STR, QueryStrings=_list(_STR))

CACHE_POLICY = {
    "properties": {"CachePolicyConfig": _ref("CachePolicyConfig")},
    "definitions": {
        "CachePolicyConfig": _obj(
            Name=_STR,
            ParametersInCacheKeyAndForwardedToOrigin=_ref(
                "ParametersInCacheKeyAndForwardedToOrigin"
            ),
        ),
        "CookiesConfig": _COOKIES,
        "HeadersConfig": _HEADERS,
        "ParametersInCacheKeyAndForwardedToOrigin": _obj(
            CookiesConfig=_ref("CookiesConfig"),
            EnableAcceptEncodingBrotli=_BOOL,
            EnableAcceptEncodingGzip=_BOOL,
            HeadersConfig=_ref("HeadersConfig"),
            QueryStringsConfig=_ref("QueryStringsConfig"),
        ),
        "QueryStringsConfig": _QUERY_STRINGS,
    },
}

ORIGIN_REQUEST_POLICY = {
    "properties": {"OriginRequestPolicyConfig": _ref("OriginRequestPolicyConfig")},
    "definitions": {
        "CookiesConfig": _COOKIES,
        "HeadersConfig": _HEADERS,
        "OriginRequestPolicyConfig": _obj(
            CookiesConfig=_ref("CookiesConfig"),
            HeadersConfig=_ref("HeadersConfig"),
            Name=_STR,
            QueryStringsConfig=_ref("QueryStringsConfig"),
        ),
        "QueryStringsConfig": _QUERY_STRINGS,
    },
}

RESPONSE_HEADERS_POLICY = {
    "properties": {"ResponseHeadersPolicyConfig": _ref("ResponseHeadersPolicyConfig")},
    "definitions": {
        "AccessControlAllowHeaders": _obj(Items=_list(_STR)),
        "AccessControlAllowMethods": _obj(Items=_list(_STR)),
        "AccessControlAllowOrigins": _obj(Items=_list(_STR)),
        "CustomHeader": _obj(Header=_STR, Override=_BOOL, Value=_STR),
        "CustomHeadersConfig": _obj(Items=_list(_ref("CustomHeader"))),
        "RemoveHeader": _obj(Header=_STR),
        "RemoveHeadersConfig": _obj(Items=_list(_ref("RemoveHeader"))),
        "ResponseHeadersPolicyConfig": _obj(
            Comment=_STR,
            CustomHeadersConfig=_ref("CustomHeadersConfig"),
            Name=_STR,
            RemoveHeadersConfig=_ref("RemoveHeadersConfig"),
            SecurityHeadersConfig=_obj(XSSProtection=_ref("XSSProtection")),
            ServerTimingHeadersConfig=_ref("ServerTimingHeadersConfig"),
        ),
        "ServerTimingHeadersConfig": _obj(Enabled=_BOOL, SamplingRate={"type": "number"}),
        "XSSProtection": _obj(ModeBlock=_BOOL, Protection=_BOOL, ReportUri=_STR),
    },
}


def _cookies(behavior, *names):
    config = {"CookieBehavior": behavior, **({"Cookies": list(names)} if names else {})}
    return {"CookiesConfig": config}


def _headers(behavior, *names):
    config = {"HeaderBehavior": behavior, **({"Headers": list(names)} if names else {})}
    return {"HeadersConfig": config}


def _query_strings(behavior, *names):
    config = {"QueryStringBehavior": behavior, **({"QueryStrings": list(names)} if names else {})}
    return {"QueryStringsConfig": config}


# ------------------------------------------- CachePolicy and OriginRequestPolicy


def _cache_policy(name="my-policy_1", **parameters):
    config = {"Name": name, "ParametersInCacheKeyAndForwardedToOrigin": parameters}
    return _is_valid(CACHE_POLICY, "aws_cloudfront_cachepolicy", {"CachePolicyConfig": config})


def _origin_request_policy(name="my-policy_1", **config):
    instance = {"OriginRequestPolicyConfig": {"Name": name, **config}}
    return _is_valid(ORIGIN_REQUEST_POLICY, "aws_cloudfront_originrequestpolicy", instance)


@pytest.mark.parametrize("policy", [_cache_policy, _origin_request_policy])
@pytest.mark.parametrize(
    "config",
    [
        {},
        {"name": "UPPER_my-policy"},
        _cookies("none"),
        _cookies("all"),
        _cookies("whitelist", "a"),
        _cookies("allExcept", "a"),
        _query_strings("none"),
        _query_strings("all"),
        _query_strings("whitelist", "a"),
        _query_strings("allExcept", "a"),
        _headers("none"),
        {"HeadersConfig": {"HeaderBehavior": "none", "Headers": []}},
        _headers("whitelist", "X-A"),
    ],
)
def test_policy_valid(policy, config):
    assert policy(**config)


@pytest.mark.parametrize("policy", [_cache_policy, _origin_request_policy])
@pytest.mark.parametrize(
    "config",
    [
        # The parameter Name contains characters other than alphanumericals, dashes, and
        # underscores.
        {"name": "bad name!"},
        {"name": "テスト用"},
        # The parameter Cookies needs to be provided when CookieBehavior is whitelist.
        _cookies("whitelist"),
        _cookies("allExcept"),
        # The parameter QueryStrings needs to be provided when QueryStringBehavior is whitelist.
        _query_strings("whitelist"),
        _query_strings("allExcept"),
        # The parameter Headers needs to be provided when HeaderBehavior is whitelist.
        _headers("whitelist"),
    ],
)
def test_policy_invalid(policy, config):
    assert not policy(**config)


def test_cache_policy_headers():
    # The parameter Headers must be empty for provided HeaderBehavior value.
    assert not _cache_policy(**_headers("none", "X-A"))


@pytest.mark.parametrize("setting", ["EnableAcceptEncodingBrotli", "EnableAcceptEncodingGzip"])
def test_cache_policy_accept_encoding(setting):
    assert _cache_policy(**{setting: True}, **_headers("none"))
    assert _cache_policy(**{setting: True}, **_headers("whitelist", "X-A", "Accept-Encoding-X"))
    assert _cache_policy(**{setting: False}, **_headers("whitelist", "Accept-Encoding"))
    # The parameter EnableAcceptEncodingGzip cannot be set to true when accept-encoding header is
    # whitelisted in cache policy.
    assert not _cache_policy(**{setting: True}, **_headers("whitelist", "X-A", "Accept-Encoding"))
    assert not _cache_policy(**{setting: True}, **_headers("whitelist", "accept-encoding"))


def test_origin_request_policy_headers():
    cloudfront = "allViewerAndWhitelistCloudFront"
    assert _origin_request_policy(**_headers("allViewer"))
    assert _origin_request_policy(**_headers("allExcept", "X-A"))
    assert _origin_request_policy(**_headers(cloudfront, "CloudFront-Viewer-Country"))
    assert _origin_request_policy(**_headers(cloudfront, "cloudfront-viewer-country"))
    assert _origin_request_policy(**_headers(cloudfront, "CLOUDFRONT-VIEWER-COUNTRY"))
    # The parameter Headers needs to be provided when HeaderBehavior is allExcept.
    assert not _origin_request_policy(**_headers("allExcept"))
    assert not _origin_request_policy(**_headers(cloudfront))
    # The parameter Headers contains X-A that is not a valid CloudFront-* header.
    assert not _origin_request_policy(**_headers(cloudfront, "CloudFront-Viewer-Country", "X-A"))


# --------------------------------------------------------- ResponseHeadersPolicy


def _response_headers_policy(**config):
    instance = {"ResponseHeadersPolicyConfig": {"Name": "my-policy_1", **config}}
    return _is_valid(RESPONSE_HEADERS_POLICY, "aws_cloudfront_responseheaderspolicy", instance)


def _xss(**xss):
    return {"SecurityHeadersConfig": {"XSSProtection": xss}}


def _custom(*names):
    return {"CustomHeadersConfig": {"Items": [{"Header": n, "Value": "1"} for n in names]}}


def _remove(*names):
    return {"RemoveHeadersConfig": {"Items": [{"Header": n} for n in names]}}


URI = "https://example.com/r"


@pytest.mark.parametrize(
    "config",
    [
        {},
        _custom("X-A", "X-B"),
        _custom("X-Transfer-Encoding", "Transfer-Encoding-X"),
        _custom(),
        _remove(),
        _remove("Server", "X-A"),
        _remove("X-Content-Encoding", "Content-Encoding-X"),
        {"ServerTimingHeadersConfig": {"Enabled": False}},
        {"ServerTimingHeadersConfig": {"Enabled": True, "SamplingRate": 0}},
        _xss(Protection=True, ModeBlock=True),
        _xss(Protection=True, ModeBlock=False, ReportUri=URI),
        _xss(Protection=True, ReportUri=URI),
        _xss(Protection=False),
        _xss(Protection=False, ModeBlock=False),
    ],
)
def test_response_headers_policy_valid(config):
    assert _response_headers_policy(**config)


@pytest.mark.parametrize(
    "config",
    [
        # The parameter bad name! contains characters other than alphanumericals, dashes, and
        # underscores.
        {"Name": "bad name!"},
        # The parameter CustomHeaders contains Transfer-Encoding that is not allowed.
        _custom("Transfer-Encoding"),
        _custom("X-Edge-A"),
        # The parameter RemoveHeaders contains Content-Encoding that is not allowed.
        _remove("Content-Encoding"),
        _remove("transfer-encoding"),
        _remove("X-Amz-Cf-Pop"),
        # The parameter STH Sampling Rate is required.
        {"ServerTimingHeadersConfig": {"Enabled": True}},
        # The parameter X-XSS-Protection cannot contain both Report URI and Mode block.
        _xss(Protection=True, ModeBlock=True, ReportUri=URI),
        _xss(Protection=True, ModeBlock=True, ReportUri=""),
        # The parameter X-XSS-Protection cannot contain Report URI or Mode block when protection
        # is 0.
        _xss(Protection=False, ReportUri=URI),
        _xss(Protection=False, ReportUri=""),
        _xss(Protection=False, ModeBlock=True),
    ],
)
def test_response_headers_policy_invalid(config):
    assert not _response_headers_policy(**config)


def test_response_headers_policy_unique_keys():
    patches = {p["path"]: p["value"] for p in _load_manual("aws_cloudfront_responseheaderspolicy")}
    # The parameter HeaderName : X-A is invalid as it is a duplicate.
    path = "/definitions/CustomHeadersConfig/properties/Items/uniqueKeys"
    assert patches[path] == ["Header"]
