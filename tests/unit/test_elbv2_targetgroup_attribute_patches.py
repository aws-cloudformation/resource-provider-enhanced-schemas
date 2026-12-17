"""Manual patch constraints on AWS::ElasticLoadBalancingV2::TargetGroup attributes."""

from __future__ import annotations

import json

import pytest
from jsonschema import Draft7Validator, validators

from cfn_schemas.assembly import apply_patches, translate_custom_keywords

from .test_manual_patches import _load_manual, _regex_pattern

Validator = validators.extend(Draft7Validator, {"pattern": _regex_pattern})

# The properties the patches touch, typed as in the registry schema.
BASE = {
    "type": "object",
    "properties": {
        "HealthCheckIntervalSeconds": {"type": "integer"},
        "Protocol": {"type": "string"},
        "TargetGroupAttributes": {
            "type": "array",
            "items": {"$ref": "#/definitions/TargetGroupAttribute"},
        },
        "TargetType": {"type": "string"},
        "UnhealthyThresholdCount": {"type": "integer"},
    },
    "definitions": {
        "TargetGroupAttribute": {
            "type": "object",
            "properties": {"Key": {"type": "string"}, "Value": {"type": "string"}},
        },
    },
}


@pytest.fixture(scope="module")
def validator():
    patched = apply_patches(
        json.loads(json.dumps(BASE)), _load_manual("aws_elasticloadbalancingv2_targetgroup")
    )
    return Validator(translate_custom_keywords(patched))


def _tg(*attrs, **props):
    return {
        "Protocol": "HTTP",
        **props,
        "TargetGroupAttributes": [{"Key": k, "Value": v} for k, v in attrs],
    }


GENEVE = {"Protocol": "GENEVE", "TargetType": "ip"}


@pytest.mark.parametrize(
    "tg",
    [
        _tg(("stickiness.enabled", "false")),
        _tg(("stickiness.enabled", "True")),
        _tg(("load_balancing.algorithm.type", "least_outstanding_requests")),
        _tg(
            ("load_balancing.algorithm.type", "weighted_random"),
            ("load_balancing.algorithm.anomaly_mitigation", "on"),
        ),
        _tg(
            ("load_balancing.algorithm.type", "least_outstanding_requests"),
            ("load_balancing.algorithm.anomaly_mitigation", "on"),
        ),
        _tg(("load_balancing.algorithm.anomaly_mitigation", "off")),
        _tg(("load_balancing.cross_zone.enabled", "use_load_balancer_configuration")),
        _tg(("load_balancing.cross_zone.enabled", "true")),
        _tg(("stickiness.app_cookie.duration_seconds", "604800")),
        _tg(("stickiness.lb_cookie.duration_seconds", "1")),
        _tg(("deregistration_delay.timeout_seconds", "0")),
        _tg(("deregistration_delay.timeout_seconds", "3600")),
        _tg(("deregistration_delay.timeout_seconds", "010")),
        _tg(("slow_start.duration_seconds", "0")),
        _tg(("slow_start.duration_seconds", "30")),
        _tg(("slow_start.duration_seconds", "900")),
        _tg(("target_health_state.unhealthy.draining_interval_seconds", "360000"), Protocol="TCP"),
        _tg(("target_group_health.dns_failover.minimum_healthy_targets.count", "off")),
        _tg(("target_group_health.dns_failover.minimum_healthy_targets.count", "1")),
        _tg(("target_group_health.dns_failover.minimum_healthy_targets.percentage", "100")),
        _tg(
            ("stickiness.enabled", "true"),
            ("stickiness.type", "app_cookie"),
            ("stickiness.app_cookie.cookie_name", "session"),
        ),
        _tg(("stickiness.enabled", "false"), ("stickiness.type", "app_cookie")),
        _tg(("stickiness.type", "source_ip"), Protocol="TCP"),
        _tg(("stickiness.type", "lb_cookie")),
        _tg(("stickiness.type", "source_ip_dest_ip"), **GENEVE),
        _tg(
            ("target_failover.on_deregistration", "rebalance"),
            ("target_failover.on_unhealthy", "rebalance"),
            **GENEVE,
        ),
        _tg(
            ("target_health_state.unhealthy.connection_termination.enabled", "false"),
            ("target_health_state.unhealthy.draining_interval_seconds", "60"),
            Protocol="TCP",
        ),
        _tg(("preserve_client_ip.enabled", "true"), Protocol="TCP"),
        _tg(("preserve_client_ip.enabled", "true"), Protocol="UDP"),
        _tg(("send_tcp_reset.on_unhealthy.enabled", "true"), **GENEVE),
        {
            "TargetType": "lambda",
            "TargetGroupAttributes": [
                {"Key": "lambda.multi_value_headers.enabled", "Value": "true"}
            ],
        },
    ],
)
def test_accepts(validator, tg):
    assert list(validator.iter_errors(tg)) == []


@pytest.mark.parametrize(
    "tg",
    [
        # Target group attribute keys must be unique: '[load_balancing.algorithm.type]'
        _tg(
            ("load_balancing.algorithm.type", "round_robin"),
            ("load_balancing.algorithm.type", "round_robin"),
        ),
        # The value of 'stickiness.enabled' must be 'true' or 'false', but was '1'
        _tg(("stickiness.enabled", "1")),
        # 'Load balancer algorithm' must be one of [round_robin, weighted_random, least_outstanding_requests]
        _tg(("load_balancing.algorithm.type", "random")),
        # 'load_balancing.algorithm.anomaly_mitigation' must be one of [off, on]
        _tg(
            ("load_balancing.algorithm.type", "weighted_random"),
            ("load_balancing.algorithm.anomaly_mitigation", "yes"),
        ),
        # 'load_balancing.cross_zone.enabled' must be one of use_load_balancer_configuration,true,false
        _tg(("load_balancing.cross_zone.enabled", "maybe")),
        # 'stickiness.app_cookie.duration_seconds' value '700000' must be between '1-604800' inclusive
        _tg(("stickiness.app_cookie.duration_seconds", "700000")),
        # 'stickiness.lb_cookie.duration_seconds' value '0' must be between '1-604800' inclusive
        _tg(("stickiness.lb_cookie.duration_seconds", "0")),
        # 'deregistration_delay.timeout_seconds' value '3601' must be between '0-3600' inclusive
        _tg(("deregistration_delay.timeout_seconds", "3601")),
        _tg(("deregistration_delay.timeout_seconds", "-1")),
        # The value of 'deregistration_delay.timeout_seconds' must be a valid integer
        _tg(("deregistration_delay.timeout_seconds", "30.0")),
        # 'slow_start.duration_seconds' value '901' must be between '30-900' inclusive
        _tg(("slow_start.duration_seconds", "901")),
        _tg(("slow_start.duration_seconds", "29")),
        # 'target_health_state.unhealthy.draining_interval_seconds' value '400000' must be between '0-360000' inclusive
        _tg(("target_health_state.unhealthy.draining_interval_seconds", "400000"), Protocol="TCP"),
        # The value of 'target_group_health.dns_failover.minimum_healthy_targets.count' must be 'off' or a positive integer
        _tg(("target_group_health.dns_failover.minimum_healthy_targets.count", "0")),
        # ... must be 'off' or an integer from 1 to 100 inclusive
        _tg(("target_group_health.dns_failover.minimum_healthy_targets.percentage", "101")),
        _tg(("target_group_health.dns_failover.minimum_healthy_targets.percentage", "0")),
        # You must set an application cookie name to enable stickiness of type 'app_cookie'
        _tg(("stickiness.enabled", "true"), ("stickiness.type", "app_cookie")),
        # Stickiness type 'lb_cookie' is not supported for target groups with the TCP protocol
        _tg(("stickiness.type", "lb_cookie"), Protocol="TCP"),
        _tg(("stickiness.type", "source_ip")),
        # 'source_ip' must be one of [source_ip_dest_ip_proto, source_ip_dest_ip]
        _tg(("stickiness.type", "source_ip"), **GENEVE),
        # You cannot enable both anomaly mitigation and round robin algorithm on a target group
        _tg(("load_balancing.algorithm.anomaly_mitigation", "on")),
        _tg(
            ("load_balancing.algorithm.type", "round_robin"),
            ("load_balancing.algorithm.anomaly_mitigation", "on"),
        ),
        # Target group attribute keys 'target_failover.on_unhealthy' and 'target_failover.on_deregistration' must ...
        _tg(
            ("target_failover.on_deregistration", "rebalance"),
            ("target_failover.on_unhealthy", "no_rebalance"),
            **GENEVE,
        ),
        # 'balance' must be one of [rebalance, no_rebalance]
        _tg(
            ("target_failover.on_deregistration", "balance"),
            ("target_failover.on_unhealthy", "balance"),
            **GENEVE,
        ),
        # You cannot have both '...connection_termination.enabled' and '...draining_interval_seconds' enabled ...
        _tg(
            ("target_health_state.unhealthy.connection_termination.enabled", "true"),
            ("target_health_state.unhealthy.draining_interval_seconds", "60"),
            Protocol="TCP",
        ),
        # A target group with target type 'lambda' does not support the attribute deregistration_delay.timeout_seconds
        {
            "TargetType": "lambda",
            "TargetGroupAttributes": [
                {"Key": "deregistration_delay.timeout_seconds", "Value": "30"}
            ],
        },
        # A target group with HTTP protocol does not support the attribute preserve_client_ip.enabled
        _tg(("preserve_client_ip.enabled", "true")),
        # A target group with TCP protocol does not support the attribute slow_start.duration_seconds
        _tg(("slow_start.duration_seconds", "60"), Protocol="TCP"),
        # preserve_client_ip.enabled cannot be false if the target group protocol is UDP or TCP_UDP.
        _tg(("preserve_client_ip.enabled", "false"), Protocol="UDP"),
        # Target group attribute key 'send_tcp_reset.on_unhealthy.enabled' is not recognized
        _tg(("send_tcp_reset.on_unhealthy.enabled", "true"), Protocol="TCP"),
    ],
)
def test_rejects(validator, tg):
    assert list(validator.iter_errors(tg)) != []
