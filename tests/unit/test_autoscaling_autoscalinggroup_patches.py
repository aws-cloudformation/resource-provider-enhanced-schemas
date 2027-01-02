"""Manual patch constraints on AWS::AutoScaling::AutoScalingGroup."""

from __future__ import annotations

import json

import pytest
from jsonschema import Draft7Validator, validators

from cfn_schemas.assembly import apply_patches, translate_custom_keywords

from .test_manual_patches import _load_manual, _regex_pattern

Validator = validators.extend(Draft7Validator, {"pattern": _regex_pattern})

_STR = {"type": "string"}
_INT = {"type": "integer"}


def _obj(**props):
    return {"type": "object", "properties": props}


def _ref(name):
    return {"$ref": f"#/definitions/{name}"}


def _list(items):
    return {"type": "array", "items": items}


BASE = {
    "type": "object",
    "properties": {
        "AvailabilityZoneIds": _list(_STR),
        "AvailabilityZones": _list(_STR),
        "CapacityReservationSpecification": _ref("CapacityReservationSpecification"),
        "Cooldown": _STR,
        "DesiredCapacityType": _STR,
        "HealthCheckGracePeriod": _INT,
        "HealthCheckType": _STR,
        "InstanceId": _STR,
        "LaunchTemplate": _ref("LaunchTemplateSpecification"),
        "LifecycleHookSpecificationList": _list(_ref("LifecycleHookSpecification")),
        "MaxInstanceLifetime": _INT,
        "MixedInstancesPolicy": _ref("MixedInstancesPolicy"),
        "NotificationConfiguration": _ref("NotificationConfiguration"),
        "NotificationConfigurations": _list(_ref("NotificationConfiguration")),
        "VPCZoneIdentifier": _list(_STR),
    },
    "definitions": {
        "CapacityReservationSpecification": _obj(
            CapacityReservationPreference=_STR,
            CapacityReservationTarget=_obj(
                CapacityReservationIds=_list(_STR), CapacityReservationResourceGroupArns=_list(_STR)
            ),
        ),
        "InstanceRequirements": _obj(
            AllowedInstanceTypes=_list(_STR),
            ExcludedInstanceTypes=_list(_STR),
            MaxSpotPriceAsPercentageOfOptimalOnDemandPrice=_INT,
            SpotMaxPricePercentageOverLowestPrice=_INT,
        ),
        "InstancesDistribution": _obj(
            OnDemandAllocationStrategy=_STR,
            OnDemandBaseCapacity=_INT,
            OnDemandPercentageAboveBaseCapacity=_INT,
            SpotAllocationStrategy=_STR,
            SpotInstancePools=_INT,
        ),
        "LaunchTemplate": _obj(
            LaunchTemplateSpecification=_ref("LaunchTemplateSpecification"),
            Overrides=_list(_ref("LaunchTemplateOverrides")),
        ),
        "LaunchTemplateOverrides": _obj(
            InstanceRequirements=_ref("InstanceRequirements"),
            InstanceType=_STR,
            WeightedCapacity=_STR,
        ),
        "LaunchTemplateSpecification": _obj(LaunchTemplateId=_STR, LaunchTemplateName=_STR),
        "LifecycleHookSpecification": _obj(
            DefaultResult=_STR,
            HeartbeatTimeout=_INT,
            LifecycleHookName=_STR,
            LifecycleTransition=_STR,
            NotificationTargetARN=_STR,
            RoleARN=_STR,
        ),
        "MixedInstancesPolicy": _obj(
            InstancesDistribution=_ref("InstancesDistribution"),
            LaunchTemplate=_ref("LaunchTemplate"),
        ),
        "NotificationConfiguration": {
            **_obj(NotificationTypes=_list(_STR), TopicARN={"type": ["string", "array"]}),
            "required": ["TopicARN"],
        },
    },
}

TEMPLATE = {"LaunchTemplateId": "lt-0123456789abcdef0"}
TOPIC = "arn:aws:sns:us-east-1:123456789012:topic"
RESERVATION_GROUP = "arn:aws:resource-groups:us-east-1:123456789012:group/reservations"
REQUIREMENTS = {"VCpuCount": {"Min": 1}, "MemoryMiB": {"Min": 1024}}
TYPES = [{"InstanceType": "t3.micro"}, {"InstanceType": "t3.small"}]


def _group(**props):
    return {"AvailabilityZones": ["us-east-1a"], "LaunchTemplate": TEMPLATE, **props}


def _mixed(overrides=None, props=None, **distribution):
    launch = {"LaunchTemplateSpecification": TEMPLATE}
    if overrides is not None:
        launch["Overrides"] = overrides
    return {
        "AvailabilityZones": ["us-east-1a"],
        "MixedInstancesPolicy": {"LaunchTemplate": launch, "InstancesDistribution": distribution},
        **(props or {}),
    }


def _by_requirements(**requirements):
    return [{"InstanceRequirements": {**REQUIREMENTS, **requirements}}]


def _reservation(preference, target):
    return _group(
        CapacityReservationSpecification={
            "CapacityReservationPreference": preference,
            "CapacityReservationTarget": target,
        }
    )


@pytest.fixture(scope="module")
def group_validator():
    patched = apply_patches(
        json.loads(json.dumps(BASE)), _load_manual("aws_autoscaling_autoscalinggroup")
    )
    return Validator(translate_custom_keywords(patched))


@pytest.mark.parametrize(
    "group",
    [
        pytest.param(_group(), id="minimal"),
        pytest.param({"VPCZoneIdentifier": ["subnet-1"], "LaunchTemplate": TEMPLATE}, id="subnets"),
        pytest.param(
            _group(AvailabilityZones=[], AvailabilityZoneIds=["use1-az1"]),
            id="zone ids beside empty zones",
        ),
        pytest.param({"LaunchTemplate": TEMPLATE}, id="zones left to the launch template"),
        pytest.param(_group(Cooldown="0", HealthCheckGracePeriod=0), id="zeros"),
        pytest.param(_group(Cooldown="+5"), id="cooldown with plus sign"),
        pytest.param(_group(Cooldown=""), id="empty cooldown"),
        pytest.param(_group(MaxInstanceLifetime=0), id="lifetime 0, accepted on update"),
        pytest.param(_group(MaxInstanceLifetime=86400), id="lifetime one day"),
        pytest.param(_group(MaxInstanceLifetime=31536000), id="lifetime one year"),
        pytest.param(_group(DesiredCapacityType="units"), id="units"),
        pytest.param(
            _mixed(TYPES, {"DesiredCapacityType": "units"}), id="units with instance types"
        ),
        pytest.param(_mixed(_by_requirements(), {"DesiredCapacityType": "vcpu"}), id="vcpu"),
        pytest.param(
            _mixed(_by_requirements(), {"DesiredCapacityType": "memory-mib"}), id="memory-mib"
        ),
        pytest.param(
            _group(CapacityReservationSpecification={"CapacityReservationPreference": "none"}),
            id="none without target",
        ),
        pytest.param(
            _mixed(None, {"DesiredCapacityType": "vcpu"}),
            id="vcpu with the requirements in the launch template",
        ),
        pytest.param(
            _mixed([{}], {"DesiredCapacityType": "vcpu"}), id="vcpu with an empty override"
        ),
        pytest.param(
            _mixed([*_by_requirements(), {}], {"DesiredCapacityType": "vcpu"}),
            id="vcpu with requirements and an empty override",
        ),
        pytest.param(_reservation("default", {}), id="default with empty target"),
        pytest.param(
            _reservation("default", {"CapacityReservationIds": []}), id="default with empty ids"
        ),
        pytest.param(_reservation("none", {"CapacityReservationIds": []}), id="none, empty ids"),
        pytest.param(
            _reservation("default", {"CapacityReservationResourceGroupArns": []}),
            id="default with empty resource groups",
        ),
        pytest.param(
            _reservation("capacity-reservations-only", {"CapacityReservationIds": ["cr-1"]}),
            id="reservations only with target",
        ),
        pytest.param(
            _mixed(
                _by_requirements(
                    AllowedInstanceTypes=["t3.*"],
                    ExcludedInstanceTypes=[],
                    SpotMaxPricePercentageOverLowestPrice=50,
                )
            ),
            id="allowed beside empty excluded",
        ),
        pytest.param(
            _mixed(_by_requirements(AllowedInstanceTypes=[], ExcludedInstanceTypes=["m5.*"])),
            id="excluded beside empty allowed",
        ),
        pytest.param(
            _mixed(
                TYPES,
                OnDemandBaseCapacity=0,
                OnDemandPercentageAboveBaseCapacity=0,
                SpotAllocationStrategy="lowest-price",
                SpotInstancePools=20,
            ),
            id="distribution floors",
        ),
        pytest.param(
            _mixed(TYPES, OnDemandPercentageAboveBaseCapacity=100, SpotInstancePools=1),
            id="100 percent, 1 pool, default strategy",
        ),
        pytest.param(
            _mixed(
                TYPES,
                OnDemandAllocationStrategy="prioritized",
                SpotAllocationStrategy="capacity-optimized-prioritized",
            ),
            id="prioritized with types",
        ),
        pytest.param(
            _mixed(_by_requirements() + _by_requirements(AllowedInstanceTypes=["m5.*"])),
            id="two overrides by requirements",
        ),
        pytest.param(
            _mixed(
                _by_requirements(),
                OnDemandAllocationStrategy="lowest-price",
                SpotAllocationStrategy="price-capacity-optimized",
            ),
            id="lowest price with requirements",
        ),
        pytest.param(
            {
                "AvailabilityZones": ["us-east-1a"],
                "MixedInstancesPolicy": {
                    "LaunchTemplate": {
                        "LaunchTemplateSpecification": TEMPLATE,
                        "Overrides": _by_requirements(),
                    }
                },
            },
            id="requirements without distribution",
        ),
        pytest.param(_mixed([{**o, "WeightedCapacity": "1"} for o in TYPES]), id="weights on all"),
        pytest.param(
            _mixed([{"InstanceType": "t3.micro", "WeightedCapacity": "1"}, {}]),
            id="weight beside an empty override",
        ),
        pytest.param(
            _group(
                NotificationConfigurations=[
                    {"TopicARN": TOPIC, "NotificationTypes": ["autoscaling:EC2_INSTANCE_LAUNCH"]}
                ]
            ),
            id="notification",
        ),
    ],
)
def test_auto_scaling_group_valid(group_validator, group):
    assert list(group_validator.iter_errors(group)) == []


@pytest.mark.parametrize(
    "group",
    [
        # AvailabilityZones and AvailabilityZoneIds can't be used together. Specify only one of
        # these parameters.
        pytest.param(_group(AvailabilityZoneIds=["use1-az1"]), id="zones and zone ids"),
        # Value '[]' at 'availabilityZoneIds' failed to satisfy constraint: Member must have length
        # greater than or equal to 1
        pytest.param(
            {
                "VPCZoneIdentifier": ["subnet-1"],
                "AvailabilityZoneIds": [],
                "LaunchTemplate": TEMPLATE,
            },
            id="empty zone ids",
        ),
        # Value '-100' at 'defaultCooldown' failed to satisfy constraint: Member must have value
        # greater than or equal to 0
        pytest.param(_group(Cooldown="-100"), id="negative cooldown"),
        # Grace period must be a positive integer.
        pytest.param(_group(HealthCheckGracePeriod=-1), id="negative grace period"),
        # maxInstanceLifetime must be either equal to 0 or between 86400 and 31536000 seconds
        pytest.param(_group(MaxInstanceLifetime=31536001), id="lifetime 31536001"),
        # maxInstanceLifetime must be between 86400 and 31536000 seconds (inclusive).
        pytest.param(_group(MaxInstanceLifetime=-1), id="lifetime -1"),
        # The DesiredCapacityType vcpu is only allowed in mixed instances groups containing
        # InstanceRequirements. Please include a MixedInstancesPolicy with InstanceRequirements for
        # your group and try again.
        pytest.param(_group(DesiredCapacityType="vcpu"), id="vcpu with launch template"),
        pytest.param(_mixed(TYPES, {"DesiredCapacityType": "vcpu"}), id="vcpu with instance types"),
        # The DesiredCapacityType memory-mib is only allowed in mixed instances groups containing
        # InstanceRequirements. Please include a MixedInstancesPolicy with InstanceRequirements for
        # your group and try again.
        pytest.param(
            _group(DesiredCapacityType="memory-mib"), id="memory-mib with launch template"
        ),
        # You can't specify CapacityReservationPreference as default or none and provide a
        # CapacityReservationTarget in the same request.
        pytest.param(
            _reservation("none", {"CapacityReservationIds": ["cr-1"]}),
            id="reservation target with none",
        ),
        pytest.param(
            _reservation("default", {"CapacityReservationIds": ["cr-1"]}),
            id="reservation target with default",
        ),
        pytest.param(
            _reservation("none", {"CapacityReservationResourceGroupArns": [RESERVATION_GROUP]}),
            id="reservation group with none",
        ),
        # You can specify either AllowedInstanceTypes or ExcludedInstanceTypes, but not both.
        # Remove either AllowedInstanceTypes or ExcludedInstanceTypes, and try again.
        pytest.param(
            _mixed(_by_requirements(AllowedInstanceTypes=["t3.*"], ExcludedInstanceTypes=["m5.*"])),
            id="allowed and excluded types",
        ),
        # You can specify either SpotMaxPricePercentageOverLowestPrice or
        # MaxSpotPriceAsPercentageOfOptimalOnDemandPrice to select instance types for Spot
        # Instances based on price. Specify only one of these parameters, and try again.
        pytest.param(
            _mixed(
                _by_requirements(
                    SpotMaxPricePercentageOverLowestPrice=50,
                    MaxSpotPriceAsPercentageOfOptimalOnDemandPrice=50,
                )
            ),
            id="two spot price limits",
        ),
        # OnDemandBaseCapacity cannot be less than zero.
        pytest.param(_mixed(TYPES, OnDemandBaseCapacity=-1), id="on-demand base -1"),
        # Value '-1' at 'mixedInstancesPolicy.launchStrategy.onDemandCapacityOverBasePercentage'
        # failed to satisfy constraint: Member must have value greater than or equal to 0
        pytest.param(
            _mixed(TYPES, OnDemandPercentageAboveBaseCapacity=-1), id="on-demand percentage -1"
        ),
        # Value '101' at 'mixedInstancesPolicy.launchStrategy.onDemandCapacityOverBasePercentage'
        # failed to satisfy constraint: Member must have value less than or equal to 100
        pytest.param(
            _mixed(TYPES, OnDemandPercentageAboveBaseCapacity=101), id="on-demand percentage 101"
        ),
        # The number of SpotInstancePools must be between 1 and 20.
        pytest.param(
            _mixed(TYPES, SpotAllocationStrategy="lowest-price", SpotInstancePools=21),
            id="21 pools",
        ),
        pytest.param(
            _mixed(TYPES, SpotAllocationStrategy="lowest-price", SpotInstancePools=0), id="0 pools"
        ),
        # SpotInstancePools option is only available with the lowest-price allocation strategy.
        pytest.param(
            _mixed(TYPES, SpotAllocationStrategy="capacity-optimized", SpotInstancePools=2),
            id="pools with capacity-optimized",
        ),
        pytest.param(
            _mixed(TYPES, SpotAllocationStrategy="price-capacity-optimized", SpotInstancePools=2),
            id="pools with price-capacity-optimized",
        ),
        pytest.param(
            _mixed(
                TYPES, SpotAllocationStrategy="capacity-optimized-prioritized", SpotInstancePools=2
            ),
            id="pools with capacity-optimized-prioritized",
        ),
        # The parameter InstanceType cannot be used in a launch template override using instance
        # requirements.
        pytest.param(
            _mixed([{"InstanceType": "t3.micro", "InstanceRequirements": REQUIREMENTS}]),
            id="type and requirements",
        ),
        # The specified OnDemandAllocationStrategy is not valid. The prioritized allocation
        # strategy is not compatible with instance requirements. Valid options are [lowest-price].
        pytest.param(
            _mixed(_by_requirements(), OnDemandAllocationStrategy="prioritized"),
            id="prioritized with requirements",
        ),
        # The specified SpotAllocationStrategy is not valid. The capacity-optimized-prioritized
        # allocation strategy is not compatible with instance requirements. Valid options are
        # [lowest-price, capacity-optimized, price-capacity-optimized].
        pytest.param(
            _mixed(_by_requirements(), SpotAllocationStrategy="capacity-optimized-prioritized"),
            id="spot prioritized with requirements",
        ),
        # Cannot add same instance type override more than once. Remove these duplicates from the
        # request and try again: [t3.micro]
        pytest.param(_mixed([{"InstanceType": "t3.micro"}] * 2), id="same type twice"),
        # Not all instance types have a defined WeightedCapacity. Specify missing weights, or
        # remove all weights, and try again.
        pytest.param(
            _mixed(
                [
                    {"InstanceType": "t3.micro", "WeightedCapacity": "1"},
                    {"InstanceType": "t3.small"},
                ]
            ),
            id="weight on one override",
        ),
        pytest.param(
            _mixed(
                [{**_by_requirements()[0], "WeightedCapacity": "1"}]
                + _by_requirements(AllowedInstanceTypes=["m5.*"])
            ),
            id="weight on one override by requirements",
        ),
        # Value null at 'notificationTypes' failed to satisfy constraint: Member must not be null
        pytest.param(
            _group(NotificationConfigurations=[{"TopicARN": TOPIC}]),
            id="notification without types",
        ),
        # 1 validation error detected: Value null at 'notificationTypes' failed to satisfy
        # constraint: Member must not be null
        pytest.param(
            _group(NotificationConfiguration={"TopicARN": TOPIC}),
            id="singular notification without types",
        ),
        # At least one Notification Type must be specified.
        pytest.param(
            _group(NotificationConfigurations=[{"TopicARN": TOPIC, "NotificationTypes": []}]),
            id="notification with empty types",
        ),
    ],
)
def test_auto_scaling_group_invalid(group_validator, group):
    assert list(group_validator.iter_errors(group))


def test_override_instance_types_are_unique():
    # uniqueKeys degrades to uniqueItems in the standard schema, so check the patch itself.
    # Cannot add same instance type override more than once. Remove these duplicates from the
    # request and try again: [t3.micro]
    patches = {p["path"]: p["value"] for p in _load_manual("aws_autoscaling_autoscalinggroup")}
    path = "/definitions/LaunchTemplate/properties/Overrides/uniqueKeys"
    assert patches[path] == ["InstanceType"]
