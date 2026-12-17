"""Manual patch constraints on AWS::Batch::JobQueue, SchedulingPolicy, ServiceEnvironment
and ConsumableResource."""

from __future__ import annotations

import json

import pytest
from jsonschema import Draft7Validator, validators

from cfn_schemas.assembly import apply_patches, translate_custom_keywords

from .test_manual_patches import _load_manual, _regex_pattern

Validator = validators.extend(Draft7Validator, {"pattern": _regex_pattern})

_STR = {"type": "string"}
_INT = {"type": "integer"}
_NUM = {"type": "number"}


def _obj(**props):
    return {"type": "object", "properties": props}


def _ref(name):
    return {"$ref": f"#/definitions/{name}"}


def _list(item):
    return {"type": "array", "items": item}


def _validator(base, resource_dir):
    patched = apply_patches(json.loads(json.dumps(base)), _load_manual(resource_dir))
    return Validator(translate_custom_keywords(patched))


def _errors(validator, instance):
    return list(validator.iter_errors(instance))


# ---------------------------------------------------------------- JobQueue

JOB_QUEUE = {
    "type": "object",
    "properties": {
        "ComputeEnvironmentOrder": _list(_obj(ComputeEnvironment=_STR, Order=_INT)),
        "JobQueueName": {"type": "string", "minLength": 1, "maxLength": 128},
        "JobQueueType": _STR,
        "JobStateTimeLimitActions": _list(
            _obj(
                Action={"type": "string", "enum": ["CANCEL", "TERMINATE"]},
                MaxTimeSeconds=_INT,
                Reason=_STR,
                State=_STR,
            )
        ),
        "Priority": _INT,
        "SchedulingPolicyArn": _ref("ResourceArn"),
        "ServiceEnvironmentOrder": _list(_obj(Order=_INT, ServiceEnvironment=_STR)),
    },
    "definitions": {"ResourceArn": _STR},
}

CE = [{"ComputeEnvironment": "ce-a", "Order": 1}]
SE = [{"ServiceEnvironment": "se-a", "Order": 1}]
SP_ARN = "arn:aws:batch:us-east-1:123456789012:scheduling-policy/sp"


def _action(action, reason="MISCONFIGURATION:COMPUTE_ENVIRONMENT_MAX_RESOURCE"):
    return {"Action": action, "MaxTimeSeconds": 600, "Reason": reason, "State": "RUNNABLE"}


@pytest.fixture(scope="module")
def job_queue():
    return _validator(JOB_QUEUE, "aws_batch_jobqueue")


@pytest.mark.parametrize(
    "queue",
    [
        pytest.param({"Priority": 1, "ComputeEnvironmentOrder": CE}, id="minimal"),
        pytest.param(
            {"Priority": 1, "ComputeEnvironmentOrder": CE, "JobQueueName": "my-queue_1"},
            id="name",
        ),
        pytest.param(
            {
                "Priority": 1,
                "ComputeEnvironmentOrder": [
                    {"ComputeEnvironment": "ce-a", "Order": 1},
                    {"ComputeEnvironment": "ce-b", "Order": 2},
                    {"ComputeEnvironment": "ce-c", "Order": 3},
                ],
            },
            id="three environments",
        ),
        pytest.param(
            {
                "Priority": 1,
                "ComputeEnvironmentOrder": CE,
                "JobStateTimeLimitActions": [
                    _action("CANCEL"),
                    _action("CANCEL", "MISCONFIGURATION:JOB_RESOURCE_REQUIREMENT"),
                ],
            },
            id="cancel actions with distinct reasons",
        ),
        pytest.param(
            {"Priority": 1, "ComputeEnvironmentOrder": CE, "JobQueueType": "ECS"},
            id="explicit ECS",
        ),
        pytest.param(
            {"Priority": 1, "ComputeEnvironmentOrder": CE, "SchedulingPolicyArn": SP_ARN},
            id="scheduling policy",
        ),
        pytest.param(
            {
                "Priority": 1,
                "JobQueueType": "SAGEMAKER_TRAINING",
                "ServiceEnvironmentOrder": SE,
                "JobStateTimeLimitActions": [_action("TERMINATE")],
            },
            id="sagemaker",
        ),
        pytest.param(
            {"Priority": 1, "JobQueueType": "EKS", "ComputeEnvironmentOrder": CE},
            id="eks",
        ),
    ],
)
def test_job_queue_valid(job_queue, queue):
    assert _errors(job_queue, queue) == []


@pytest.mark.parametrize(
    "queue",
    [
        pytest.param(
            {"Priority": 1, "ComputeEnvironmentOrder": CE, "JobQueueName": "my queue!"},
            id="name characters",
        ),
        pytest.param(
            {
                "Priority": 1,
                "ComputeEnvironmentOrder": [
                    {"ComputeEnvironment": f"ce-{i}", "Order": i} for i in range(4)
                ],
            },
            id="four environments",
        ),
        pytest.param(
            {"Priority": 1, "ComputeEnvironmentOrder": CE + CE},
            id="duplicate environment",
        ),
        pytest.param(
            {"Priority": 1, "ComputeEnvironmentOrder": []},
            id="empty compute environment order",
        ),
        pytest.param(
            {
                "Priority": 1,
                "ComputeEnvironmentOrder": CE,
                "JobStateTimeLimitActions": [_action("TERMINATE")],
            },
            id="terminate on an ECS queue",
        ),
        pytest.param(
            {
                "Priority": 1,
                "ComputeEnvironmentOrder": CE,
                "JobStateTimeLimitActions": [_action("CANCEL"), _action("CANCEL")],
            },
            id="duplicate state and reason",
        ),
        pytest.param(
            {
                "Priority": 1,
                "ComputeEnvironmentOrder": CE,
                "SchedulingPolicyArn": "arn:aws:batch:us-east-1:123456789012:compute-environment/x",
            },
            id="not a scheduling policy ARN",
        ),
        pytest.param(
            {"Priority": 1, "JobQueueType": "ECS", "ServiceEnvironmentOrder": SE},
            id="service environment on an ECS queue",
        ),
        pytest.param(
            {"Priority": 1, "JobQueueType": "SAGEMAKER_TRAINING", "ComputeEnvironmentOrder": CE},
            id="sagemaker without service environment",
        ),
        pytest.param(
            {"Priority": 1, "JobQueueType": "SAGEMAKER_TRAINING", "ServiceEnvironmentOrder": []},
            id="sagemaker with empty service environment order",
        ),
        pytest.param(
            {
                "Priority": 1,
                "JobQueueType": "SAGEMAKER_TRAINING",
                "ServiceEnvironmentOrder": SE + [{"ServiceEnvironment": "se-b", "Order": 2}],
            },
            id="two service environments",
        ),
        pytest.param(
            {
                "Priority": 1,
                "JobQueueType": "SAGEMAKER_TRAINING",
                "ServiceEnvironmentOrder": SE,
                "JobStateTimeLimitActions": [_action("CANCEL")],
            },
            id="cancel on a sagemaker queue",
        ),
    ],
)
def test_job_queue_invalid(job_queue, queue):
    assert _errors(job_queue, queue)


def test_job_queue_unique_keys():
    patches = {p["path"]: p["value"] for p in _load_manual("aws_batch_jobqueue")}
    assert patches["/properties/ComputeEnvironmentOrder/uniqueKeys"] == ["ComputeEnvironment"]
    assert patches["/properties/ComputeEnvironmentOrder/allOf"] == [{"uniqueKeys": ["Order"]}]
    assert patches["/properties/JobStateTimeLimitActions/uniqueKeys"] == ["State", "Reason"]


# -------------------------------------------------------- SchedulingPolicy

SCHEDULING_POLICY = {
    "type": "object",
    "properties": {
        "FairsharePolicy": _ref("FairsharePolicy"),
        "Name": {"type": "string", "pattern": ""},
        "QuotaSharePolicy": _ref("QuotaSharePolicy"),
    },
    "definitions": {
        "FairsharePolicy": _obj(
            ComputeReservation=_NUM,
            ShareDecaySeconds=_NUM,
            ShareDistribution=_list(_ref("ShareAttributes")),
        ),
        "QuotaSharePolicy": _obj(
            IdleResourceAssignmentStrategy={"type": "string", "enum": ["FIFO"]}
        ),
        "ShareAttributes": _obj(
            ShareIdentifier=_STR, WeightFactor={"type": "number", "minimum": 0, "maximum": 1000}
        ),
    },
}


def _shares(*ids, weight=1):
    return {"ShareDistribution": [{"ShareIdentifier": i, "WeightFactor": weight} for i in ids]}


@pytest.fixture(scope="module")
def scheduling_policy():
    return _validator(SCHEDULING_POLICY, "aws_batch_schedulingpolicy")


@pytest.mark.parametrize(
    "policy",
    [
        pytest.param({}, id="empty"),
        pytest.param({"Name": "my-policy_1", "FairsharePolicy": _shares("teamA")}, id="name"),
        pytest.param({"FairsharePolicy": _shares("teamA", "teamB*")}, id="trailing wildcard"),
        pytest.param({"FairsharePolicy": _shares("teamA", weight=0.0001)}, id="lowest weight"),
        pytest.param({"FairsharePolicy": _shares("teamA", weight=999.9999)}, id="highest weight"),
        pytest.param({"FairsharePolicy": _shares(*[f"t{i}" for i in range(500)])}, id="500 shares"),
        pytest.param(
            {"QuotaSharePolicy": {"IdleResourceAssignmentStrategy": "FIFO"}}, id="quota share"
        ),
    ],
)
def test_scheduling_policy_valid(scheduling_policy, policy):
    assert _errors(scheduling_policy, policy) == []


@pytest.mark.parametrize(
    "policy",
    [
        pytest.param({"Name": "my policy!"}, id="name characters"),
        pytest.param(
            {
                "FairsharePolicy": _shares("teamA"),
                "QuotaSharePolicy": {"IdleResourceAssignmentStrategy": "FIFO"},
            },
            id="fair share and quota share",
        ),
        pytest.param({"QuotaSharePolicy": {}}, id="quota share without strategy"),
        pytest.param({"FairsharePolicy": _shares(*[f"t{i}" for i in range(501)])}, id="501 shares"),
        pytest.param({"FairsharePolicy": _shares("teamA", "teamA")}, id="duplicate share"),
        pytest.param(
            {"FairsharePolicy": {"ShareDistribution": [{"WeightFactor": 1}]}},
            id="share without identifier",
        ),
        pytest.param({"FairsharePolicy": _shares("team A!")}, id="identifier characters"),
        pytest.param({"FairsharePolicy": _shares("te*am")}, id="wildcard not last"),
        pytest.param({"FairsharePolicy": _shares("teamA", weight=0)}, id="zero weight"),
        pytest.param({"FairsharePolicy": _shares("teamA", weight=1000)}, id="weight 1000"),
    ],
)
def test_scheduling_policy_invalid(scheduling_policy, policy):
    assert _errors(scheduling_policy, policy)


# ------------------------------------------------------ ServiceEnvironment

SERVICE_ENVIRONMENT = {
    "type": "object",
    "properties": {
        "CapacityLimits": _ref("CapacityLimits"),
        "ServiceEnvironmentName": _STR,
        "ServiceEnvironmentType": _STR,
    },
    "definitions": {
        "CapacityLimit": _obj(CapacityUnit=_STR, MaxCapacity=_INT),
        "CapacityLimits": _list(_ref("CapacityLimit")),
    },
}


def _limits(*units, cap=5):
    return [{"CapacityUnit": u, "MaxCapacity": cap} for u in units]


@pytest.fixture(scope="module")
def service_environment():
    return _validator(SERVICE_ENVIRONMENT, "aws_batch_serviceenvironment")


@pytest.mark.parametrize(
    "env",
    [
        pytest.param({"CapacityLimits": _limits("NUM_INSTANCES")}, id="instances"),
        pytest.param({"CapacityLimits": _limits("ml.m6i.xlarge", "ml.g5.2xlarge")}, id="types"),
        pytest.param(
            {"CapacityLimits": _limits("NUM_INSTANCES", cap=1), "ServiceEnvironmentName": "a-b_1"},
            id="one instance and a name",
        ),
        pytest.param(
            {"CapacityLimits": _limits(*[f"ml.m5.{i}xlarge" for i in (2, 4, 8, 12, 16)])},
            id="five limits",
        ),
    ],
)
def test_service_environment_valid(service_environment, env):
    assert _errors(service_environment, env) == []


@pytest.mark.parametrize(
    "env",
    [
        pytest.param({"CapacityLimits": []}, id="no limits"),
        pytest.param(
            {"CapacityLimits": _limits(*[f"ml.m5.{i}xlarge" for i in (1, 2, 4, 8, 12, 16)])},
            id="six limits",
        ),
        pytest.param(
            {"CapacityLimits": _limits("NUM_INSTANCES", "ml.m6i.xlarge")}, id="mixed units"
        ),
        pytest.param({"CapacityLimits": _limits("VCPU")}, id="unknown unit"),
        pytest.param({"CapacityLimits": _limits("NUM_INSTANCES", cap=0)}, id="zero capacity"),
        pytest.param(
            {"CapacityLimits": _limits("NUM_INSTANCES"), "ServiceEnvironmentName": "my env!"},
            id="name characters",
        ),
    ],
)
def test_service_environment_invalid(service_environment, env):
    assert _errors(service_environment, env)


# ------------------------------------------------------ ConsumableResource

CONSUMABLE_RESOURCE = {
    "type": "object",
    "properties": {
        "ConsumableResourceName": {"type": "string", "pattern": ""},
        "ResourceType": _STR,
        "TotalQuantity": _INT,
    },
}


@pytest.fixture(scope="module")
def consumable_resource():
    return _validator(CONSUMABLE_RESOURCE, "aws_batch_consumableresource")


@pytest.mark.parametrize(
    "resource, valid",
    [
        pytest.param({"ConsumableResourceName": "lic-a_1", "TotalQuantity": 0}, True, id="ok"),
        pytest.param({"ConsumableResourceName": "lic a!", "TotalQuantity": 1}, False, id="name"),
        pytest.param({"TotalQuantity": -1}, False, id="negative quantity"),
    ],
)
def test_consumable_resource(consumable_resource, resource, valid):
    assert (_errors(consumable_resource, resource) == []) is valid
