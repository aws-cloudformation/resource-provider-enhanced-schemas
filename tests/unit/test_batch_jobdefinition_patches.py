"""Manual patch constraints on AWS::Batch::JobDefinition."""

from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest
from jsonschema import Draft7Validator, validators

from cfn_schemas.assembly import apply_patches, translate_custom_keywords

from .test_manual_patches import _load_manual, _regex_pattern

Validator = validators.extend(Draft7Validator, {"pattern": _regex_pattern})

SCHEMAS = Path(__file__).resolve().parents[2] / "schemas"


def _registry_schema():
    providers = json.loads((SCHEMAS / "providers" / "us-east-1.json").read_text())
    name = providers["AWS::Batch::JobDefinition"]
    return json.loads((SCHEMAS / "resources" / f"{name}.json").read_text())


@pytest.fixture(scope="module")
def validator():
    patched = apply_patches(_registry_schema(), _load_manual("aws_batch_jobdefinition"))
    return Validator(translate_custom_keywords(patched))


ROLE = "arn:aws:iam::123456789012:role/r"
IMAGE = "public.ecr.aws/amazonlinux/amazonlinux:2"


def _rr(vcpu="1", memory="2048", **extra):
    rr = [{"Type": "VCPU", "Value": vcpu}, {"Type": "MEMORY", "Value": memory}]
    rr += [{"Type": t, "Value": v} for t, v in extra.items()]
    return rr


def _ec2(**cp):
    props = {"Image": IMAGE, "ResourceRequirements": _rr()}
    props.update(cp)
    return {"Type": "container", "ContainerProperties": props}


def _fargate(**cp):
    props = {"Image": IMAGE, "ExecutionRoleArn": ROLE, "ResourceRequirements": _rr("0.25", "512")}
    props.update(cp)
    return {"Type": "container", "PlatformCapabilities": ["FARGATE"], "ContainerProperties": props}


def _without(jd, *keys):
    jd = copy.deepcopy(jd)
    for k in keys:
        del jd["ContainerProperties"][k]
    return jd


def _with(jd, **root):
    return {**copy.deepcopy(jd), **root}


def _efs(**cfg):
    return [{"Name": "v", "EfsVolumeConfiguration": {"FileSystemId": "fs-0123abcd", **cfg}}]


def _node(**range_props):
    rng = {"TargetNodes": "0:1", "Container": {"Image": IMAGE, "Vcpus": 1, "Memory": 1024}}
    rng.update(range_props)
    return {
        "Type": "multinode",
        "NodeProperties": {"MainNode": 0, "NumNodes": 2, "NodeRangeProperties": [rng]},
    }


ECS = {"TaskProperties": [{"Containers": [{"Image": IMAGE, "ResourceRequirements": _rr()}]}]}
EKS = {
    "PodProperties": {
        "Containers": [{"Image": IMAGE, "Resources": {"Limits": {"cpu": "1", "memory": "2048Mi"}}}]
    }
}
WINDOWS = {"OperatingSystemFamily": "WINDOWS_SERVER_2022_CORE", "CpuArchitecture": "X86_64"}


@pytest.mark.parametrize(
    "jd",
    [
        pytest.param(_ec2(), id="ec2"),
        pytest.param(_with(_ec2(), PlatformCapabilities=["EC2"]), id="explicit ec2"),
        pytest.param(_fargate(), id="fargate"),
        pytest.param(_with(_fargate(), PlatformCapabilities=["fargate"]), id="lower-case fargate"),
        pytest.param(
            _with(_ec2(), JobDefinitionName="my-jd_1", SchedulingPriority=9999), id="name"
        ),
        pytest.param(_with(_ec2(), SchedulingPriority=0), id="lowest priority"),
        pytest.param(_with(_ec2(), Timeout={"AttemptDurationSeconds": 60}), id="60s timeout"),
        pytest.param(_with(_ec2(), RetryStrategy={"Attempts": 1}), id="one attempt"),
        pytest.param(
            _with(
                _ec2(),
                RetryStrategy={
                    "Attempts": 10,
                    "EvaluateOnExit": [
                        {"Action": "RETRY", "OnExitCode": "13*"},
                        {"Action": "EXIT", "OnReason": "CannotPullContainer*"},
                        {"Action": "EXIT", "OnStatusReason": "x" * 512},
                    ],
                },
            ),
            id="evaluate on exit",
        ),
        pytest.param(_ec2(ResourceRequirements=None, Vcpus=1, Memory=4), id="legacy vcpus"),
        pytest.param(_ec2(ResourceRequirements=_rr("2", "2048", GPU="1")), id="ec2 gpu"),
        pytest.param(_ec2(ResourceRequirements=_rr("+1")), id="signed vcpu"),
        pytest.param(_ec2(Environment=[{"Name": "A", "Value": "1"}]), id="environment"),
        pytest.param(
            _ec2(
                LinuxParameters={
                    "MaxSwap": 0,
                    "Swappiness": 100,
                    "Tmpfs": [{"ContainerPath": "/t", "Size": 1}],
                    "Devices": [{"HostPath": "/dev/null"}],
                }
            ),
            id="linux parameters on ec2",
        ),
        pytest.param(
            _ec2(Ulimits=[{"Name": "nofile", "SoftLimit": 1, "HardLimit": 1}]), id="ulimits"
        ),
        pytest.param(_ec2(Privileged=True), id="privileged on ec2"),
        pytest.param(_fargate(Privileged=False), id="unprivileged fargate"),
        pytest.param(
            _fargate(
                EphemeralStorage={"SizeInGiB": 21}, LinuxParameters={"InitProcessEnabled": True}
            ),
            id="fargate storage",
        ),
        pytest.param(
            _fargate(
                Volumes=_efs(TransitEncryption="ENABLED"),
                FargatePlatformConfiguration={"PlatformVersion": "1.4.0"},
            ),
            id="efs on fargate 1.4.0",
        ),
        pytest.param(
            _fargate(Volumes=_efs(), FargatePlatformConfiguration={"PlatformVersion": "LATEST"}),
            id="efs on latest fargate",
        ),
        pytest.param(
            _fargate(Volumes=[{"Name": "v"}], RuntimePlatform={"CpuArchitecture": "ARM64"}),
            id="fargate arm",
        ),
        pytest.param(
            _fargate(RuntimePlatform=WINDOWS, ResourceRequirements=_rr("1", "2048")), id="windows"
        ),
        pytest.param(
            _ec2(
                Volumes=_efs(
                    TransitEncryption="ENABLED",
                    TransitEncryptionPort=65535,
                    RootDirectory="/",
                    AuthorizationConfig={"AccessPointId": "fsap-1", "Iam": "ENABLED"},
                )
            ),
            id="efs access point",
        ),
        pytest.param(
            _ec2(Volumes=_efs(AuthorizationConfig={"Iam": "DISABLED"})), id="efs without iam"
        ),
        pytest.param(_ec2(Volumes=[{"Name": "v", "Host": {"SourcePath": "/data"}}]), id="host"),
        pytest.param(
            _ec2(
                JobRoleArn=ROLE,
                Volumes=[{"Name": "v", "S3FilesVolumeConfiguration": {"FileSystemArn": "arn:x"}}],
            ),
            id="s3 files with job role",
        ),
        pytest.param(
            _fargate(Secrets=[{"Name": "s", "ValueFrom": "arn:x"}]), id="secrets with role"
        ),
        pytest.param(_ec2(Secrets=[]), id="empty secrets"),
        pytest.param(
            _with(
                _ec2(),
                ConsumableResourceProperties={
                    "ConsumableResourceList": [
                        {
                            "ConsumableResource": f"arn:aws:batch:us-east-1:1:consumable-resource/{i}",
                            "Quantity": 1,
                        }
                        for i in range(5)
                    ]
                },
            ),
            id="five consumable resources",
        ),
        pytest.param(_node(), id="multinode"),
        pytest.param(_node(TargetNodes=":"), id="open range"),
        pytest.param(
            _node(Container=None, EcsProperties=ECS, InstanceTypes=["c5.large"]),
            id="node range with ecs and instance types",
        ),
        pytest.param({"Type": "container", "EcsProperties": ECS}, id="ecs"),
        pytest.param(
            {
                "Type": "container",
                "PlatformCapabilities": ["MANAGED_INSTANCES"],
                "EcsProperties": ECS,
            },
            id="managed instances",
        ),
        pytest.param({"Type": "container", "EksProperties": EKS, "PropagateTags": False}, id="eks"),
    ],
)
def test_valid(validator, jd):
    jd = json.loads(json.dumps(jd))
    for c in [jd.get("ContainerProperties", {})] + [
        r for r in jd.get("NodeProperties", {}).get("NodeRangeProperties", [])
    ]:
        for k in [k for k, v in c.items() if v is None]:
            del c[k]
    assert list(validator.iter_errors(jd)) == []


@pytest.mark.parametrize(
    "jd",
    [
        pytest.param(_with(_ec2(), JobDefinitionName="テスト用"), id="name characters"),
        pytest.param(_with(_ec2(), SchedulingPriority=10000), id="priority 10000"),
        pytest.param(_with(_ec2(), SchedulingPriority=-1), id="priority -1"),
        pytest.param(_with(_fargate(), PlatformCapabilities=["FARGATE", "EC2"]), id="two caps"),
        pytest.param(_with(_ec2(), Timeout={"AttemptDurationSeconds": 59}), id="59s timeout"),
        pytest.param(_with(_ec2(), RetryStrategy={"Attempts": 11}), id="11 attempts"),
        pytest.param(_with(_ec2(), RetryStrategy={"Attempts": 0}), id="0 attempts"),
        pytest.param(
            _with(
                _ec2(), RetryStrategy={"EvaluateOnExit": [{"Action": "RETRY", "OnExitCode": "1"}]}
            ),
            id="evaluate on exit without attempts",
        ),
        pytest.param(
            _with(_ec2(), RetryStrategy={"Attempts": 2, "EvaluateOnExit": [{"Action": "RETRY"}]}),
            id="no condition",
        ),
        pytest.param(
            _with(
                _ec2(),
                RetryStrategy={
                    "Attempts": 2,
                    "EvaluateOnExit": [{"Action": "RETRY", "OnExitCode": "OOM"}],
                },
            ),
            id="exit code characters",
        ),
        pytest.param(
            _with(
                _ec2(),
                RetryStrategy={
                    "Attempts": 2,
                    "EvaluateOnExit": [{"Action": "RETRY", "OnStatusReason": "x" * 513}],
                },
            ),
            id="513-character status reason",
        ),
        pytest.param(_ec2(Memory=3), id="memory 3"),
        pytest.param(_ec2(Vcpus=1), id="vcpus and vcpu requirement"),
        pytest.param(_without(_ec2(), "ResourceRequirements"), id="no vcpu"),
        pytest.param(
            _ec2(ResourceRequirements=[{"Type": "MEMORY", "Value": "2048"}]), id="memory only"
        ),
        pytest.param(_ec2(ResourceRequirements=_rr() + [{"Type": "GPU"}]), id="gpu without value"),
        pytest.param(_ec2(ResourceRequirements=_rr() + [{"Value": "1"}]), id="value without type"),
        pytest.param(
            _ec2(ResourceRequirements=_rr() + [{"Type": "GPU", "Value": ""}]), id="empty value"
        ),
        pytest.param(
            _ec2(
                ResourceRequirements=[
                    {"Type": "vcpu", "Value": "1"},
                    {"Type": "MEMORY", "Value": "2048"},
                ]
            ),
            id="lower-case type",
        ),
        # uniqueKeys degrades to whole-item uniqueness in the standard build.
        pytest.param(_ec2(ResourceRequirements=_rr() + _rr()[:1]), id="duplicate type"),
        pytest.param(_ec2(ResourceRequirements=_rr(GPU="0.5")), id="half a gpu"),
        pytest.param(_ec2(ResourceRequirements=_rr("0")), id="0 vcpu on ec2"),
        pytest.param(_ec2(ResourceRequirements=_rr("0.5")), id="half a vcpu on ec2"),
        pytest.param(_ec2(Environment=[{"Value": "1"}]), id="environment without name"),
        pytest.param(_ec2(LinuxParameters={"MaxSwap": -2, "Swappiness": 1}), id="negative swap"),
        pytest.param(_ec2(LinuxParameters={"Swappiness": 150}), id="swappiness 150"),
        pytest.param(_ec2(LinuxParameters={"MaxSwap": 10}), id="swap without swappiness"),
        pytest.param(
            _ec2(LinuxParameters={"Tmpfs": [{"ContainerPath": "/t", "Size": 0}]}), id="tmpfs 0"
        ),
        pytest.param(_ec2(LinuxParameters={"Devices": [{"ContainerPath": "/d"}]}), id="device"),
        pytest.param(_ec2(Secrets=[{"Name": "s", "ValueFrom": "arn:x"}]), id="secrets"),
        pytest.param(
            _ec2(
                LogConfiguration={
                    "LogDriver": "splunk",
                    "SecretOptions": [{"Name": "splunk-token", "ValueFrom": "arn:x"}],
                }
            ),
            id="secret options",
        ),
        pytest.param(
            _ec2(Volumes=[{"Name": "v", "S3FilesVolumeConfiguration": {"FileSystemArn": "arn:x"}}]),
            id="s3 files without job role",
        ),
        pytest.param(
            _ec2(Volumes=[{"Name": "v", "Host": {"SourcePath": "/d"}, **_efs()[0]}]),
            id="two volume types",
        ),
        pytest.param(_ec2(Volumes=_efs(FileSystemId="my-file-system")), id="file system id"),
        pytest.param(_ec2(Volumes=_efs(TransitEncryptionPort=70000)), id="port 70000"),
        pytest.param(
            _ec2(Volumes=_efs(AuthorizationConfig={"AccessPointId": "fsap-1"})),
            id="access point without transit encryption",
        ),
        pytest.param(
            _ec2(
                Volumes=_efs(
                    TransitEncryption="ENABLED",
                    RootDirectory="/data",
                    AuthorizationConfig={"AccessPointId": "fsap-1"},
                )
            ),
            id="access point with a root directory",
        ),
        pytest.param(
            _ec2(
                Volumes=_efs(TransitEncryption="DISABLED", AuthorizationConfig={"Iam": "ENABLED"})
            ),
            id="iam without transit encryption",
        ),
        pytest.param(
            _ec2(FargatePlatformConfiguration={"PlatformVersion": "LATEST"}),
            id="fargate config on ec2",
        ),
        pytest.param(
            _ec2(RuntimePlatform={"CpuArchitecture": "ARM64"}), id="runtime platform on ec2"
        ),
        pytest.param(_without(_fargate(), "ExecutionRoleArn"), id="fargate without role"),
        pytest.param(_fargate(Privileged=True), id="privileged fargate"),
        pytest.param(
            _fargate(LinuxParameters={"Devices": [{"HostPath": "/dev/null"}]}), id="devices"
        ),
        pytest.param(_fargate(LinuxParameters={"SharedMemorySize": 64}), id="shared memory"),
        pytest.param(_fargate(LinuxParameters={"Swappiness": 60}), id="fargate swappiness"),
        pytest.param(
            _fargate(LinuxParameters={"Tmpfs": [{"ContainerPath": "/t", "Size": 64}]}), id="tmpfs"
        ),
        pytest.param(
            _fargate(Ulimits=[{"Name": "nofile", "SoftLimit": 1, "HardLimit": 1}]),
            id="fargate ulimits",
        ),
        pytest.param(_fargate(ResourceRequirements=_rr("1", "2048", GPU="1")), id="fargate gpu"),
        pytest.param(
            _fargate(Volumes=[{"Name": "v", "Host": {"SourcePath": "/d"}}]), id="fargate host path"
        ),
        pytest.param(_fargate(EphemeralStorage={"SizeInGiB": 20}), id="20 GiB"),
        pytest.param(_fargate(EphemeralStorage={"SizeInGiB": 201}), id="201 GiB"),
        pytest.param(
            _fargate(Volumes=_efs(), FargatePlatformConfiguration={"PlatformVersion": "1.3.0"}),
            id="efs on fargate 1.3.0",
        ),
        pytest.param(
            _fargate(RuntimePlatform={**WINDOWS, "CpuArchitecture": "ARM64"}), id="windows on arm"
        ),
        pytest.param(
            _fargate(RuntimePlatform=WINDOWS, ResourceRequirements=_rr("0.5", "1024")),
            id="windows with half a vcpu",
        ),
        pytest.param(
            _with(
                _ec2(),
                ConsumableResourceProperties={
                    "ConsumableResourceList": [
                        {
                            "ConsumableResource": f"arn:aws:batch:us-east-1:1:consumable-resource/{i}",
                            "Quantity": 1,
                        }
                        for i in range(6)
                    ]
                },
            ),
            id="six consumable resources",
        ),
        pytest.param(
            _with(
                _ec2(),
                ConsumableResourceProperties={
                    "ConsumableResourceList": [
                        {
                            "ConsumableResource": "arn:aws:batch:us-east-1:1:consumable-resource/a",
                            "Quantity": 1,
                        }
                    ]
                    * 2
                },
            ),
            id="duplicate consumable resource",
        ),
        pytest.param({"Type": "multinode"}, id="multinode without node properties"),
        pytest.param(
            {**_node(), "Type": "container", "ContainerProperties": _ec2()["ContainerProperties"]},
            id="node properties on a container job",
        ),
        pytest.param({"Type": "container"}, id="container without payload"),
        pytest.param({**_ec2(), "EcsProperties": ECS}, id="container and ecs"),
        pytest.param({**_ec2(), "EksProperties": EKS}, id="container and eks"),
        pytest.param(
            {"Type": "container", "EcsProperties": ECS, "EksProperties": EKS}, id="ecs and eks"
        ),
        pytest.param({**_node(), "EksProperties": EKS}, id="eks and node properties"),
        pytest.param(
            {"Type": "container", "EksProperties": EKS, "PropagateTags": True},
            id="eks propagate tags",
        ),
        pytest.param({**_node(), "PlatformCapabilities": ["FARGATE"]}, id="multinode on fargate"),
        pytest.param(
            {**_node(), "PlatformCapabilities": ["MANAGED_INSTANCES"]},
            id="multinode on managed instances",
        ),
        pytest.param(
            _with(_ec2(), PlatformCapabilities=["MANAGED_INSTANCES"]),
            id="container properties on managed instances",
        ),
        pytest.param(
            {**_node(), "NodeProperties": {**_node()["NodeProperties"], "NumNodes": 1001}},
            id="1001 nodes",
        ),
        pytest.param(
            {**_node(), "NodeProperties": {**_node()["NodeProperties"], "NumNodes": 0}},
            id="0 nodes",
        ),
        pytest.param(
            {
                **_node(),
                "NodeProperties": {
                    **_node()["NodeProperties"],
                    "NodeRangeProperties": _node()["NodeProperties"]["NodeRangeProperties"] * 6,
                },
            },
            id="six node ranges",
        ),
        pytest.param(_node(TargetNodes="0-1"), id="target nodes format"),
        pytest.param(_node(EcsProperties=ECS), id="container and ecs in a range"),
        pytest.param(_node(Container=None), id="range without payload"),
        pytest.param(_node(InstanceTypes=["c5.large"]), id="instance types without ecs"),
    ],
)
def test_invalid(validator, jd):
    jd = json.loads(json.dumps(jd))
    for r in jd.get("NodeProperties", {}).get("NodeRangeProperties", []):
        for k in [k for k, v in r.items() if v is None]:
            del r[k]
    assert list(validator.iter_errors(jd))


# ---- EcsProperties and EksProperties ---------------------------------------


def _ecs_container(name="main", **kw):
    return {"Name": name, "Image": IMAGE, "ResourceRequirements": _rr(), **kw}


def _ecs(*containers, caps=None, **task):
    jd = {
        "Type": "container",
        "EcsProperties": {
            "TaskProperties": [{"Containers": list(containers) or [_ecs_container()], **task}]
        },
    }
    if caps:
        jd["PlatformCapabilities"] = [caps]
    return jd


def _eks_container(name="main", limits=None, requests=None, **kw):
    res = {}
    if limits is not None:
        res["Limits"] = limits
    if requests is not None:
        res["Requests"] = requests
    if limits is None and requests is None:
        res["Limits"] = {"cpu": "1", "memory": "2048Mi"}
    return {"Name": name, "Image": IMAGE, "Resources": res, **kw}


def _eks(*containers, **pod):
    return {
        "Type": "container",
        "EksProperties": {
            "PodProperties": {"Containers": list(containers) or [_eks_container()], **pod}
        },
    }


FIRELENS = {"Type": "fluentbit"}


@pytest.mark.parametrize(
    "jd",
    [
        pytest.param(_ecs(), id="ecs"),
        pytest.param(_ecs(*[_ecs_container(f"c{i}") for i in range(10)]), id="ten containers"),
        pytest.param(_ecs(IpcMode="task", PidMode="host"), id="modes"),
        pytest.param(_ecs(_ecs_container(Essential=True)), id="essential"),
        pytest.param(
            _ecs(
                _ecs_container(Essential=False),
                _ecs_container("side", DependsOn=[{"ContainerName": "main", "Condition": "START"}]),
            ),
            id="dependency",
        ),
        pytest.param(
            _ecs(
                _ecs_container(FirelensConfiguration=FIRELENS),
                _ecs_container("app", LogConfiguration={"LogDriver": "awsfirelens"}),
            ),
            id="firelens",
        ),
        pytest.param(_ecs(caps="FARGATE", ExecutionRoleArn=ROLE), id="ecs on fargate"),
        pytest.param(
            _ecs(caps="MANAGED_INSTANCES", RuntimePlatform={"OperatingSystemFamily": "LINUX"}),
            id="linux on managed instances",
        ),
        pytest.param(
            _ecs(RuntimePlatform={"OperatingSystemFamily": "WINDOWS_SERVER_2022_CORE"}),
            id="windows on ec2 ecs",
        ),
        pytest.param(_eks(), id="eks"),
        pytest.param(
            _eks(
                _eks_container(
                    limits={"cpu": "1.25", "memory": "2048", "nvidia.com/gpu": "1"},
                    requests={"cpu": "0.5", "memory": "2048Mi", "nvidia.com/gpu": "1"},
                    ImagePullPolicy="IfNotPresent",
                ),
                _eks_container("side", limits={"cpu": "2"}, requests={"memory": "512Mi"}),
                DnsPolicy="ClusterFirstWithHostNet",
                Metadata={
                    "Namespace": "my-kube-jobs",
                    "Labels": {"app.example.com/team": "a" * 63, "env": ""},
                    "Annotations": {"example.com/note": "a" * 255},
                },
                Volumes=[
                    {"Name": "v", "EmptyDir": {"Medium": "Memory", "SizeLimit": "1024Mi"}},
                    {"Name": "w", "EmptyDir": {"Medium": "", "SizeLimit": "64"}},
                ],
            ),
            id="eks pod",
        ),
    ],
)
def test_valid_ecs_eks(validator, jd):
    assert list(validator.iter_errors(jd)) == []


@pytest.mark.parametrize(
    "jd",
    [
        pytest.param(
            {"Type": "container", "EcsProperties": {"TaskProperties": [{"Containers": []}]}},
            id="no containers",
        ),
        pytest.param(_ecs(*[_ecs_container(f"c{i}") for i in range(11)]), id="11 containers"),
        # uniqueKeys degrades to whole-item uniqueness in the standard build.
        pytest.param(_ecs(_ecs_container(), _ecs_container()), id="duplicate name"),
        pytest.param(_ecs(IpcMode="private"), id="ipc mode"),
        pytest.param(_ecs(PidMode="none"), id="pid mode"),
        pytest.param(_ecs(_ecs_container(Essential=False)), id="no essential container"),
        pytest.param(
            _ecs(_ecs_container(DependsOn=[{"ContainerName": "main", "Condition": "START"}])),
            id="dependency in a single container",
        ),
        pytest.param(
            _ecs(
                _ecs_container(Essential=False),
                _ecs_container(
                    "side", DependsOn=[{"ContainerName": "main", "Condition": "HEALTHY"}]
                ),
            ),
            id="healthy condition",
        ),
        pytest.param(_ecs(_ecs_container(FirelensConfiguration=FIRELENS)), id="firelens"),
        pytest.param(_ecs(caps="FARGATE"), id="ecs on fargate without role"),
        pytest.param(
            _ecs(
                caps="MANAGED_INSTANCES",
                RuntimePlatform={"OperatingSystemFamily": "WINDOWS_SERVER_2019_CORE"},
            ),
            id="windows on managed instances",
        ),
        pytest.param(
            {"Type": "container", "EksProperties": {"PodProperties": {}}}, id="no pod containers"
        ),
        pytest.param(_eks(_eks_container(), _eks_container()), id="duplicate eks name"),
        pytest.param(_eks({"Name": "main", "Image": IMAGE}), id="no resources"),
        pytest.param(_eks(_eks_container(limits={"cpu": "1"})), id="no memory"),
        pytest.param(_eks(_eks_container(requests={"memory": "512Mi"})), id="no cpu"),
        pytest.param(_eks(_eks_container(limits={"cpu": "0.3", "memory": "512"})), id="cpu 0.3"),
        pytest.param(_eks(_eks_container(limits={"cpu": "100m", "memory": "512"})), id="millicpu"),
        pytest.param(_eks(_eks_container(limits={"cpu": "1", "memory": "2Gi"})), id="memory 2Gi"),
        pytest.param(_eks(_eks_container(limits={"cpu": "1", "memory": ""})), id="empty memory"),
        pytest.param(
            _eks(_eks_container(limits={"cpu": "1", "memory": "512", "nvidia.com/gpu": "0.5"})),
            id="half a gpu",
        ),
        pytest.param(_eks(_eks_container(ImagePullPolicy="always")), id="lower-case pull policy"),
        pytest.param(_eks(DnsPolicy="None"), id="dns policy"),
        pytest.param(_eks(Volumes=[{"Name": "v", "EmptyDir": {"Medium": "Disk"}}]), id="medium"),
        pytest.param(
            _eks(Volumes=[{"Name": "v", "EmptyDir": {"SizeLimit": "1Gi"}}]), id="size 1Gi"
        ),
        pytest.param(_eks(Metadata={"Namespace": "default"}), id="default namespace"),
        pytest.param(_eks(Metadata={"Namespace": "kube-system"}), id="kube- namespace"),
        pytest.param(_eks(Metadata={"Labels": {"-team": "a"}}), id="label key"),
        pytest.param(_eks(Metadata={"Labels": {"kubernetes.io/team": "a"}}), id="reserved label"),
        pytest.param(_eks(Metadata={"Labels": {"team": "a" * 64}}), id="64-character label"),
        pytest.param(
            _eks(Metadata={"Annotations": {"batch.amazonaws.com/note": "a"}}), id="reserved note"
        ),
        pytest.param(_eks(Metadata={"Annotations": {"note": "a" * 256}}), id="256-character note"),
    ],
)
def test_invalid_ecs_eks(validator, jd):
    assert list(validator.iter_errors(jd))
