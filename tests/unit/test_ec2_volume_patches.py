"""Manual patch constraints on AWS::EC2::Volume."""

from __future__ import annotations

import json

import pytest
from jsonschema import Draft7Validator

from cfn_schemas.assembly import apply_patches, translate_custom_keywords

from .test_manual_patches import _load_manual

# The properties the patches touch, typed as in the registry schema.
BASE = {
    "type": "object",
    "properties": {
        "Encrypted": {"type": "boolean"},
        "Iops": {"type": "integer"},
        "KmsKeyId": {"type": "string"},
        "MultiAttachEnabled": {"type": "boolean"},
        "Size": {"type": "integer"},
        "SnapshotId": {"type": "string"},
        "SourceVolumeId": {"type": "string"},
        "Throughput": {"type": "integer"},
        "VolumeType": {"type": "string"},
    },
}


@pytest.fixture(scope="module")
def validator():
    patched = apply_patches(json.loads(json.dumps(BASE)), _load_manual("aws_ec2_volume"))
    return Draft7Validator(translate_custom_keywords(patched))


@pytest.mark.parametrize(
    "props",
    [
        {},
        {"Size": 10},
        # gp3: Iops 100-80000, Throughput up to 2000, and up to 750 at the default 3000 IOPS
        {"VolumeType": "gp3", "Size": 10},
        {"VolumeType": "gp3", "Size": 10, "Iops": 100},
        {"VolumeType": "gp3", "Size": 200, "Iops": 80000},
        {"VolumeType": "gp3", "Size": 16, "Iops": 8000, "Throughput": 2000},
        {"VolumeType": "gp3", "Size": 10, "Throughput": 750},
        {"VolumeType": "gp3", "Size": 10, "Iops": 4000, "Throughput": 1000},
        # io1 and io2: Iops required on a new empty volume, inside the type's range
        {"VolumeType": "io1", "Size": 10, "Iops": 500},
        {"VolumeType": "io1", "Size": 1280, "Iops": 64000},
        {"VolumeType": "io2", "Size": 256, "Iops": 256000},
        # cfn-lint reports the io2 ceiling (E3671)
        {"VolumeType": "io2", "Size": 257, "Iops": 256001},
        {"VolumeType": "io1", "SnapshotId": "snap-0123456789abcdef0"},
        {"VolumeType": "io2", "SourceVolumeId": "vol-0123456789abcdef0"},
        # minimum sizes
        {"VolumeType": "io1", "Size": 4, "Iops": 100},
        {"VolumeType": "st1", "Size": 125},
        {"VolumeType": "sc1", "Size": 125},
        # Throughput is only rejected on the types that were measured
        {"VolumeType": "sc1", "Size": 125, "Throughput": 125},
        # Multi-Attach
        {"VolumeType": "io2", "Size": 10, "Iops": 100, "MultiAttachEnabled": True},
        {"VolumeType": "gp3", "Size": 10, "MultiAttachEnabled": False},
        # KmsKeyId with Encrypted
        {"Size": 10, "KmsKeyId": "alias/x", "Encrypted": True},
        {"Size": 10, "KmsKeyId": ""},
        # an unknown or differently cased type skips the type checks
        {"VolumeType": "GP3", "Size": 10, "Throughput": 751},
    ],
)
def test_accepts(validator, props):
    assert list(validator.iter_errors(props)) == []


@pytest.mark.parametrize(
    "props",
    [
        # Volume iops of 99 is too low; minimum is 100.
        {"VolumeType": "gp3", "Size": 10, "Iops": 99},
        # Volume iops of 80001 is too high; maximum is 80000.
        {"VolumeType": "gp3", "Size": 200, "Iops": 80001},
        # ... too high; maximum is 2000.
        {"VolumeType": "gp3", "Size": 20, "Iops": 9000, "Throughput": 2001},
        # Throughput (MiBps) to iops ratio of 0.250333 is too high; maximum is 0.250000 MiBps per iops
        {"VolumeType": "gp3", "Size": 10, "Throughput": 751},
        # too high for io1, too low for io1 and io2
        {"VolumeType": "io1", "Size": 1300, "Iops": 64001},
        {"VolumeType": "io1", "Size": 10, "Iops": 99},
        {"VolumeType": "io2", "Size": 10, "Iops": 99},
        # The parameter iops must be specified for io1 volumes.
        {"VolumeType": "io1", "Size": 10},
        {"VolumeType": "io2", "Size": 10},
        # Iops is not supported for gp2 volumes
        {"VolumeType": "gp2", "Size": 10, "Iops": 100},
        # The throughput parameter is not supported for gp2 volumes.
        {"VolumeType": "gp2", "Size": 10, "Throughput": 125},
        {"VolumeType": "st1", "Size": 125, "Throughput": 125},
        # The volume size is invalid for st1 volumes: 124 GiB. st1 volumes must be at least 125 GiB in size.
        {"VolumeType": "st1", "Size": 124},
        {"VolumeType": "sc1", "Size": 124},
        {"VolumeType": "io2", "Size": 3, "Iops": 100},
        # The parameter multi-attach-enabled is not supported for gp3 volumes.
        {"VolumeType": "gp3", "Size": 10, "MultiAttachEnabled": True},
        # The parameter [KmsKeyId] requires the parameter Encrypted to be set.
        {"Size": 10, "KmsKeyId": "alias/x"},
        {"Size": 10, "KmsKeyId": "alias/x", "Encrypted": False},
    ],
)
def test_rejects(validator, props):
    assert list(validator.iter_errors(props)) != []
