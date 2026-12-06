"""Real dual-T4 generated adversarial input verification for the v10 broker.

Kaggle-only. GPUs generate large batched unpredictable test digests; the
ORIGINAL Postmaster Core validators are the CPU oracle. This is property/
input-boundary testing, NOT a GPU implementation of any security decision.
Never handles real account data, certificates, personal emails or JWTs.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
import time

import torch

from gpu_soak import run_batch
from postmaster.plugin_core_broker_witness_v10 import (
    BrokerSnapshotState, BrokerWitnessDenied,
)
from postmaster.plugin_core_remote_tls_witness_v10 import _state, _decode_json

_HEX = "0123456789abcdef"
_ZERO = "0" * 64
_MAX = (1 << 63) - 2
_TARGET = int(os.environ.get("POSTMASTER_V10_GPU_FUZZ_SAMPLES", "200000"))
if not 1024 <= _TARGET <= 2000000:
    raise RuntimeError("bounded 1024..2,000,000 GPU cases required")
_SOAK_SECONDS = int(os.environ.get("POSTMASTER_V10_GPU_FUZZ_SOAK_SECONDS","0"))
if not 0 <= _SOAK_SECONDS <= 6*3600:
    raise RuntimeError("bounded 0..6h dual T4 security soak required")
if not torch.cuda.is_available():
    raise RuntimeError("Kaggle T4 GPU is not attached")
if torch.cuda.device_count() < 2:
    raise RuntimeError("Kaggle NvidiaTeslaT4 dual-GPU pool expected")
DEVICES = [torch.device("cuda:0"), torch.device("cuda:1")]
NAMES = [torch.cuda.get_device_name(d) for d in DEVICES]
if any("T4" not in name for name in NAMES):
    raise RuntimeError("required two real NVIDIA T4 devices unavailable")

START = time.monotonic()
OUT = Path("/kaggle/working") if Path("/kaggle/working").is_dir() else Path(".")
TESTED = [0, 0]
INVALID = [0, 0]
CORRUPT_JSON = 0


def rejected(item):
    try:
        _state(item)
    except BrokerWitnessDenied:
        return True
    return False


def check_samples(device_index: int):
    device = DEVICES[device_index]
    # The GPU generates the complete 64-nibble digest matrix in one vector
    # instruction per batch, using the true T4 CUDA RNG.
    remaining = _TARGET // 2 + (_TARGET % 2 if device_index == 0 else 0)
    while remaining:
        count = min(4096, remaining)
        generated = torch.randint(
            0, 16, (count, 64), device=device, dtype=torch.uint8,
        )
        # Force genuine CUDA compute on each T4, not merely CUDA allocation.
        digest_parity = generated.to(torch.int32).sum(dim=1)
        if int(digest_parity.min().item()) < 0:
            raise RuntimeError("unexpected CUDA digest parity")
        raw = generated.cpu().tolist()
        for row in raw:
            digest = "".join(_HEX[x] for x in row)
            if digest == _ZERO:
                digest = "a" + digest[1:]
            sequence = TESTED[device_index] % _MAX + 1
            authentic = {"sequence":sequence, "digest":digest}
            result = _state(authentic)
            if result != BrokerSnapshotState(sequence,digest):
                raise AssertionError("original Core rejected a valid witness state")
            TESTED[device_index] += 1

            bad_position = TESTED[device_index] % 64
            corrupted = (
                digest[:bad_position] + "G" +
                digest[bad_position + 1:]
            )
            if not rejected({"sequence":sequence,"digest":corrupted}):
                raise AssertionError("invalid digest accepted by original Core")
            if not rejected({"sequence":True,"digest":digest}):
                raise AssertionError("boolean witness sequence accepted")
            if not rejected({"sequence":sequence,"digest":_ZERO}):
                raise AssertionError("nonzero sequence allowed zero digest")
            INVALID[device_index] += 3
        remaining -= count
        del generated, digest_parity, raw
    torch.cuda.synchronize(device)


def core_edge_cases():
    global CORRUPT_JSON
    bad_states = [
        {"sequence":0, "digest":"f"*64},
        {"sequence":-1, "digest":"f"*64},
        {"sequence":_MAX+1, "digest":"f"*64},
        {"sequence":1.0, "digest":"f"*64},
        {"sequence":"1", "digest":"f"*64},
        {"sequence":1, "digest":"F"*64},
        {"sequence":1, "digest":"f"*63},
        {"sequence":1, "digest":"f"*65},
        {"sequence":1, "digest":"f"*64, "admin":True},
        {"digest":"f"*64},
        {"sequence":1},
        {"sequence":None, "digest":"f"*64},
    ]
    for item in bad_states:
        if not rejected(item):
            raise AssertionError("malformed original broker state accepted")
        CORRUPT_JSON += 1
    zero = _state({"sequence":0, "digest":_ZERO})
    if zero != BrokerSnapshotState(0,_ZERO):
        raise AssertionError("uninitialized canonical state rejected")
    for raw in (
        b'{"sequence":1,"sequence":1,"digest":"' + b"f"*64 + b'"}',
        b'{"expected":{},"expected":{}}',
        b'{"digest": "\xff"}',
        b'[]',
        b'null',
        b'{"sequence":NaN}',
        b'{"sequence":Infinity}',
        b'{"sequence":-Infinity}',
    ):
        try:
            _decode_json(raw)
        except BrokerWitnessDenied:
            CORRUPT_JSON += 1
        else:
            raise AssertionError("strict witness JSON accepted unsafe payload")


def original_core_differential_oracle(digest: str, predicted: bool) -> None:
    try:
        _state({"sequence":1,"digest":digest})
    except BrokerWitnessDenied:
        actual = False
    else:
        actual = True
    if predicted != actual:
        raise AssertionError(
            "CUDA vectorized digest classification diverges from original Core"
        )


def optional_dual_t4_soak():
    """Active CUDA classifier on BOTH T4s, sampled against original Core.

    Only starts after explicit host-provisioned nonzero soak duration.
    Writes periodic checkpoints, so an interrupted Kaggle session never
    reports unfinished endurance testing as a successful test result.
    """
    if _SOAK_SECONDS == 0:
        return {"soak_target_seconds":0,"soak_elapsed_seconds":0,
                "vectorized_rows":0,"original_core_cross_checks":0,
                "gpu_predicted_valid":0,"gpu_predicted_rejected":0}
    checkpoint=OUT/"postmaster-v10-t4-soak-checkpoint.json"
    began=time.monotonic()
    stop_at=began+_SOAK_SECONDS
    last_saved=began
    totals={"soak_target_seconds":_SOAK_SECONDS,
            "soak_elapsed_seconds":0,
            "vectorized_rows":0,
            "original_core_cross_checks":0,
            "gpu_predicted_valid":0,
            "gpu_predicted_rejected":0}
    index=0
    while time.monotonic() < stop_at:
        selected=index%2
        metrics=run_batch(
            torch,DEVICES[selected],original_core_differential_oracle,
            rows=65536,samples=256,
        )
        index+=1
        for key,value in metrics.items():
            totals[key]+=value
        if time.monotonic()-last_saved >= 120:
            totals["soak_elapsed_seconds"]=round(time.monotonic()-began,2)
            totals["completed_gpu_batches"]=index
            checkpoint.write_text(
                json.dumps(totals,sort_keys=True,indent=2),
                encoding="utf-8",
            )
            print("T4 differential soak:",totals,flush=True)
            last_saved=time.monotonic()
    for device in DEVICES:
        torch.cuda.synchronize(device)
    totals["soak_elapsed_seconds"]=round(time.monotonic()-began,2)
    totals["completed_gpu_batches"]=index
    checkpoint.write_text(
        json.dumps(totals,sort_keys=True,indent=2),encoding="utf-8",
    )
    return totals


try:
    core_edge_cases()
    for i in range(2):
        check_samples(i)
    endurance=optional_dual_t4_soak()
    result = {
        "executor":"kaggle-dual-nvidia-t4",
        "source":"original Postmaster Core witness state validators",
        "status":"PASSED",
        "gpu_names":NAMES,
        "valid_cases":sum(TESTED),
        "rejected_mutations":sum(INVALID) + CORRUPT_JSON,
        "elapsed_seconds":round(time.monotonic()-START,2),
        **endurance,
        "production_authorization":False,
    }
    (OUT / "postmaster-v10-t4-fuzz-result.json").write_text(
        json.dumps(result,indent=2,sort_keys=True),encoding="utf-8",
    )
    print(json.dumps(result,indent=2,sort_keys=True),flush=True)
except BaseException:
    failure = {
        "status":"FAILED",
        "valid_cases":sum(TESTED),
        "rejected_mutations":sum(INVALID)+CORRUPT_JSON,
        "elapsed_seconds":round(time.monotonic()-START,2),
    }
    (OUT/"postmaster-v10-t4-fuzz-result.json").write_text(
        json.dumps(failure,indent=2,sort_keys=True),encoding="utf-8",
    )
    raise
