"""CORTEX-24B Postmaster Compute MCP: public CPU-only bootstrap probe.

This file contains ZERO private CORTEX repository content, source media,
credentials, Kaggle tokens or user-private training data. It exists
solely to prove that the private Cloudflare account's multi-repo
dispatcher can fetch one immutable public .py source, submit a Kaggle
PRIVATE CPU notebook, and return a versioned provider receipt.

Not a CORTEX-24B GPU/training proof or a scientific real-source result.
No internet, no GPU, no Modal, no model downloads, no dependencies.
"""
from __future__ import annotations

from fractions import Fraction
from hashlib import sha256
from pathlib import Path
import json
import os
import platform
import sys
import tempfile
import time

SCHEMA="cortex24b-postmaster-compute-mcp-public-cpu-bootstrap-1"
AUDIO_RATES=(44100,48000)
DURATION=Fraction(299,100)
SPLIT_TRAIN=96
SPLIT_EVAL=32
NATIVE_SOURCE_WINDOW=Fraction(40,1000)
NATIVE_SOURCE_HOP=Fraction(20,1000)
EXPECTED_WINDOWS=148


def check_native_geometry(rate:int)->dict:
    assert rate in AUDIO_RATES
    frames=DURATION*rate
    win=NATIVE_SOURCE_WINDOW*rate
    hop=NATIVE_SOURCE_HOP*rate
    assert frames.denominator == win.denominator == hop.denominator == 1
    n,w,h=int(frames),int(win),int(hop)
    starts=list(range(0,n-w+1,h))
    assert n in (131859,143520), (rate,n)
    assert w in (1764,1920) and h in (882,960)
    assert len(starts)==EXPECTED_WINDOWS
    assert starts[0]==0
    assert starts[-1]+w<=n
    # Masked target at fixed window 10 contains NO source-original
    # samples in its original PCM context windows 7,8,12,13.
    target=(starts[10],starts[10]+w)
    context=[(starts[10+d],starts[10+d]+w) for d in (-3,-2,2,3)]
    assert all(b<=target[0] or a>=target[1] for a,b in context)
    # Exact rational frame clock, no guessed float fps as timebase.
    native_video=[Fraction(k,30) for k in range(90)]
    assert len(native_video)==90
    assert native_video[89]<DURATION
    # Different source IDs and train/eval disjointness, but synthetic
    # fixture only. No private original YouTube/source IDs ever loaded.
    training={f"smoke-train-{k:03d}" for k in range(SPLIT_TRAIN)}
    heldout={f"smoke-eval-{k:03d}" for k in range(SPLIT_EVAL)}
    assert len(training)==96 and len(heldout)==32
    assert not training.intersection(heldout)
    return {
        "sample_rate_hz":rate,
        "physically_expected_pcm_sample_count":n,
        "source_native_fft_window_samples":w,
        "source_native_hop_samples":h,
        "source_native_fft_frame_count":len(starts),
        "four_mask_contexts_disjoint_from_target_pcm":True,
        "exact_original_rational_video_pts_fixture":True,
        "private_source_media_used":False,
    }


def main()->None:
    started=time.monotonic()
    evidence=[check_native_geometry(rate) for rate in AUDIO_RATES]
    marker=sha256(json.dumps(evidence,sort_keys=True).encode("utf-8")).hexdigest()
    output=Path("/kaggle/working") if Path("/kaggle/working").is_dir() else Path(tempfile.mkdtemp(prefix="cortex-mcp-"))
    output.mkdir(parents=True,exist_ok=True)
    receipt={
        "schema":SCHEMA,
        "status":"CPU_BOOTSTRAP_ASSERTIONS_PASSED",
        "execution_engine":"Kaggle private CPU notebook via Cloudflare MCP queue",
        "proof_scope":"public synthetic clock/sample geometry, NOT private CORTEX code nor real dataset",
        "gpu_requested":False,
        "planned_gpu_seconds":0,
        "modal_requested":False,
        "internet_required":False,
        "original_train96_external32_synthetic_fixture_only":True,
        "tested_audio_sample_rates_hz":list(AUDIO_RATES),
        "native_rate_windows":evidence,
        "fixed_geometry_evidence_sha256":marker,
        "python_version":platform.python_version(),
        "elapsed_seconds":round(time.monotonic()-started,4),
        "kaggle_working_path_detected":Path("/kaggle/working").is_dir(),
    }
    destination=output/"cortex-24b-compute-mcp-cpu-bootstrap-result.json"
    destination.write_text(json.dumps(receipt,sort_keys=True,indent=2)+"\n",encoding="utf-8")
    print("CORTEX_24B_COMPUTE_MCP_CPU_BOOTSTRAP_PASS="+json.dumps(receipt,sort_keys=True),flush=True)
    print("CORTEX_24B_COMPUTE_MCP_RESULT_FILE="+str(destination),flush=True)


if __name__=="__main__":
    try:
        main()
    except Exception as exc:
        print("CORTEX_24B_COMPUTE_MCP_CPU_BOOTSTRAP_FAILED="+repr(exc),file=sys.stderr,flush=True)
        raise
