"""CORTEX-24B Postmaster Compute MCP: PUBLIC, synthetic T4 CUDA two-tower smoke.

Runs only through the authenticated Cloudflare D1-backed Worker and a
PRIVATE Kaggle notebook. Source has no private GitHub access, media,
model weights, API tokens, Kaggle dataset sources or internet usage.

The synthetic audio/video vectors are mathematically constructed pairs
for hardware/optimizer validation. This is NOT a learned CORTEX model
or original-media scientific generalization. A Kaggle provider version
or notebook COMPLETE without this strict result is not a GPU proof.
"""
from __future__ import annotations

from fractions import Fraction
from hashlib import sha256
from pathlib import Path
import json
import platform
import sys
import tempfile
import time

SCHEMA="cortex24b-postmaster-compute-mcp-physical-t4-two-tower-synthetic-1"
STEPS=80
TRAIN_EXAMPLES=96
VECTOR_DIM=12
EMBED_DIM=24
EXPECTED_T4_MEM_BYTES=8_000_000_000
ORIGINAL_SOURCE_MEDIA_USED=False
SOURCE_CLOCK_FIXTURE={
    "native_sample_rates_hz":[44100,48000],
    "original_audio_observed_seconds_exact":"299/100",
    "original_sample_count_44100":131859,
    "original_sample_count_48000":143520,
    "native_original_windows_per_recording":148,
    "audio_visual_training_examples":"synthetic_only",
}


def train_synthetic_two_towers(torch,device,seed:int,steps:int)->dict:
    import torch.nn as nn
    import torch.nn.functional as F

    if type(steps) is not int or steps<4 or steps>STEPS:
        raise ValueError("Untrusted synthetic CUDA smoke step count")
    torch.manual_seed(seed)
    # ALL 96 pairs are generated in this public file; they contain
    # zero original CORTEX private training/heldout media.
    audio=torch.randn(TRAIN_EXAMPLES,VECTOR_DIM,device=device)
    mixing=torch.randn(VECTOR_DIM,VECTOR_DIM,device=device)*0.25
    video=audio@mixing+.01*torch.randn(
        TRAIN_EXAMPLES,VECTOR_DIM,device=device)
    atower=nn.Sequential(nn.Linear(VECTOR_DIM,48),nn.GELU(),
                          nn.Linear(48,EMBED_DIM)).to(device)
    vtower=nn.Sequential(nn.Linear(VECTOR_DIM,48),nn.GELU(),
                          nn.Linear(48,EMBED_DIM)).to(device)
    a_before=atower[0].weight.detach().clone()
    v_before=vtower[0].weight.detach().clone()
    opt=torch.optim.AdamW(
        list(atower.parameters())+list(vtower.parameters()),
        lr=0.005,weight_decay=.001)
    truth=torch.arange(TRAIN_EXAMPLES,device=device)
    losses=[]
    seen_nonzero_audio_grad=False
    seen_nonzero_video_grad=False
    for step in range(steps):
        opt.zero_grad(set_to_none=True)
        a=F.normalize(atower(audio),dim=-1)
        v=F.normalize(vtower(video),dim=-1)
        scores=a@v.T/0.1
        loss=(F.cross_entropy(scores,truth)+
              F.cross_entropy(scores.T,truth))/2
        if not bool(torch.isfinite(loss).item()):
            raise RuntimeError("Physical two tower loss nonfinite")
        loss.backward()
        ag=atower[0].weight.grad
        vg=vtower[0].weight.grad
        seen_nonzero_audio_grad|=(ag is not None and
                                  bool(torch.any(ag!=0).item()))
        seen_nonzero_video_grad|=(vg is not None and
                                  bool(torch.any(vg!=0).item()))
        opt.step()
        losses.append(float(loss.detach().item()))
    torch.cuda.synchronize(device) if device.type=="cuda" else None
    with torch.no_grad():
        final_a=F.normalize(atower(audio),dim=-1)
        final_v=F.normalize(vtower(video),dim=-1)
        pair_scores=final_a@final_v.T
        top1=int((pair_scores.argmax(dim=-1)==truth).sum().item())
    changed_a=bool(torch.any(atower[0].weight!=a_before).item())
    changed_v=bool(torch.any(vtower[0].weight!=v_before).item())
    if (not seen_nonzero_audio_grad or not seen_nonzero_video_grad
            or not changed_a or not changed_v
            or not losses[-1]<losses[0]
            or not top1>=5):
        raise RuntimeError("No verifiable genuinely trained synthetic two towers")
    return {
        "device":str(device),
        "steps_completed":steps,
        "true_optimizer_step_count":steps,
        "synthetic_pairs":TRAIN_EXAMPLES,
        "audio_tower_real_gradients_nonzero":seen_nonzero_audio_grad,
        "video_tower_real_gradients_nonzero":seen_nonzero_video_grad,
        "audio_weights_actually_changed":changed_a,
        "video_weights_actually_changed":changed_v,
        "initial_training_loss":losses[0],
        "last_training_loss":losses[-1],
        "synthetic_train_retrieval_top1_correct":top1,
        "synthetic_train_chance_top1":1/TRAIN_EXAMPLES,
        "scientific_external_source_heldout_accuracy_verified":False,
        "no_original_media_or_24b_checkpoint":True,
    }


def main():
    import torch
    torch.set_num_threads(1)
    start=time.monotonic()
    preflight="--preflight" in sys.argv
    if preflight:
        evidence=[train_synthetic_two_towers(
            torch,torch.device("cpu"),seed=51,steps=8)]
        assert all(r["audio_tower_real_gradients_nonzero"]
                   and r["video_tower_real_gradients_nonzero"]
                   for r in evidence)
        print("CORTEX_POSTMASTER_PUBLIC_T4_SOURCE_CPU_PREFLIGHT_PASS=TRUE",flush=True)
        return
    if not torch.cuda.is_available():
        raise RuntimeError("Worker requested Kaggle T4 but CUDA is not physically available")
    count=int(torch.cuda.device_count())
    if not 1<=count<=2:
        raise RuntimeError("Unexpected Kaggle GPU count for T4-profile compute proof")
    devices=[]
    evidence=[]
    for rank in range(count):
        device=torch.device("cuda",rank)
        name=str(torch.cuda.get_device_name(device))
        total=int(torch.cuda.get_device_properties(device).total_memory)
        if "T4" not in name or total<EXPECTED_T4_MEM_BYTES:
            raise RuntimeError("Cloudflare Kaggle T4 compute request did not yield physical T4")
        torch.cuda.reset_peak_memory_stats(device)
        training=train_synthetic_two_towers(
            torch,device,seed=51+rank,steps=STEPS)
        peak=int(torch.cuda.max_memory_allocated(device))
        if peak<=0 or peak>total:
            raise RuntimeError("Physical CUDA peak memory proof absent")
        devices.append({
            **training,
            "rank":rank,
            "gpu_name":name,
            "total_gpu_memory_bytes":total,
            "peak_actual_cuda_allocated_bytes":peak,
            "real_cuda_training_execution_passed":True,
        })
    output=Path("/kaggle/working") if Path("/kaggle/working").is_dir() else Path(tempfile.mkdtemp(prefix="cortex-mcp-gpu-"))
    output.mkdir(parents=True,exist_ok=True)
    clock_hash=sha256(json.dumps(
        SOURCE_CLOCK_FIXTURE,sort_keys=True).encode()).hexdigest()
    result={
        "schema":SCHEMA,
        "state":"PHYSICAL_KAGGLE_T4_SYNTHETIC_TRAIN_SUCCESS",
        "provider":"kaggle",
        "worker_source":"immutable_public_reviewed_SHA_only",
        "provider_profile":"t4",
        "gpu_requested":True,
        "planned_gpu_seconds":900,
        "gpu_device_count":count,
        "gpu_ranks":devices,
        "all_ranks_actual_t4":True,
        "synthetic_train_steps_each":STEPS,
        "original_private_CORTEX_media_used":False,
        "source96_train_eval_data_used":"none; synthetic instrument only",
        "private_CORTEX_24B_weights_trained":False,
        "scientific_source_holdout_generalization_claim":False,
        "modal_used":False,
        "internet_required":False,
        "synthetic_native_audio_clock_fixture":SOURCE_CLOCK_FIXTURE,
        "synthetic_native_audio_clock_sha256":clock_hash,
        "python_version":platform.python_version(),
        "torch_version":torch.__version__,
        "elapsed_seconds":round(time.monotonic()-start,3),
        "kaggle_working_path_detected":Path("/kaggle/working").is_dir(),
    }
    file=output/"cortex-24b-compute-mcp-t4-bootstrap-result.json"
    file.write_text(json.dumps(result,sort_keys=True,indent=2)+"\n")
    print("CORTEX_POSTMASTER_COMPUTE_MCP_PHYSICAL_T4_SYNTHETIC_TRAIN="+json.dumps(result,sort_keys=True),flush=True)
    print("CORTEX_POSTMASTER_COMPUTE_MCP_T4_PROOF_FILE="+str(file),flush=True)


if __name__=="__main__":
    try:
        main()
    except Exception as exc:
        print("CORTEX_POSTMASTER_COMPUTE_MCP_T4_FAIL="+repr(exc),file=sys.stderr,flush=True)
        raise
