"""CUDA-vectorized, CPU-oracle differential fuzz for v10 witness hex digests.

This contains no plugin authority. A GPU classifies millions of random
canonical/noncanonical digest candidates, then the original Core parser is
used as the authoritative CPU oracle on a stratified sample of GPU results.
It is safe to invoke on CPU for unit testing, with no Kaggle account needed.
"""
from __future__ import annotations

_DIGITS = "0123456789abcdefG"


def run_batch(torch, device, oracle, *, rows: int = 65536,
              samples: int = 256) -> dict:
    if (type(rows) is not int or type(samples) is not int
        or not 16 <= rows <= 131072 or not 1 <= samples <= min(rows, 1024)):
        raise ValueError("bounded digest fuzz batch required")
    # The 17th nibble (16 -> G) is invalid. The GPU computes exact
    # acceptance for each row, not just random tensor allocation.
    candidates = torch.randint(0, 17, (rows, 64), device=device,
                               dtype=torch.uint8)
    predicted = (candidates < 16).all(dim=1) & (candidates != 0).any(dim=1)
    valid = int(predicted.sum().item())
    positions = torch.linspace(0, rows - 1, steps=samples, device=device)
    positions = positions.long()
    selected = candidates.index_select(0, positions).cpu().tolist()
    expected = predicted.index_select(0, positions).cpu().tolist()
    for vector, good in zip(selected, expected):
        digest = "".join(_DIGITS[nibble] for nibble in vector)
        oracle(digest, bool(good))
    return {
        "gpu_rows_classified": rows,
        "gpu_predicted_valid": valid,
        "gpu_predicted_rejected": rows - valid,
        "original_core_cross_checks": samples,
    }


__all__ = ["run_batch"]
