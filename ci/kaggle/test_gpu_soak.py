"""CPU-only local checks for the tensor logic later executed on T4 x2."""
from __future__ import annotations
import unittest
from gpu_soak import run_batch
try:
    import torch
except ImportError:
    torch=None

@unittest.skipIf(torch is None,"requires CPU torch or Kaggle preinstalled torch")
class GpuOracleFuzzTests(unittest.TestCase):
    def test_vectorized_classifier_matches_cpu_reference(self):
        count=[0,0]
        def oracle(digest,predicted):
            actual = (len(digest)==64 and all(c in '0123456789abcdef' for c in digest)
                      and digest!='0'*64)
            self.assertEqual(predicted,actual)
            count[0 if actual else 1]+=1
        result=run_batch(torch,torch.device('cpu'),oracle,rows=512,samples=256)
        self.assertEqual(result['gpu_rows_classified'],512)
        self.assertEqual(result['original_core_cross_checks'],256)
        self.assertEqual(sum(count),256)
        self.assertGreater(result['gpu_predicted_rejected'],0)

    def test_invalid_fuzz_config_is_denied(self):
        for n,s in [(0,1),(15,1),(131073,1),(64,0),(64,65),(64,1025),(True,1),(64,True)]:
            with self.subTest(n=n,s=s), self.assertRaises(ValueError):
                run_batch(torch,torch.device('cpu'),lambda *_:None,rows=n,samples=s)


if __name__=='__main__':
    unittest.main()
