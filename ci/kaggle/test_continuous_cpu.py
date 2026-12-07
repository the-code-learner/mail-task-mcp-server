"""No-network tests for the pinned Kaggle CPU entrypoint metadata design."""
from pathlib import Path
import unittest

class ApprovedKaggleCpuSourceTests(unittest.TestCase):
    def test_pinned_launcher_requires_identity_and_exact_recipe(self):
        source=Path(__file__).with_name("v10_continuous_cpu.py").read_text()
        self.assertIn('globals().get("POSTMASTER_APPROVED_SHA")',source)
        self.assertIn('globals().get("POSTMASTER_APPROVED_REPO")',source)
        self.assertIn("repository != \"the-code-learner/mail-task-mcp-server\"",source)
        self.assertIn("path != \"ci/kaggle/v10_continuous_cpu.py\"",source)
        self.assertIn('recipe.count(marker) != 1',source)
        self.assertIn("runpy.run_path(str(generated),run_name=\"__main__\")",source)
        self.assertNotIn("KAGGLE_API_TOKEN",source)
        self.assertNotIn("MODAL_TOKEN_SECRET",source)

    def test_generic_notebook_injects_commit_in_separate_cell(self):
        source=(Path(__file__).parents[1]/
                "cloudflare/kaggle-autolaunch/compute-mcp.mjs").read_text()
        self.assertIn("id:'mcp-reviewed-source-identity'",source)
        self.assertIn("id:'mcp-approved-source'",source)
        self.assertIn("provenance.sha",source)
        self.assertIn("sourcePath:job.source_path",source)
        self.assertIn("notebookFromPython(source,{sha:project.approved_sha",source)
        self.assertIn("kernelType:'notebook'",source)

if __name__=="__main__":
    unittest.main()
