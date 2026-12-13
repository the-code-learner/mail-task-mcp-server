"""Actual original V3 nine-service private Core + independently keyed host HEAD.

No operator Portainer, real v9/SMTP/IMAP/network or plugin process. Uses TWO
real nonroot loopback TLS/FastMCP/Core SDK clean stops, three distinct
source-migrated signed Core instances and the original eight SQLite DBs.
"""
from __future__ import annotations

import asyncio
import os
from pathlib import Path
import ssl
import unittest

import httpx

from test_v10_actual_original_mutable_generation_recovery import (
    RealOriginalMigratedCleanGenerationRecoveryTests,
)
from v10_original_host_generation_head_witness import (
    OriginalV10HostGenerationWitnessDenied,
    load_original_v10_host_witness_bound_generation_by_host,
)
from v10_original_three_domain_loopback_tls_host import (
    OriginalV10MutableCoreLoopbackTLS,
)


class RealOriginalHostGenerationHeadWitnessTests(unittest.TestCase):
    def setUp(self):
        if (
            os.name!="posix" or os.geteuid()!=65532
            or os.environ.get("POSTMASTER_V10_DEV_ONLY")!="1"
            or os.environ.get("POSTMASTER_V10_PERSISTENCE_DEV_ONLY")!="1"
        ):
            self.fail("mandatory genuine original nonroot V3 offline trusted host witness")
        base=RealOriginalMigratedCleanGenerationRecoveryTests(
            "test_real_https_three_domain_clean_close_hmac_then_new_mcp_core_recovers_all_writes"
        )
        self.addCleanup(base.doCleanups)
        base.setUp()
        self.base=base
        self.fixture=base.fixture
        workspace=base.fixture.original.stage.signed.base.workspace
        self.head={
            "root":workspace/"candidate-host-generation-head-witness",
            "witness_host_key":os.urandom(32),
        }
        self.assertNotEqual(self.head["witness_host_key"],base.host_key)

    def witness_loader(self,generation,receipt,witness_key=None):
        base=self.base
        params=base.parameters
        return load_original_v10_host_witness_bound_generation_by_host(
            source=params["source"],
            root=self.head["root"],
            witness_host_key=(self.head["witness_host_key"] if witness_key is None
                              else witness_key),
            generation_root_db=params["root_db"],
            generation_root_blobs=params["root_blobs"],
            generation_journal=params["journal"],
            candidate=params["candidate"],
            generation_host_key=params["host_key"],
            expected_generation=generation,
            expected_host_witness_sha256=receipt,
            explicit_development_opt_in=True,
        )

    def host(self,core,previous=None,with_head=True):
        base=self.base
        return OriginalV10MutableCoreLoopbackTLS(
            core=core,tls_cert_file=base.cert,tls_key_file=base.key,
            generation_seal_host_parameters={
                k:v for k,v in base.parameters.items()
                if k not in ("source","explicit_development_opt_in")
            },
            host_head_witness_parameters=({
                **self.head,
                "previous_witness_sha256":previous,
            } if with_head else None),
            explicit_development_opt_in=True,
        )

    async def tls_round(self,host,action,title):
        base=self.base
        await host.start()
        verify=ssl.create_default_context(cafile=str(base.ca))
        try:
            async with httpx.AsyncClient(
                verify=verify,trust_env=False,
                base_url=f"https://127.0.0.1:{host.bound_port}",
                timeout=httpx.Timeout(30.0),http2=False,
            ) as client:
                written=await base.rpc(
                    client,"v10_core_knowledge",{
                        "action":"create","kind":"memory",
                        "title":title,"content":"real-original-host-generation-head",
                    },action,base.headers,
                )
                self.assertEqual(written.status_code,200,written.text[:200])
                files=await base.rpc(
                    client,"v10_core_files",{"action":"list"},
                    action+1,base.headers,
                )
                self.assertEqual(files.status_code,200,files.text[:200])
        finally:
            await host.stop()
        self.assertIsNotNone(host.clean_generation_receipt)
        return host.clean_host_witness_receipt

    def test_persistent_host_HMAC_HEAD_TWO_real_TLS_clean_seals_THREE_core_boots_and_live_tamper(self):
        fixture=self.fixture
        owner=fixture.sdk.fixture.admin_principal
        saved=fixture.runtime.files.store.save_bytes(
            owner_id=owner,project_id="tenant-a",
            filename="external-head-original-v9-candidate-stored-file.txt",
            data=b"original-file-survives-two-witnessed-TLS-clean-stop-generations",
        )
        first=self.host(fixture.runtime)
        first_witness=asyncio.run(self.tls_round(
            first,701,"First original signed host witness memory",
        ))
        self.assertEqual(first_witness["generation"],1)
        self.assertIsNone(first_witness["prior_generation_head_sha256"])
        self.assertEqual(first_witness["generation_receipt_sha256"],
                         first.clean_generation_receipt["sha256"])
        self.assertFalse(fixture.runtime.files.lease.active)
        fixture.untouched()
        for bad_sha,bad_key in (("0"*64,None),
                                (first_witness["host_witness_sha256"],os.urandom(32))):
            with self.assertRaises(OriginalV10HostGenerationWitnessDenied):
                self.witness_loader(1,bad_sha,witness_key=bad_key)
        admitted1=self.witness_loader(1,first_witness["host_witness_sha256"])
        second_core=fixture.open_core(recovered_clean_generation_by_host=admitted1)
        self.addCleanup(second_core.close)
        self.assertTrue(admitted1.spent)
        second=self.host(
            second_core,previous=first_witness["host_witness_sha256"],
        )
        second_witness=asyncio.run(self.tls_round(
            second,711,"Second original signed host witness memory",
        ))
        self.assertEqual(second_witness["generation"],2)
        self.assertEqual(second_witness["prior_generation_head_sha256"],
                         first_witness["host_witness_sha256"])
        self.assertEqual(second_witness["generation_receipt_sha256"],
                         second.clean_generation_receipt["sha256"])
        fixture.untouched()
        with self.assertRaises(OriginalV10HostGenerationWitnessDenied):
            self.witness_loader(1,first_witness["host_witness_sha256"])
        with self.assertRaises(OriginalV10HostGenerationWitnessDenied):
            self.witness_loader(2,first_witness["host_witness_sha256"])
        admitted2=self.witness_loader(2,second_witness["host_witness_sha256"])
        third_core=fixture.open_core(recovered_clean_generation_by_host=admitted2)
        self.addCleanup(third_core.close)
        self.assertTrue(admitted2.spent)
        self.assertEqual(
            third_core.files.store.read_text(saved["id"])["text"],
            "original-file-survives-two-witnessed-TLS-clean-stop-generations",
        )
        fixture.runtime=third_core
        async def current(client):
            for title,num in (
                ("First original signed host witness memory",721),
                ("Second original signed host witness memory",722),
            ):
                search=await self.base.rpc(
                    client,"v10_core_knowledge",{
                        "action":"search","query":title,
                    },num,self.base.headers,
                )
                self.assertEqual(search.status_code,200,search.text[:200])
                self.assertIn(title,search.text)
            # Even with intact private SQLite and Core-generation HMAC,
            # mutating ANY host-witness ancestor revokes a LIVE signed Core.
            old_head=self.head["root"]/"host-head-00000001.json"
            old_head.write_bytes(old_head.read_bytes()+b"tamper")
            denied=await self.base.rpc(
                client,"v10_core_files",{"action":"list"},
                723,self.base.headers,
            )
            self.assertEqual(denied.status_code,503,denied.text[:200])
        fixture.run_http(current)
        with self.assertRaises(OriginalV10HostGenerationWitnessDenied):
            self.witness_loader(2,second_witness["host_witness_sha256"])
        fixture.untouched()

    def test_crash_window_generation_sealed_but_host_HEAD_missing_quarantines_private_data(self):
        fixture=self.fixture
        owner=fixture.sdk.fixture.admin_principal
        saved=fixture.runtime.files.store.save_bytes(
            owner_id=owner,project_id="tenant-a",
            filename="original-witness-crash-window-kept-not-rolled-back.txt",
            data=b"preserve-original-private-unwitnessed-signed-generation",
        )
        # Simulates power loss AFTER Core wrote a signed generation receipt
        # but BEFORE an independent host-head was durably acknowledged.
        saved_blob=fixture.runtime.files.store._blob_path(saved["sha256"])
        bare=self.host(fixture.runtime,with_head=False)
        async def stop_only():
            await bare.start()
            await bare.stop()
        asyncio.run(stop_only())
        self.assertEqual(bare.clean_generation_receipt["generation"],1)
        self.assertIsNone(bare.clean_host_witness_receipt)
        self.assertFalse(self.head["root"].exists())
        with self.assertRaises(OriginalV10HostGenerationWitnessDenied):
            self.witness_loader(1,"0"*64)
        self.assertTrue(saved_blob.is_file())
        fixture.untouched()


if __name__=="__main__":
    unittest.main()
