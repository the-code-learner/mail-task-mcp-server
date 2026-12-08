"""v10 native ChatGPT file ingestion: no giant in-band Base64 or network RAM buffer."""
from __future__ import annotations

from io import BytesIO
import hashlib
import ipaddress
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zipfile

import httpx

from postmaster.file_store import FileStore, FileStoreError
from postmaster.remote_file import RemoteFileError
from postmaster.remote_file_stream_v10 import (
    _HTTPChunkReader, import_openai_file_v10,
)


class V10ChatGPTStreamingIngest(unittest.TestCase):
    def setUp(self):
        temporary=tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root=Path(temporary.name)
        self.store=FileStore(
            db_path=str(root/"files.db"),
            root=str(root/"files"),
            max_bytes=50*1024*1024,
            max_total_bytes=70*1024*1024,
        )
        self.good_ips=patch(
            "postmaster.remote_file._resolved_addresses",
            return_value={ipaddress.ip_address("93.184.216.34")},
        )
        self.good_ips.start()
        self.addCleanup(self.good_ips.stop)
        self.source={
            "download_url":"https://files.example.test/archive",
            "file_id":"chatgpt-source-file",
            "file_name":"private.zip",
            "mime_type":"application/zip",
        }
        self.core_fences=[]

    def _client(self,data:bytes,*,redirect=False,declare=None):
        def respond(request):
            if redirect and request.url.path=="/archive":
                return httpx.Response(
                    302,headers={
                        "location":"https://cdn.example.test/filedata",
                    },
                )
            headers={"content-type":"application/zip"}
            if declare is not None:
                headers["content-length"]=str(declare)
            return httpx.Response(
                200,headers=headers,stream=httpx.ByteStream(data),
            )
        client=httpx.Client(
            transport=httpx.MockTransport(respond),
            follow_redirects=False,
            trust_env=False,
        )
        self.addCleanup(client.close)
        return client

    def _save(self,client,source=None,reauthorize=None):
        def authorizer():
            self.core_fences.append(True)
        return import_openai_file_v10(
            store=self.store,
            source=source or self.source,
            owner_id="core-authenticated-user",
            project_id="tenant-project",
            reauthorize=reauthorize or authorizer,
            client=client,
        )

    def test_real_36_mib_zip_redirected_https_to_sha256_store(self):
        buffer=BytesIO()
        with zipfile.ZipFile(buffer,"w",compression=zipfile.ZIP_STORED) as archive:
            archive.writestr(
                "inner/36m.bin", b"0123456789ABCDEF"*(36*1024*1024//16),
            )
        payload=buffer.getvalue()
        self.assertGreater(len(payload),36*1024*1024)
        result=self._save(self._client(payload,redirect=True))
        self.assertTrue(result["ok"])
        self.assertEqual(result["source_file_id"],"chatgpt-source-file")
        saved=result["file"]
        self.assertEqual(saved["size_bytes"],len(payload))
        self.assertEqual(saved["sha256"],hashlib.sha256(payload).hexdigest())
        self.assertEqual(saved["owner_id"],"core-authenticated-user")
        self.assertEqual(saved["project_id"],"tenant-project")
        self.assertEqual(len(self.core_fences),1)
        self.assertEqual(self.store.status()["reserved_uploads"],0)
        self.assertEqual(self.store.status()["files"],1)
        self.assertEqual(list(self.store.incoming_root.iterdir()),[])
        with zipfile.ZipFile(self.store.resolve_blob(saved["id"])[1]) as restored:
            entry=restored.getinfo("inner/36m.bin")
            self.assertEqual(entry.file_size,36*1024*1024)
            self.assertEqual(entry.CRC,zipfile.crc32(
                b"0123456789ABCDEF"*(36*1024*1024//16)
            ))

    def test_malformed_content_length_and_oversize_do_not_commit(self):
        for size in (50*1024*1024+1, 150*1024*1024):
            with self.subTest(declared=size),self.assertRaises(RemoteFileError):
                self._save(self._client(b"ok",declare=size))
        self.assertEqual(self.store.status()["files"],0)
        self.assertEqual(self.store.status()["reserved_uploads"],0)

    def test_http_length_mismatch_and_encoded_response_never_publish(self):
        for declared in (1, 100000):
            with self.subTest(declared=declared):
                with self.assertRaises(RemoteFileError):
                    self._save(self._client(b"hello world",declare=declared))
                self.assertEqual(self.store.status()["files"],0)
                self.assertEqual(self.store.status()["reserved_uploads"],0)
        client=httpx.Client(
            transport=httpx.MockTransport(
                lambda _: httpx.Response(
                    200,
                    headers={"Content-Encoding":"gzip"},
                    stream=httpx.ByteStream(b"fake-gzip-entity"),
                )
            ),
            follow_redirects=False,trust_env=False,
        )
        self.addCleanup(client.close)
        with self.assertRaisesRegex(RemoteFileError, "encoded"):
            self._save(client)
        self.assertEqual(self.store.status()["files"],0)

    def test_stream_over_quota_mid_download_cleans_all_pending_rows(self):
        chunks=b"x"*(51*1024*1024)
        with self.assertRaises(FileStoreError):
            self._save(self._client(chunks))
        self.assertEqual(self.store.status()["files"],0)
        self.assertEqual(self.store.status()["reserved_uploads"],0)
        self.assertEqual(list(self.store.incoming_root.iterdir()),[])

    def test_original_core_auth_revocation_before_publish_rejects_all_bytes(self):
        def revoked():
            raise PermissionError("original Core session revoked")
        with self.assertRaises(PermissionError):
            self._save(self._client(b"private-secret"*1000),reauthorize=revoked)
        self.assertEqual(self.store.status()["files"],0)
        self.assertEqual(self.store.status()["reserved_uploads"],0)
        self.assertEqual(list(self.store.incoming_root.iterdir()),[])
        self.assertEqual(
            len(list(self.store.blob_root.glob("[0-9a-f][0-9a-f]/*"))),0
        )

    def test_nonpublic_redirect_is_rejected_before_target_is_requested(self):
        calls=[]
        def resolver(hostname):
            if hostname=="private.example.test":
                return {ipaddress.ip_address("127.0.0.1")}
            return {ipaddress.ip_address("93.184.216.34")}
        def response(request):
            calls.append(str(request.url))
            return httpx.Response(
                302,headers={"location":"https://private.example.test/state"},
            )
        client=httpx.Client(transport=httpx.MockTransport(response),
                            follow_redirects=False,trust_env=False)
        self.addCleanup(client.close)
        with patch("postmaster.remote_file._resolved_addresses",side_effect=resolver):
            with self.assertRaises(RemoteFileError):
                self._save(client)
        self.assertEqual(calls,["https://files.example.test/archive"])
        self.assertEqual(self.store.status()["files"],0)

    def test_non_https_and_missing_core_authority_are_never_ingested(self):
        for url in (
            "http://files.example.test/archive",
            "https://127.0.0.1/private",
            "file:///etc/passwd",
            "https://files.example.test:8080/archive",
        ):
            with self.subTest(url=url):
                bad=dict(self.source,download_url=url)
                with self.assertRaises(RemoteFileError):
                    self._save(self._client(b"secret"),source=bad)
        with self.assertRaises(TypeError):
            import_openai_file_v10(
                store=self.store,source=self.source,
                owner_id="original",project_id="g",
                reauthorize=None,client=self._client(b"secret"),
            )
        self.assertEqual(self.store.status()["files"],0)

    def test_chunk_adapter_never_buffers_more_than_one_mib(self):
        reader=_HTTPChunkReader(iter([b"a"*65536]*18))
        result=reader.read(1024*1024)
        self.assertEqual(len(result),1024*1024)
        self.assertLessEqual(len(reader._pending),1024*1024)
        self.assertEqual(len(reader.read(1024*1024)),131072)
        self.assertEqual(reader.read(1024*1024),b"")
        with self.assertRaises(RemoteFileError):
            reader.read(1024*1024+1)


if __name__=="__main__":
    unittest.main()
