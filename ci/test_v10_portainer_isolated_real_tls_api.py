"""13 real isolated HTTPS Portainer REST protocol security checks, no OCI build.

The complete original nine-service signed HMAC→Portainer lifecycle test is
separate and uses the actual source-built Core+Rust Docker image.
"""
from __future__ import annotations

from http.server import ThreadingHTTPServer
import os
from pathlib import Path
import ssl
import tempfile
import threading
import unittest

from test_v10_actual_original_portainer_isolated_stack_lifecycle import (
    _FakePortainer, _OLD_ID, _OLD_NAME, _EID, _KEY, _PASS,
)
from test_v10_owner_signed_https_registry_readback import _issue_server_cert
from v10_portainer_isolated_stack_rehearsal import (
    _LocalPortainer, V10OriginalPortainerIsolatedLifecycleDenied,
)

class LocalRealPortainerAPISecurityTests(unittest.TestCase):
    def setUp(self):
        d=tempfile.TemporaryDirectory(prefix="v10-ci-portainer-rest-")
        self.addCleanup(d.cleanup)
        self.root=Path(d.name)
        os.chmod(self.root,0o700)
        self.cert,private=_issue_server_cert(self.root,"-test")
        self.server=ThreadingHTTPServer(("127.0.0.1",0),_FakePortainer)
        self.server.daemon_threads=True
        self.server.legacy={
            "Id":_OLD_ID,"EndpointId":_EID,"Name":_OLD_NAME,
            "Type":2,"Status":1,
            "Env":[{"name":"MAIL_PASSWORD","value":_PASS}],
        }
        self.server.legacy_compose="services:\n  old-v9:\n    image: preserved\n"
        self.server.new=None
        self.server.new_compose=None
        self.server.tamper_old=False
        self.server.tamper_new=False
        self.server.ambiguous_create=False
        self.server.requests=[]
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.minimum_version=ssl.TLSVersion.TLSv1_2
        ctx.load_cert_chain(str(self.cert),str(private))
        self.server.socket=ctx.wrap_socket(self.server.socket,server_side=True)
        self.worker=threading.Thread(target=self.server.serve_forever,daemon=True)
        self.worker.start()
        self.addCleanup(self.close_server)
        self.client=self.make_client()

    def close_server(self):
        self.server.shutdown()
        self.server.server_close()
        self.worker.join(timeout=4)

    def make_client(self,*,cert=None,key=None):
        return _LocalPortainer(
            port=self.server.server_address[1],
            ca_file=self.cert if cert is None else cert,
            api_key=_KEY.encode() if key is None else key,
            endpoint=_EID,protected_original_v9_stack_id=_OLD_ID,
        )

    def created(self,client=None):
        client=self.client if client is None else client
        body={
            "Name":"postmaster-v10-ci-real-127",
            "StackFileContent":"{\"name\":\"postmaster-v10-unreleased-candidate\",\"services\":{}}",
            "Env":[],
        }
        return client.request(
            "POST",f"/api/stacks/create/standalone/string?endpointId={_EID}",
            body,statuses=(201,),
        )

    def test_real_TLS_get_original_stack_and_exact_file_return_only_hashes(self):
        before=self.client.original(_OLD_ID,_OLD_NAME)
        self.assertEqual(len(before),2)
        self.assertTrue(all(len(x)==64 for x in before))
        self.assertEqual(before,self.client.original(_OLD_ID,_OLD_NAME))
        self.assertNotIn(_PASS,str(before))
        self.assertEqual(self.server.new,None)

    def test_real_TLS_POST_new_only_then_DELETE_no_volumes_and_old_unchanged(self):
        before=self.client.original(_OLD_ID,_OLD_NAME)
        _,created=self.created()
        self.assertEqual(created["Id"],58)
        _,observed=self.client.request("GET","/api/stacks/58")
        self.assertEqual(observed,created)
        self.assertEqual(self.client.original(_OLD_ID,_OLD_NAME),before)
        status,_=self.client.request(
            "DELETE",f"/api/stacks/58?endpointId={_EID}&removeVolumes=false",
            statuses=(204,),
        )
        self.assertEqual(status,204)
        self.assertIsNone(self.server.new)
        self.assertEqual(before,self.client.original(_OLD_ID,_OLD_NAME))

    def test_transport_refuses_v9_DELETE_before_any_network(self):
        with self.assertRaises(V10OriginalPortainerIsolatedLifecycleDenied):
            self.client.request(
                "DELETE",f"/api/stacks/{_OLD_ID}?endpointId={_EID}&removeVolumes=false",
                statuses=(204,),
            )
        self.assertEqual(self.server.requests,[])

    def test_transport_refuses_unknown_NEW_id_delete(self):
        with self.assertRaises(V10OriginalPortainerIsolatedLifecycleDenied):
            self.client.request(
                "DELETE",f"/api/stacks/58?endpointId={_EID}&removeVolumes=false",
                statuses=(204,),
            )
        self.assertEqual(self.server.requests,[])

    def test_transport_refuses_delete_with_remove_volumes_true(self):
        self.created()
        with self.assertRaises(V10OriginalPortainerIsolatedLifecycleDenied):
            self.client.request(
                "DELETE",f"/api/stacks/58?endpointId={_EID}&removeVolumes=true",
                statuses=(204,),
            )
        self.assertIsNotNone(self.server.new)

    def test_transport_POST_is_one_attempt_only_no_double_create(self):
        self.created()
        with self.assertRaises(V10OriginalPortainerIsolatedLifecycleDenied):
            self.created()
        self.assertEqual(len([x for x in self.server.requests if x[0]=="POST"]),1)

    def test_transport_DELETE_is_one_attempt_only_no_double_delete(self):
        self.created()
        self.client.request(
            "DELETE",f"/api/stacks/58?endpointId={_EID}&removeVolumes=false",
            statuses=(204,),
        )
        with self.assertRaises(V10OriginalPortainerIsolatedLifecycleDenied):
            self.client.request(
                "DELETE",f"/api/stacks/58?endpointId={_EID}&removeVolumes=false",
                statuses=(204,),
            )
        self.assertEqual(len([x for x in self.server.requests if x[0]=="DELETE"]),1)

    def test_transport_rejects_Portainer_v9_PUT_even_if_api_is_authenticated(self):
        with self.assertRaises(V10OriginalPortainerIsolatedLifecycleDenied):
            self.client.request(
                "PUT",f"/api/stacks/{_OLD_ID}?endpointId={_EID}",
                {"StackFileContent":"changed"},
            )
        self.assertEqual(self.server.requests,[])

    def test_wrong_CA_rejected_by_real_hostname_verified_TLS(self):
        bad,_=_issue_server_cert(self.root,"-wrong")
        client=self.make_client(cert=bad)
        with self.assertRaises(ssl.SSLError):
            client.original(_OLD_ID,_OLD_NAME)

    def test_wrong_api_key_rejected_and_no_mutation(self):
        client=self.make_client(key=b"no-authority-token-v10-ci-1234567")
        with self.assertRaises(V10OriginalPortainerIsolatedLifecycleDenied):
            self.created(client)
        self.assertIsNone(self.server.new)

    def test_fake_portainer_mixed_original_v9_state_detected_and_denied(self):
        self.server.tamper_old=True
        with self.assertRaises(V10OriginalPortainerIsolatedLifecycleDenied):
            self.client.original(_OLD_ID,_OLD_NAME)

    def test_unknown_list_or_put_paths_rejected_before_connection(self):
        for method,path in (
            ("GET","/api/stacks/../secrets"),
            ("GET","/api/docker/7/containers/json"),
            ("POST","/api/stacks/41/start"),
            ("DELETE","/api/stacks/41?endpointId=7&removeVolumes=true"),
        ):
            with self.subTest(path=path):
                with self.assertRaises(V10OriginalPortainerIsolatedLifecycleDenied):
                    self.client.request(method,path)
        self.assertEqual(self.server.requests,[])

    def test_private_CA_with_insecure_permissions_refused(self):
        self.cert.chmod(0o644)
        with self.assertRaises(V10OriginalPortainerIsolatedLifecycleDenied):
            self.make_client()
        self.assertEqual(self.server.requests,[])


if __name__=="__main__":
    unittest.main()
