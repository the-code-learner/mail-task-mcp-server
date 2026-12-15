"""Read-only inventory projections and real local Unix HTTP transport."""
import json
import os
from pathlib import Path
import socket
import tempfile
import threading
import unittest
from unittest.mock import patch

import v10_host_docker_writer_observation as s


class DockerWriterObservationTests(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.root=Path(t.name).resolve()
        self.data=self.root/"DATA"
        self.code=self.root/"CODE"
        self.other=self.root/"other"
        for p in (self.data,self.code,self.other):
            p.mkdir()
        self.mounts=s.parse_mountinfo(s._mountinfo())

    def row(self,n,source,state="running",rw=True,kind="bind"):
        return {"Id":format(n,"064x"),"State":state,"Mounts":[
            {"Type":kind,"Source":str(source),"Destination":"/target","RW":rw}]}

    def report(self,rows):
        return s._report(s._projection(rows,(self.data,self.code),self.mounts))

    def test_running_stopped_ancestor_and_readonly_mounts(self):
        r=self.report([self.row(1,self.root),self.row(2,self.code,"exited"),
                       self.row(3,self.data,rw=False),self.row(4,self.other)])
        self.assertEqual(r["source_writable_active_count"],1)
        self.assertEqual(r["source_writable_other_state_count"],1)
        self.assertEqual(r["source_readonly_only_container_count"],1)
        self.assertFalse(r["visible_inventory_checks_passed"])
        self.assertFalse(r["live_cutover_authorized"])

    def test_symlink_alias_and_unknown_source(self):
        alias=self.root/"alias"
        alias.symlink_to(self.data)
        r=self.report([self.row(1,alias),self.row(2,self.root/"missing")])
        self.assertEqual(r["source_writable_container_count"],1)
        self.assertEqual(r["unresolved_mount_container_count"],1)

    def test_duplicate_ids_and_malformed_mount_denied(self):
        with self.assertRaises(PermissionError):
            self.report([self.row(1,self.data),self.row(1,self.code)])
        row=self.row(2,self.data)
        row["Mounts"][0]["RW"]="false"
        with self.assertRaises(PermissionError):
            self.report([row])

    def test_filesystem_coordinate_alias_detected(self):
        actual=s._coordinate
        def alias(p,mounts):
            if p==self.other:
                _,dev,logical=actual(self.data,mounts)
                return p,dev,logical
            return actual(p,mounts)
        with patch.object(s,"_coordinate",side_effect=alias):
            self.assertEqual(self.report([self.row(1,self.other)])["source_writable_container_count"],1)

    def test_empty_inventory_not_quiescence(self):
        r=self.report([])
        self.assertTrue(r["visible_inventory_checks_passed"])
        self.assertFalse(r["global_writer_quiescence_verified"])
        self.assertFalse(r["production_ready"])

    def test_two_snapshots_changed_refused(self):
        with patch.object(s,"_socket_identity",return_value=(1,2,3,4,5)), \
             patch.object(s,"_inventory",side_effect=[[],[self.row(1,self.data)]]):
            with self.assertRaises(s.DockerObservationDenied) as cm:
                s.observe(data=self.data,code=self.code,explicit_readonly_observation=True)
            self.assertEqual(cm.exception.phase,"snapshot-drift")

    def test_real_unix_http_exact_get_and_no_inspect(self):
        path=self.root/"test.sock"
        requests=[]
        server=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
        server.bind(str(path))
        server.listen(1)
        server.settimeout(5)
        self.addCleanup(server.close)
        body=json.dumps([self.row(1,self.data)]).encode()
        def serve():
            conn,_=server.accept()
            with conn:
                conn.settimeout(5)
                raw=b""
                while b"\r\n\r\n" not in raw and len(raw)<8192:
                    chunk=conn.recv(1024)
                    if not chunk:
                        break
                    raw+=chunk
                requests.append(raw.split(b"\r\n",1)[0])
                conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: "+
                             str(len(body)).encode()+b"\r\nConnection: close\r\n\r\n"+body)
        worker=threading.Thread(target=serve,daemon=True)
        worker.start()
        # Test fixture only: override socket path; peer UID is still
        # checked by actual kernel SO_PEERCRED. CI runs this as root.
        with patch.object(s,"_SOCKET",path):
            self.assertEqual(s._inventory(),json.loads(body))
        worker.join(6)
        self.assertFalse(worker.is_alive())
        self.assertEqual(requests,[b"GET /v1.44/containers/json?all=1 HTTP/1.1"])
