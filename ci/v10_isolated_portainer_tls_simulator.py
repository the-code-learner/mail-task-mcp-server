"""A local disposable Portainer HTTP/1.1 endpoint; NO actual Portainer.

Test fixture only. Source-backed signed OCI tests and standalone HTTPS
protocol tests use this *same* emulator; never copies v9 credentials.
"""
from __future__ import annotations
from http.server import BaseHTTPRequestHandler
import json

_OLD_ID=41
_EID=7
_OLD_NAME="postmaster-v9-original"
_KEY="v10-isolated-portainer-owner-token-for-CI-only"
_PASS="synthetic-fake-mail-secret-not-a-real-account"


class _FakePortainer(BaseHTTPRequestHandler):
    protocol_version="HTTP/1.1"

    def _record(self,method,body=None):
        self.server.requests.append((method,self.path,body))

    def _out(self,status,payload=None):
        body=(json.dumps(payload,separators=(",",":"),sort_keys=True).encode()
              if payload is not None else b"")
        self.send_response(status)
        self.send_header("Content-Length",str(len(body)))
        self.send_header("Connection","close")
        if payload is not None:self.send_header("Content-Type","application/json")
        self.end_headers()
        if body:
            try:self.wfile.write(body)
            except BrokenPipeError: pass

    def _authorized(self):
        if self.headers.get("X-API-Key")!=_KEY:
            self._out(401,{"message":"access denied"})
            return False
        if self.headers.get("Authorization") is not None:
            self._out(403,{"message":"no bearer authentication"})
            return False
        return True

    def do_GET(self):
        self._record("GET")
        if not self._authorized():return
        srv=self.server
        if self.path=="/api/stacks":
            self._out(200,[srv.legacy]+([srv.new] if srv.new else []))
        elif self.path==f"/api/stacks/{_OLD_ID}":
            obj=dict(srv.legacy)
            if srv.tamper_old:
                obj["Status"]=2
            self._out(200,obj)
        elif self.path==f"/api/stacks/{_OLD_ID}/file":
            self._out(200,{"StackFileContent":srv.legacy_compose})
        elif srv.new and self.path==f"/api/stacks/{srv.new['Id']}":
            self._out(200,srv.new)
        elif srv.new and self.path==f"/api/stacks/{srv.new['Id']}/file":
            self._out(200,{"StackFileContent":
                           srv.new_compose+"#modified" if srv.tamper_new
                           else srv.new_compose})
        else:
            self._out(404,{"message":"stack not found"})

    def do_POST(self):
        length=int(self.headers.get("Content-Length","0"))
        body=self.rfile.read(min(length,192*1024+1))
        self._record("POST",body)
        if not self._authorized():return
        srv=self.server
        if self.path!=f"/api/stacks/create/standalone/string?endpointId={_EID}":
            self._out(405,{"message":"wrong endpoint"});return
        if srv.new is not None:
            self._out(409,{"message":"already exists"});return
        data=json.loads(body)
        if (
            set(data)!={"Name","StackFileContent","Env"}
            or data["Env"]!=[]
            or not data["Name"].startswith("postmaster-v10-ci-")
            or "postmaster-v10-unreleased-candidate" not in data["StackFileContent"]
        ):
            self._out(400,{"message":"invalid one-use candidate"});return
        if srv.ambiguous_create:
            # Effect may have happened even though client never saw its Id.
            srv.new={"Id":58,"Name":data["Name"],"EndpointId":_EID,
                     "Type":2,"Status":1,"Env":[]}
            srv.new_compose=data["StackFileContent"]
            self._out(500,{"message":"simulated ambiguous transport failure"})
            return
        srv.new={"Id":58,"Name":data["Name"],"EndpointId":_EID,
                 "Type":2,"Status":1,"Env":[]}
        srv.new_compose=data["StackFileContent"]
        self._out(201,srv.new)

    def do_DELETE(self):
        self._record("DELETE")
        if not self._authorized():return
        srv=self.server
        if self.path==f"/api/stacks/58?endpointId={_EID}&removeVolumes=false" and srv.new:
            srv.new=None
            srv.new_compose=None
            self._out(204)
        else:
            self._out(403,{"message":"not authorized to delete original v9"})

    def do_PUT(self):
        self._record("PUT")
        self._out(403,{"message":"all stack updates forbidden"})

    def log_message(self,*args):pass


