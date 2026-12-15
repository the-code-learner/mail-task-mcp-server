#!/usr/bin/env python3
"""Real kernel-confined ORIGINAL MAIL egress broker child, CI fake only.

A short-lived, fixed C allowlisted process with inherited stdio pipes.
Seccomp+Landlock are installed in C BEFORE the original Python ELF exec,
and this child independently checks actual socket syscall EPERM. It cannot
read live user mail, real provider credentials, external network or Docker.
It only consumes a genuine already-committed original signed owner ticket,
then executes one simulated provider outcome; never an SMTP client.
"""
from __future__ import annotations

import errno
import json
import os
from pathlib import Path
import signal
import socket
import sys

from postmaster.core_v10_mail_egress_broker import (
    dispatch_original_source_pinned_offline_request,OriginalMailBrokerDispatchAdmissionV10,
)

_MODE="--ci-original-mail-egress-broker-child"
_MAX=131072


def _deny(message:str):
    raise RuntimeError("original mail broker kernel guard denied: "+message)


def _kernel_attested()->None:
    if (
        sys.argv[1:]!=[_MODE]
        or os.name!="posix" or os.geteuid()!=65532
        or os.getenv("POSTMASTER_V10_DEV_ONLY")!="1"
        or os.getenv("POSTMASTER_V10_DEV_KERNEL_FENCE")!="1"
        or os.getenv("POSTMASTER_V10_SYNTHETIC_CANDIDATE_ONLY")!="1"
        or os.getppid()<=1
        or Path("/data").exists() or Path("/var/run/docker.sock").exists()
        or {p.name for p in Path("/sys/class/net").iterdir()}!={"lo"}
        or any(os.environ.get(k) for k in (
            "MAIL_PASSWORD","MAIL_EMAIL","SMTP_HOST","IMAP_HOST",
            "CF_ACCESS_CLIENT_SECRET","CLOUDFLARE_API_TOKEN",
        ))
    ):
        _deny("original broker must run inside original nonroot kernel-jail OCI")
    raw=Path("/proc/self/status").read_text(encoding="ascii")
    fields={}
    for line in raw.splitlines():
        if line.startswith(("Seccomp:","Seccomp_filters:","NoNewPrivs:")):
            key,val=line.split(":",1)
            fields[key]=int(val.strip())
    if (
        fields.get("Seccomp")!=2
        or fields.get("NoNewPrivs")!=1
        or fields.get("Seccomp_filters",0)<2
    ):
        _deny("real broker original C seccomp/NNP policy absent")
    for af in (socket.AF_INET,socket.AF_INET6):
        try:
            s=socket.socket(af,socket.SOCK_STREAM)
        except OSError as exc:
            if exc.errno!=errno.EPERM:
                _deny("actual IPv4/IPv6 socket denial not proven")
        else:
            s.close()
            _deny("original mail broker opened an IP socket")
    with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as local:
        try:
            local.connect("/tmp/postmaster-v10-original-broker-not-a-service.sock")
        except OSError as exc:
            if exc.errno!=errno.EPERM:
                _deny("kernel permitted original broker local process connect")
        else:
            _deny("broker was allowed arbitrary local IPC connect")


def main():
    _kernel_attested()
    raw=sys.stdin.buffer.readline(_MAX+1)
    if not raw or len(raw)>_MAX or not raw.endswith(b"\n"):
        _deny("broker IPC frame truncated, oversized or unavailable")
    try:
        request=json.loads(raw)
    except (ValueError,TypeError,UnicodeError) as exc:
        raise RuntimeError("broker cannot parse trusted host-only IPC") from exc
    mode=request.get("fake_provider_mode")
    if mode in ("ci_sigkill_after_250","ci_sigkill_after_broker_commit"):
        # CI child ONLY. The production-facing source-pinned dispatch
        # handler retains the original strict synthetic provider list.
        # This method is reached only after verified X509 STARTTLS,
        # exact envelope/wire DATA and actual synthetic final SMTP 250.
        # Do not simulate acceptance by inventing a receipt or callback.
        original_confirm=OriginalMailBrokerDispatchAdmissionV10.confirm_simulated_provider_accepted
        def crash_at_receipt(self,*,grant,ticket,explicit_trusted_fake_provider_acceptance):
            before=self.audit_dispatch(grant=grant,ticket=ticket)
            if (explicit_trusted_fake_provider_acceptance is not True
                or before is None or before.phase!="in_doubt" or before.revision!=1
                or self.journal.read_original(original_job_id=grant.original_job_id).state!="in_doubt"):
                _deny("post-250 crash did not reach actual pending broker receipt")
            if mode=="ci_sigkill_after_broker_commit":
                accepted=original_confirm(self,grant=grant,ticket=ticket,
                    explicit_trusted_fake_provider_acceptance=True)
                persisted=self.audit_dispatch(grant=grant,ticket=ticket)
                if (accepted.phase!="accepted" or accepted.revision!=2
                    or persisted is None or persisted.phase!="accepted" or persisted.revision!=2
                    or self.journal.read_original(original_job_id=grant.original_job_id).state!="in_doubt"):
                    _deny("post-broker-commit crash did not reach actual durable acknowledgement")
            # No affirmative IPC reply has been emitted. An actual kill
            # here, even after 250, may NOT permit another send.
            os.kill(os.getpid(),signal.SIGKILL)
            _deny("post-250 SIGKILL was intercepted")
        OriginalMailBrokerDispatchAdmissionV10.confirm_simulated_provider_accepted=crash_at_receipt
        request={**request,"fake_provider_mode":"accepted"}
    receipt,_=dispatch_original_source_pinned_offline_request(
        request,real_kernel_fenced=True,
        explicitly_fake_provider_accepts=True,
    )
    if mode in ("ci_sigkill_after_250","ci_sigkill_after_broker_commit"):
        _deny("post-250 crash injection unexpectedly returned")
    if request["fake_provider_mode"]=="sigkill":
        if receipt.phase!="in_doubt":
            _deny("crash injection did not first durably arm broker send")
        os.kill(os.getpid(),signal.SIGKILL)
        _deny("real original broker SIGKILL was intercepted")
    if request["fake_provider_mode"]=="unknown":
        if receipt.phase!="in_doubt":
            _deny("ambiguous mock provider did not preserve permanent uncertainty")
        sys.exit(71)
    if request["fake_provider_mode"]=="drop_after_data":
        if receipt.phase!="in_doubt" or receipt.revision!=1:
            _deny("real offline post-DATA EOF altered durable claim")
        sys.exit(71)
    if request["fake_provider_mode"] in (
        "tls_no_starttls","tls_untrusted_ca","tls_wrong_hostname"
    ):
        if receipt.phase!="in_doubt" or receipt.revision!=1:
            _deny("real original kernel SMTP TLS failure changed durable claim")
        sys.exit(71)
    if receipt.phase!="accepted" or receipt.revision!=2:
        _deny("simulated provider did not explicitly accept one original email")
    print(json.dumps({
        "ok":True,"sent":True,"simulated_provider":"CI-only-no-network",
    },sort_keys=True,separators=(",",":")),flush=True)


if __name__=="__main__":
    try:
        main()
    except Exception as exc:
        # Fixed category only; never original message/body, HMAC key,
        # JWT, email address, untrusted path or SMTP provider data.
        print("original mail broker denied: "+type(exc).__name__,
              file=sys.stderr,flush=True)
        sys.exit(71)
