"""Linux kernel change-event watcher for disposable original-v9 source handoff.

Arms INOTIFY watches on all original DATA/CODE files and directories
before staged verification. Fail closed if ANY change/overflow/unmount
event is observed. Must be paired with before/after raw-byte, metadata,
inode checks and writer inventory: inotify itself cannot prevent writes,
is not a host-global lock, and does not reliably report mmap writes.
No production filesystem or installed v9 data may be passed to CI.
"""
from __future__ import annotations

import ctypes
import os
from pathlib import Path
import stat
import struct
import sys

_DENIED="v10 original v9 synthetic source watch admission denied"
_HEADER=struct.Struct("iIII")
_MAX_WATCHES=7500
_MAX_CHUNK=65536
_MAX_EVENTS=32768
# inotify(7), Linux <sys/inotify.h>. Do not watch IN_OPEN/IN_ACCESS.
_IN_MODIFY=0x00000002
_IN_ATTRIB=0x00000004
_IN_CLOSE_WRITE=0x00000008
_IN_MOVED_FROM=0x00000040
_IN_MOVED_TO=0x00000080
_IN_CREATE=0x00000100
_IN_DELETE=0x00000200
_IN_DELETE_SELF=0x00000400
_IN_MOVE_SELF=0x00000800
_IN_UNMOUNT=0x00002000
_IN_Q_OVERFLOW=0x00004000
_IN_IGNORED=0x00008000
_IN_ONLYDIR=0x01000000
_IN_DONT_FOLLOW=0x02000000
_MASK=(
    _IN_MODIFY|_IN_ATTRIB|_IN_CLOSE_WRITE|_IN_MOVED_FROM
    |_IN_MOVED_TO|_IN_CREATE|_IN_DELETE|_IN_DELETE_SELF
    |_IN_MOVE_SELF|_IN_UNMOUNT|_IN_Q_OVERFLOW|_IN_IGNORED
)


class OriginalSourceWatchDenied(RuntimeError):
    pass


def _deny() -> None:
    raise OriginalSourceWatchDenied(_DENIED)


class OriginalSourceInotifyWatch:
    """One-use bounded Linux watcher, intentionally fail-closed."""

    def __init__(self,roots:tuple[Path,...]) -> None:
        if (
            sys.platform!="linux" or not 1<=len(roots)<=8
            or not hasattr(os,"O_NONBLOCK") or not hasattr(os,"O_CLOEXEC")
        ):
            _deny()
        self._roots=tuple(Path(p) for p in roots)
        self._fd=-1
        self._watch_ids:set[int]=set()
        self._closed=False

    def __enter__(self)->"OriginalSourceInotifyWatch":
        if self._fd>=0 or self._closed:
            _deny()
        try:
            library=ctypes.CDLL("libc.so.6",use_errno=True)
            init=library.inotify_init1
            init.argtypes=[ctypes.c_int]
            init.restype=ctypes.c_int
            add=library.inotify_add_watch
            add.argtypes=[ctypes.c_int,ctypes.c_char_p,ctypes.c_uint32]
            add.restype=ctypes.c_int
            fd=init(os.O_CLOEXEC|os.O_NONBLOCK)
            if fd<0:
                raise OSError(ctypes.get_errno(),"inotify_init1")
            self._fd=fd
            count=0
            for root in self._roots:
                metadata=root.lstat()
                if (
                    not root.is_absolute() or root.is_symlink()
                    or not stat.S_ISDIR(metadata.st_mode)
                ):
                    _deny()
                for current,dirs,files in os.walk(root,followlinks=False):
                    directory=Path(current)
                    for path,is_directory in (
                        [(directory,True)]
                        +[(directory/name,False) for name in files]
                    ):
                        info=path.lstat()
                        # Source symlink replacement is reported by the
                        # watched parent. Never follow links out of DATA.
                        if stat.S_ISLNK(info.st_mode):
                            continue
                        if (is_directory and not stat.S_ISDIR(info.st_mode)
                            or not is_directory and not stat.S_ISREG(info.st_mode)):
                            _deny()
                        count+=1
                        if count>_MAX_WATCHES:
                            _deny()
                        flags=_MASK|_IN_DONT_FOLLOW
                        if is_directory:
                            flags|=_IN_ONLYDIR
                        ident=add(fd,os.fsencode(str(path)),flags)
                        if ident<0 or ident in self._watch_ids:
                            raise OSError(ctypes.get_errno(),"inotify_add_watch")
                        self._watch_ids.add(ident)
                    for name in dirs:
                        candidate=directory/name
                        info=candidate.lstat()
                        if not (stat.S_ISDIR(info.st_mode)
                                or stat.S_ISLNK(info.st_mode)):
                            _deny()
            if count==0:
                _deny()
            self.assert_quiet()
            return self
        except (OSError,ValueError,TypeError):
            self.close()
            _deny()
        except BaseException:
            self.close()
            raise

    def assert_quiet(self)->None:
        if self._fd<0 or self._closed or not self._watch_ids:
            _deny()
        events=0
        try:
            while True:
                try:
                    chunk=os.read(self._fd,_MAX_CHUNK)
                except BlockingIOError:
                    break
                if not chunk:
                    _deny()
                offset=0
                while offset<len(chunk):
                    if len(chunk)-offset<_HEADER.size:
                        _deny()
                    ident,mask,_cookie,name_length=_HEADER.unpack_from(chunk,offset)
                    offset+=_HEADER.size
                    if name_length>len(chunk)-offset:
                        _deny()
                    offset+=name_length
                    events+=1
                    if events>_MAX_EVENTS or ident not in self._watch_ids:
                        _deny()
                    # Any source mutation or invalidated watch makes
                    # the original-snapshot admission irreversibly stale.
                    if mask & _MASK:
                        _deny()
                    # Never silently ignore an unknown kernel event.
                    _deny()
        except OSError:
            _deny()

    def close(self)->None:
        if self._fd>=0:
            try:
                os.close(self._fd)
            finally:
                self._fd=-1
        self._watch_ids.clear()
        self._closed=True

    def __exit__(self,_exc_type,_exc,_tb)->None:
        self.close()
