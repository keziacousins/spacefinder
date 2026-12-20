"""Volume-level facts that a file walk cannot see.

A tree scan can only find files that exist.  On macOS a large share of "where
did my space go" is space that a walk will never attribute: APFS snapshots,
purgeable caches, and the gap between what the container reports and what the
volume's files add up to.  Check these before scanning.
"""

from __future__ import annotations

import os
import re
import subprocess
from dataclasses import dataclass, field


def _run(cmd: list[str], timeout: int = 20) -> str:
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        return p.stdout
    except (OSError, subprocess.SubprocessError):
        return ""


@dataclass
class VolumeInfo:
    mount: str = "/System/Volumes/Data"
    total: int = 0
    used: int = 0
    free: int = 0
    container_size: int = 0
    container_free: int = 0
    volumes: list[tuple[str, str, int]] = field(default_factory=list)
    snapshots: list[str] = field(default_factory=list)
    purgeable: int = 0


def volume_info(mount: str = "/System/Volumes/Data") -> VolumeInfo:
    info = VolumeInfo(mount=mount)

    st = os.statvfs(mount)
    info.total = st.f_blocks * st.f_frsize
    info.free = st.f_bavail * st.f_frsize
    info.used = info.total - (st.f_bfree * st.f_frsize)

    # Container-level numbers: on APFS all volumes share one pool, so a
    # sibling volume (VM swap, Preboot, another APFS volume) can be eating
    # the space your Data volume walk will never see.
    out = _run(["diskutil", "apfs", "list"])
    cur = None
    for line in out.splitlines():
        m = re.search(r"Size \(Capacity Ceiling\):\s+(\d+) B", line)
        if m:
            info.container_size = int(m.group(1))
        m = re.search(r"Capacity Not Allocated:\s+(\d+) B", line)
        if m:
            info.container_free = int(m.group(1))
        m = re.search(r"APFS Volume Disk \(Role\):\s+(\S+)\s+\((\w*)\)", line)
        if m:
            cur = (m.group(1), m.group(2) or "-")
        m = re.search(r"Capacity Consumed:\s+(\d+) B", line)
        if m and cur:
            info.volumes.append((cur[0], cur[1], int(m.group(1))))
            cur = None

    # Local Time Machine snapshots pin deleted files' blocks. Frequently the
    # entire answer to "I deleted 50 GB and nothing came back".
    for line in _run(["tmutil", "listlocalsnapshots", "/"]).splitlines():
        line = line.strip()
        if line.startswith("com.apple.TimeMachine"):
            info.snapshots.append(line)

    # "Purgeable": space macOS frees on demand.  statvfs cannot see it -- its
    # free and available counts agree on APFS, so any gap between them is
    # always zero.  Finder's figure comes from the "important usage" capacity,
    # which counts purgeable space as free; the difference is the purgeable.
    important = important_free(mount)
    if important is not None:
        info.purgeable = max(0, important - info.free)

    return info


def important_free(path: str) -> int | None:
    """NSURLVolumeAvailableCapacityForImportantUsageKey for `path`, in bytes.

    Read through the Objective-C runtime with ctypes, which keeps spacefinder
    inside the standard library.  None if anything about that fails: an
    unknown figure is reported as unknown, never as zero.
    """
    try:
        import ctypes
        import ctypes.util

        objc = ctypes.CDLL(ctypes.util.find_library("objc") or "libobjc.dylib")
        ctypes.CDLL(ctypes.util.find_library("Foundation")
                    or "/System/Library/Frameworks/Foundation.framework/"
                       "Foundation")
    except OSError:
        return None

    vp = ctypes.c_void_p
    objc.objc_getClass.restype = vp
    objc.objc_getClass.argtypes = [ctypes.c_char_p]
    objc.sel_registerName.restype = vp
    objc.sel_registerName.argtypes = [ctypes.c_char_p]
    objc.objc_autoreleasePoolPush.restype = vp
    objc.objc_autoreleasePoolPop.argtypes = [vp]
    msg_send = ctypes.cast(objc.objc_msgSend, vp).value

    def send(restype, receiver, selector, *args, argtypes=()):
        # objc_msgSend must be called through a prototype that matches the
        # method exactly; on arm64 a variadic call passes arguments wrongly.
        fn = ctypes.CFUNCTYPE(restype, vp, vp, *argtypes)(msg_send)
        return fn(receiver, objc.sel_registerName(selector), *args)

    def nsstring(text):
        return send(vp, objc.objc_getClass(b"NSString"),
                    b"stringWithUTF8String:", text.encode(),
                    argtypes=[ctypes.c_char_p])

    pool = objc.objc_autoreleasePoolPush()
    try:
        url = send(vp, objc.objc_getClass(b"NSURL"), b"fileURLWithPath:",
                   nsstring(path), argtypes=[vp])
        if not url:
            return None
        value = vp()
        ok = send(ctypes.c_bool, url, b"getResourceValue:forKey:error:",
                  ctypes.byref(value),
                  nsstring("NSURLVolumeAvailableCapacityForImportantUsageKey"),
                  None,
                  argtypes=[ctypes.POINTER(vp), vp, vp])
        if not ok or not value.value:
            return None
        n = send(ctypes.c_longlong, value, b"longLongValue")
        return n if n > 0 else None
    except (AttributeError, OSError, ValueError, TypeError):
        return None
    finally:
        objc.objc_autoreleasePoolPop(pool)


def human(n: float) -> str:
    n = float(n)
    for unit in ("B", "KB", "MB", "GB", "TB"):
        if abs(n) < 1024 or unit == "TB":
            return f"{n:.1f} {unit}" if unit != "B" else f"{int(n)} B"
        n /= 1024
    return f"{n:.1f} TB"


# Tried in order. All are TCC-protected, but none is guaranteed to exist:
# Mail and Messages are absent if never used.
_TCC_PROBES = (
    "~/Library/Application Support/com.apple.TCC",
    "~/Library/Messages",
    "~/Library/Mail",
    "~/Library/Safari",
)


def full_disk_access() -> bool | None:
    """True if a TCC-protected location is readable, False if denied, None if
    we could not tell.

    Without Full Disk Access the scan silently misses Mail, Messages and
    several Library subtrees -- worth telling the user rather than reporting a
    total that is quietly too small.  Absence is kept distinct from denial:
    treating a missing probe as denial warned about Full Disk Access on
    machines that already had it.
    """
    for probe in _TCC_PROBES:
        try:
            os.listdir(os.path.expanduser(probe))
            return True
        except PermissionError:
            return False
        except OSError:
            continue        # not there; that tells us nothing either way
    return None


# Interpreter and helper bundles that are never what TCC holds responsible.
_NOT_RESPONSIBLE = {"Python", "python3", "Electron", "ScriptEditor"}


def responsible_app() -> str | None:
    """The application macOS attributes this process's file access to.

    TCC grants are recorded against the owning application, never against a
    command run inside it.  Telling someone to "grant it to your terminal"
    while they are running under an editor sends them to change a setting that
    will not help -- so find the real one and name it.
    """
    # Take the *outermost* bundle, not the first one found walking up: a
    # pyenv interpreter lives inside Python.app, so the nearest match is the
    # interpreter rather than the application TCC actually holds responsible.
    found = None
    pid = os.getpid()
    for _ in range(16):                     # bounded: process trees can loop
        out = _run(["ps", "-o", "ppid=,comm=", "-p", str(pid)], timeout=5)
        parts = out.strip().split(None, 1)
        if len(parts) < 2:
            break
        ppid, comm = parts
        if ".app/Contents/MacOS/" in comm:
            name = comm.split(".app/")[0].rsplit("/", 1)[-1]
            if name not in _NOT_RESPONSIBLE:
                found = name
        try:
            pid = int(ppid)
        except ValueError:
            break
        if pid <= 1:
            break
    return found
