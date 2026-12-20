"""Windows Job Object helper to prevent orphan child processes on crash or kill."""

from __future__ import annotations

import ctypes
import ctypes.wintypes as wintypes
import logging
import subprocess
import sys
import threading

logger = logging.getLogger("ProxyPilot.process_guard")

JOB_OBJECT_EXTENDED_LIMIT_INFORMATION = 9
JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE = 0x00002000


class _IO_COUNTERS(ctypes.Structure):
    _fields_ = [
        ("ReadOperationCount", ctypes.c_uint64),
        ("WriteOperationCount", ctypes.c_uint64),
        ("OtherOperationCount", ctypes.c_uint64),
        ("ReadTransferCount", ctypes.c_uint64),
        ("WriteTransferCount", ctypes.c_uint64),
        ("OtherTransferCount", ctypes.c_uint64),
    ]


class _JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("PerProcessUserTimeLimit", ctypes.c_int64),
        ("PerJobUserTimeLimit", ctypes.c_int64),
        ("LimitFlags", wintypes.DWORD),
        ("MinimumWorkingSetSize", ctypes.c_size_t),
        ("MaximumWorkingSetSize", ctypes.c_size_t),
        ("ActiveProcessLimit", wintypes.DWORD),
        ("Affinity", ctypes.c_size_t),
        ("PriorityClass", wintypes.DWORD),
        ("SchedulingClass", wintypes.DWORD),
    ]


class _JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
    _fields_ = [
        ("BasicLimitInformation", _JOBOBJECT_BASIC_LIMIT_INFORMATION),
        ("IoInfo", _IO_COUNTERS),
        ("ProcessMemoryLimit", ctypes.c_size_t),
        ("JobMemoryLimit", ctypes.c_size_t),
        ("PeakProcessMemoryUsed", ctypes.c_size_t),
        ("PeakJobMemoryUsed", ctypes.c_size_t),
    ]


class ChildProcessJobGuard:
    """Bind spawned child processes to a Windows Job Object with KILL_ON_JOB_CLOSE."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._job_handle: int | None = None
        if sys.platform == "win32":
            self._init_job_object()

    @property
    def is_active(self) -> bool:
        return bool(self._job_handle)

    def _init_job_object(self) -> None:
        try:
            kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
            kernel32.CreateJobObjectW.argtypes = [wintypes.LPVOID, wintypes.LPCWSTR]
            kernel32.CreateJobObjectW.restype = wintypes.HANDLE
            kernel32.SetInformationJobObject.argtypes = [
                wintypes.HANDLE,
                ctypes.c_int,
                wintypes.LPVOID,
                wintypes.DWORD,
            ]
            kernel32.SetInformationJobObject.restype = wintypes.BOOL
            kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
            kernel32.CloseHandle.restype = wintypes.BOOL

            handle = kernel32.CreateJobObjectW(None, None)
            if not handle:
                return
            info = _JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
            info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
            ok = kernel32.SetInformationJobObject(
                handle,
                JOB_OBJECT_EXTENDED_LIMIT_INFORMATION,
                ctypes.byref(info),
                ctypes.sizeof(info),
            )
            if not ok:
                kernel32.CloseHandle(handle)
                return
            self._job_handle = int(handle)
        except Exception as exc:
            logger.debug("Failed to initialize Windows Job Object: %s", exc)
            self._job_handle = None

    def assign_process(self, proc: subprocess.Popen | None) -> bool:
        """Attach a running subprocess.Popen handle to the Job Object."""
        if sys.platform != "win32" or proc is None or not self._job_handle:
            return False
        raw_handle = getattr(proc, "_handle", None)
        if not raw_handle:
            return False
        with self._lock:
            if not self._job_handle:
                return False
            try:
                kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
                kernel32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
                kernel32.AssignProcessToJobObject.restype = wintypes.BOOL
                return bool(
                    kernel32.AssignProcessToJobObject(
                        wintypes.HANDLE(self._job_handle),
                        wintypes.HANDLE(int(raw_handle)),
                    )
                )
            except Exception as exc:
                logger.debug("AssignProcessToJobObject failed: %s", exc)
                return False

    def close(self) -> None:
        with self._lock:
            handle = self._job_handle
            self._job_handle = None
        if sys.platform == "win32" and handle:
            try:
                kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
                kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
                kernel32.CloseHandle.restype = wintypes.BOOL
                kernel32.CloseHandle(wintypes.HANDLE(handle))
            except Exception:
                pass


_GLOBAL_JOB_GUARD: ChildProcessJobGuard | None = None
_GLOBAL_JOB_LOCK = threading.Lock()


def get_process_job_guard() -> ChildProcessJobGuard:
    global _GLOBAL_JOB_GUARD
    with _GLOBAL_JOB_LOCK:
        if _GLOBAL_JOB_GUARD is None:
            _GLOBAL_JOB_GUARD = ChildProcessJobGuard()
        return _GLOBAL_JOB_GUARD


def register_managed_process(proc: subprocess.Popen | None) -> bool:
    """Register a child Popen process with the global KILL_ON_JOB_CLOSE Job Object."""
    return get_process_job_guard().assign_process(proc)
