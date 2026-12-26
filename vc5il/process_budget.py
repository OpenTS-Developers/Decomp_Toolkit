"""Hard Windows job budget for a diagnostic process and its children. Fail closed."""
import ctypes as C
from ctypes import wintypes as W
import os
import threading

class BasicLimits(C.Structure):
    _fields_ = [("process_time", C.c_int64), ("job_time", C.c_int64), ("flags", W.DWORD),
                ("minimum_working_set", C.c_size_t), ("maximum_working_set", C.c_size_t),
                ("active_processes", W.DWORD), ("affinity", C.c_size_t), ("priority", W.DWORD), ("scheduling", W.DWORD)]

class IoCounters(C.Structure):
    _fields_ = [(name, C.c_uint64) for name in ("read_ops", "write_ops", "other_ops", "read_bytes", "write_bytes", "other_bytes")]

class ExtendedLimits(C.Structure):
    _fields_ = [("basic", BasicLimits), ("io", IoCounters), ("process_memory", C.c_size_t), ("job_memory", C.c_size_t),
                ("peak_process_memory", C.c_size_t), ("peak_job_memory", C.c_size_t)]

class ProcessBudget:
    def __init__(self, process_mb=192, job_mb=384, wall_seconds=150):
        if os.name != "nt" or C.sizeof(C.c_void_p) != 8:
            raise RuntimeError("Budget requires 64-bit Windows; refusing an unbounded run")
        if not (16 <= process_mb <= 192 and process_mb <= job_mb <= 384 and 0 < wall_seconds <= 150):
            raise ValueError("Budget exceeds the diagnostic hard ceiling")
        assert C.sizeof(ExtendedLimits) == 144
        k = C.WinDLL("kernel32", use_last_error=True)
        k.CreateJobObjectW.argtypes = [W.LPVOID, W.LPCWSTR]; k.CreateJobObjectW.restype = W.HANDLE
        k.SetInformationJobObject.argtypes = [W.HANDLE, C.c_int, W.LPVOID, W.DWORD]; k.SetInformationJobObject.restype = W.BOOL
        k.QueryInformationJobObject.argtypes = [W.HANDLE, C.c_int, W.LPVOID, W.DWORD, W.LPVOID]
        k.QueryInformationJobObject.restype = W.BOOL
        k.GetCurrentProcess.argtypes = []; k.GetCurrentProcess.restype = W.HANDLE
        k.AssignProcessToJobObject.argtypes = [W.HANDLE, W.HANDLE]; k.AssignProcessToJobObject.restype = W.BOOL
        k.TerminateJobObject.argtypes = [W.HANDLE, W.UINT]; k.TerminateJobObject.restype = W.BOOL
        k.CloseHandle.argtypes = [W.HANDLE]; k.CloseHandle.restype = W.BOOL
        handle = k.CreateJobObjectW(None, None)
        if not handle: raise C.WinError(C.get_last_error())
        info = ExtendedLimits(); info.basic.flags = 0x100 | 0x200 | 0x2000
        info.process_memory = process_mb * 1024 * 1024; info.job_memory = job_mb * 1024 * 1024
        try:
            if not k.SetInformationJobObject(handle, 9, C.byref(info), C.sizeof(info)):
                raise C.WinError(C.get_last_error())
            if not k.AssignProcessToJobObject(handle, k.GetCurrentProcess()):
                raise C.WinError(C.get_last_error())
        except BaseException:
            k.CloseHandle(handle)
            raise
        # Retain this handle until process exit. Closing it kills this process and every remaining child.
        self.k, self.handle, self.process_mb, self.job_mb = k, handle, process_mb, job_mb
        self.wall_seconds = wall_seconds
        self.timer = threading.Timer(wall_seconds, self._terminate)
        self.timer.daemon = True; self.timer.start()

    def _terminate(self):
        self.k.TerminateJobObject(self.handle, 124)

    def receipt(self):
        info = ExtendedLimits()
        if not self.k.QueryInformationJobObject(self.handle, 9, C.byref(info), C.sizeof(info), None):
            raise C.WinError(C.get_last_error())
        return dict(process_limit_mb=self.process_mb, job_limit_mb=self.job_mb, wall_seconds=self.wall_seconds,
                    peak_process_commit_bytes=info.peak_process_memory, peak_job_commit_bytes=info.peak_job_memory,
                    kill_remaining_children_on_exit=True, enforcement="Windows Job Object")

    def finish(self):
        self.timer.cancel()
