"""Native Windows system tray icon and single-instance guard using ctypes (zero external deps)."""

from __future__ import annotations

import ctypes
from ctypes import wintypes
import math
import os
import sys
import threading
from typing import Callable

IS_WINDOWS = sys.platform == "win32"

if IS_WINDOWS:
    user32 = ctypes.windll.user32
    kernel32 = ctypes.windll.kernel32
    shell32 = ctypes.windll.shell32
    gdi32 = ctypes.windll.gdi32

    LRESULT = ctypes.c_ssize_t
    WPARAM = ctypes.c_size_t
    LPARAM = ctypes.c_ssize_t
    HCURSOR = getattr(wintypes, "HCURSOR", wintypes.HANDLE)
    HICON = getattr(wintypes, "HICON", wintypes.HANDLE)
    HBRUSH = getattr(wintypes, "HBRUSH", wintypes.HANDLE)
    HMENU = getattr(wintypes, "HMENU", wintypes.HANDLE)
    HBITMAP = getattr(wintypes, "HBITMAP", wintypes.HANDLE)

    WNDPROC = ctypes.WINFUNCTYPE(LRESULT, wintypes.HWND, wintypes.UINT, WPARAM, LPARAM)

    ERROR_ALREADY_EXISTS = 183
    WAIT_OBJECT_0 = 0x00000000

    WM_DESTROY = 0x0002
    WM_CLOSE = 0x0010
    WM_COMMAND = 0x0111
    WM_LBUTTONUP = 0x0202
    WM_LBUTTONDBLCLK = 0x0203
    WM_RBUTTONUP = 0x0205
    WM_CONTEXTMENU = 0x007B
    WM_USER = 0x0400
    WM_TRAYICON = WM_USER + 20
    WM_APP_UPDATE = WM_USER + 21
    WM_APP_BALLOON = WM_USER + 22

    NIM_ADD = 0x00000000
    NIM_MODIFY = 0x00000001
    NIM_DELETE = 0x00000002

    NIF_MESSAGE = 0x00000001
    NIF_ICON = 0x00000002
    NIF_TIP = 0x00000004
    NIF_INFO = 0x00000010
    NIIF_INFO = 0x00000001

    MF_STRING = 0x00000000
    MF_GRAYED = 0x00000001
    MF_DISABLED = 0x00000002
    MF_SEPARATOR = 0x00000800
    TPM_RIGHTBUTTON = 0x0002
    TPM_BOTTOMALIGN = 0x0020
    TPM_LEFTALIGN = 0x0000
    TPM_RETURNCMD = 0x0100

    BI_RGB = 0
    DIB_RGB_COLORS = 0

    class WNDCLASSW(ctypes.Structure):
        _fields_ = [
            ("style", wintypes.UINT),
            ("lpfnWndProc", WNDPROC),
            ("cbClsExtra", ctypes.c_int),
            ("cbWndExtra", ctypes.c_int),
            ("hInstance", wintypes.HINSTANCE),
            ("hIcon", HICON),
            ("hCursor", HCURSOR),
            ("hbrBackground", HBRUSH),
            ("lpszMenuName", wintypes.LPCWSTR),
            ("lpszClassName", wintypes.LPCWSTR),
        ]

    class POINT(ctypes.Structure):
        _fields_ = [("x", wintypes.LONG), ("y", wintypes.LONG)]

    class MSG(ctypes.Structure):
        _fields_ = [
            ("hwnd", wintypes.HWND),
            ("message", wintypes.UINT),
            ("wParam", WPARAM),
            ("lParam", LPARAM),
            ("time", wintypes.DWORD),
            ("pt", POINT),
            ("lPrivate", wintypes.DWORD),
        ]

    class GUID(ctypes.Structure):
        _fields_ = [
            ("Data1", wintypes.DWORD),
            ("Data2", wintypes.WORD),
            ("Data3", wintypes.WORD),
            ("Data4", ctypes.c_ubyte * 8),
        ]

    class NOTIFYICONDATAW(ctypes.Structure):
        _fields_ = [
            ("cbSize", wintypes.DWORD),
            ("hWnd", wintypes.HWND),
            ("uID", wintypes.UINT),
            ("uFlags", wintypes.UINT),
            ("uCallbackMessage", wintypes.UINT),
            ("hIcon", HICON),
            ("szTip", wintypes.WCHAR * 128),
            ("dwState", wintypes.DWORD),
            ("dwStateMask", wintypes.DWORD),
            ("szInfo", wintypes.WCHAR * 256),
            ("uTimeoutOrVersion", wintypes.UINT),
            ("szInfoTitle", wintypes.WCHAR * 64),
            ("dwInfoFlags", wintypes.DWORD),
            ("guidItem", GUID),
            ("hBalloonIcon", HICON),
        ]

    class BITMAPINFOHEADER(ctypes.Structure):
        _fields_ = [
            ("biSize", wintypes.DWORD),
            ("biWidth", wintypes.LONG),
            ("biHeight", wintypes.LONG),
            ("biPlanes", wintypes.WORD),
            ("biBitCount", wintypes.WORD),
            ("biCompression", wintypes.DWORD),
            ("biSizeImage", wintypes.DWORD),
            ("biXPelsPerMeter", wintypes.LONG),
            ("biYPelsPerMeter", wintypes.LONG),
            ("biClrUsed", wintypes.DWORD),
            ("biClrImportant", wintypes.DWORD),
        ]

    class ICONINFO(ctypes.Structure):
        _fields_ = [
            ("fIcon", wintypes.BOOL),
            ("xHotspot", wintypes.DWORD),
            ("yHotspot", wintypes.DWORD),
            ("hbmMask", HBITMAP),
            ("hbmColor", HBITMAP),
        ]

    # Configure signatures for 64-bit pointer safety
    user32.DefWindowProcW.argtypes = [wintypes.HWND, wintypes.UINT, WPARAM, LPARAM]
    user32.DefWindowProcW.restype = LRESULT
    user32.RegisterClassW.argtypes = [ctypes.POINTER(WNDCLASSW)]
    user32.RegisterClassW.restype = wintypes.ATOM
    user32.UnregisterClassW.argtypes = [wintypes.LPCWSTR, wintypes.HINSTANCE]
    user32.UnregisterClassW.restype = wintypes.BOOL
    user32.CreateWindowExW.argtypes = [
        wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD,
        ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
        wintypes.HWND, HMENU, wintypes.HINSTANCE, wintypes.LPVOID,
    ]
    user32.CreateWindowExW.restype = wintypes.HWND
    user32.DestroyWindow.argtypes = [wintypes.HWND]
    user32.DestroyWindow.restype = wintypes.BOOL
    user32.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, WPARAM, LPARAM]
    user32.PostMessageW.restype = wintypes.BOOL
    user32.GetMessageW.argtypes = [ctypes.POINTER(MSG), wintypes.HWND, wintypes.UINT, wintypes.UINT]
    user32.GetMessageW.restype = wintypes.BOOL
    user32.TranslateMessage.argtypes = [ctypes.POINTER(MSG)]
    user32.DispatchMessageW.argtypes = [ctypes.POINTER(MSG)]
    user32.PostQuitMessage.argtypes = [ctypes.c_int]
    user32.CreatePopupMenu.restype = HMENU
    user32.DestroyMenu.argtypes = [HMENU]
    user32.AppendMenuW.argtypes = [HMENU, wintypes.UINT, ctypes.c_size_t, wintypes.LPCWSTR]
    user32.SetMenuDefaultItem.argtypes = [HMENU, wintypes.UINT, wintypes.UINT]
    user32.SetForegroundWindow.argtypes = [wintypes.HWND]
    user32.GetCursorPos.argtypes = [ctypes.POINTER(POINT)]
    user32.TrackPopupMenu.argtypes = [
        HMENU, wintypes.UINT, ctypes.c_int, ctypes.c_int,
        ctypes.c_int, wintypes.HWND, wintypes.LPVOID,
    ]
    user32.TrackPopupMenu.restype = wintypes.BOOL
    user32.CreateIconIndirect.argtypes = [ctypes.POINTER(ICONINFO)]
    user32.CreateIconIndirect.restype = HICON
    user32.DestroyIcon.argtypes = [HICON]
    user32.DestroyIcon.restype = wintypes.BOOL
    shell32.Shell_NotifyIconW.argtypes = [wintypes.DWORD, ctypes.POINTER(NOTIFYICONDATAW)]
    shell32.Shell_NotifyIconW.restype = wintypes.BOOL
    gdi32.CreateDIBSection.argtypes = [
        wintypes.HDC, ctypes.POINTER(BITMAPINFOHEADER), wintypes.UINT,
        ctypes.POINTER(ctypes.c_void_p), wintypes.HANDLE, wintypes.DWORD,
    ]
    gdi32.CreateDIBSection.restype = HBITMAP
    gdi32.CreateBitmap.argtypes = [ctypes.c_int, ctypes.c_int, wintypes.UINT, wintypes.UINT, ctypes.c_void_p]
    gdi32.CreateBitmap.restype = HBITMAP
    gdi32.DeleteObject.argtypes = [wintypes.HGDIOBJ]
    kernel32.GetModuleHandleW.argtypes = [wintypes.LPCWSTR]
    kernel32.GetModuleHandleW.restype = wintypes.HMODULE
    kernel32.CreateMutexW.argtypes = [wintypes.LPVOID, wintypes.BOOL, wintypes.LPCWSTR]
    kernel32.CreateMutexW.restype = wintypes.HANDLE
    kernel32.CreateEventW.argtypes = [wintypes.LPVOID, wintypes.BOOL, wintypes.BOOL, wintypes.LPCWSTR]
    kernel32.CreateEventW.restype = wintypes.HANDLE
    kernel32.OpenEventW.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.LPCWSTR]
    kernel32.OpenEventW.restype = wintypes.HANDLE
    kernel32.SetEvent.argtypes = [wintypes.HANDLE]
    kernel32.SetEvent.restype = wintypes.BOOL
    kernel32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    kernel32.WaitForSingleObject.restype = wintypes.DWORD
    kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
    kernel32.CloseHandle.restype = wintypes.BOOL
    kernel32.GetLastError.restype = wintypes.DWORD


STATE_ICON_RGB: dict[str, tuple[int, int, int]] = {
    "connected": (22, 163, 74),       # #16A34A green
    "connecting": (217, 119, 6),      # #D97706 amber
    "authenticating": (217, 119, 6),  # #D97706 amber
    "failed": (220, 38, 38),          # #DC2626 red
    "disconnected": (100, 116, 139),  # #64748B slate
}


def build_status_icon_bgra(rgb: tuple[int, int, int], size: int = 32) -> bytes:
    """Render a crisp anti-aliased circular status badge icon as top-down 32-bit BGRA bytes."""
    r, g, b = rgb
    cx = (size - 1) / 2.0
    cy = (size - 1) / 2.0
    outer_r = size * 0.45
    ring_r = size * 0.36
    buf = bytearray(size * size * 4)
    idx = 0
    for y in range(size):
        dy = y - cy
        for x in range(size):
            dx = x - cx
            dist = math.hypot(dx, dy)
            if dist <= ring_r:
                # Inner colored circle
                pr, pg, pb, pa = r, g, b, 255
            elif dist <= outer_r:
                # Crisp white outer ring with soft outer edge
                edge = min(1.0, max(0.0, outer_r - dist + 0.5))
                pa = int(round(edge * 255))
                if dist < ring_r + 1.0:
                    t = dist - ring_r
                    pr = int(round(r * (1 - t) + 255 * t))
                    pg = int(round(g * (1 - t) + 255 * t))
                    pb = int(round(b * (1 - t) + 255 * t))
                else:
                    pr, pg, pb = 255, 255, 255
            elif dist < outer_r + 1.0:
                t = max(0.0, 1.0 - (dist - outer_r))
                pr, pg, pb, pa = 255, 255, 255, int(round(t * 255))
            else:
                pr = pg = pb = pa = 0
            # Premultiplied BGRA for Win32 DIB icon
            buf[idx] = (pb * pa) // 255
            buf[idx + 1] = (pg * pa) // 255
            buf[idx + 2] = (pr * pa) // 255
            buf[idx + 3] = pa
            idx += 4
    return bytes(buf)


def _create_win32_status_icon(rgb: tuple[int, int, int], size: int = 32) -> int:
    """Create a Win32 HICON from an in-memory BGRA circular badge."""
    bgra = build_status_icon_bgra(rgb, size=size)
    bmi = BITMAPINFOHEADER()
    bmi.biSize = ctypes.sizeof(BITMAPINFOHEADER)
    bmi.biWidth = size
    bmi.biHeight = -size  # top-down DIB
    bmi.biPlanes = 1
    bmi.biBitCount = 32
    bmi.biCompression = BI_RGB
    bits = ctypes.c_void_p()
    hbm_color = gdi32.CreateDIBSection(None, ctypes.byref(bmi), DIB_RGB_COLORS, ctypes.byref(bits), None, 0)
    if not hbm_color:
        return 0
    ctypes.memmove(bits, bgra, len(bgra))
    hbm_mask = gdi32.CreateBitmap(size, size, 1, 1, None)
    info = ICONINFO()
    info.fIcon = True
    info.xHotspot = 0
    info.yHotspot = 0
    info.hbmMask = hbm_mask
    info.hbmColor = hbm_color
    hicon = user32.CreateIconIndirect(ctypes.byref(info))
    gdi32.DeleteObject(hbm_color)
    if hbm_mask:
        gdi32.DeleteObject(hbm_mask)
    return int(hicon or 0)


class SingleInstanceGuard:
    """Windows named-mutex single-instance guard with wakeup event for existing GUI."""

    def __init__(
        self,
        mutex_name: str = "Local\\ProxyPilot_SingleInstance_Mutex",
        event_name: str = "Local\\ProxyPilot_Wakeup_Event",
    ) -> None:
        self.mutex_name = mutex_name
        self.event_name = event_name
        self._mutex = None
        self._event = None
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def acquire(self) -> bool:
        """Acquire primary-instance lock. If already running, signal existing instance and return False."""
        if not IS_WINDOWS:
            return True
        mutex = kernel32.CreateMutexW(None, False, self.mutex_name)
        last_err = kernel32.GetLastError()
        if not mutex:
            return True
        if last_err == ERROR_ALREADY_EXISTS:
            kernel32.CloseHandle(mutex)
            self._signal_existing()
            return False
        self._mutex = mutex
        self._event = kernel32.CreateEventW(None, False, False, self.event_name)
        return True

    def _signal_existing(self) -> None:
        if not IS_WINDOWS:
            return
        event_modify_state = 0x0002
        handle = kernel32.OpenEventW(event_modify_state, False, self.event_name)
        if handle:
            try:
                kernel32.SetEvent(handle)
            finally:
                kernel32.CloseHandle(handle)

    def start_listener(self, on_wakeup: Callable[[], None]) -> None:
        if not IS_WINDOWS or not self._event:
            return
        self._stop.clear()

        def _loop() -> None:
            while not self._stop.is_set():
                rc = kernel32.WaitForSingleObject(self._event, 400)
                if rc == WAIT_OBJECT_0 and not self._stop.is_set():
                    try:
                        on_wakeup()
                    except Exception:
                        pass

        self._thread = threading.Thread(target=_loop, name="ProxyPilot-Wakeup", daemon=True)
        self._thread.start()

    def release(self) -> None:
        self._stop.set()
        if self._event and IS_WINDOWS:
            try:
                kernel32.SetEvent(self._event)
            except Exception:
                pass
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=1.0)
        self._thread = None
        if self._event and IS_WINDOWS:
            kernel32.CloseHandle(self._event)
            self._event = None
        if self._mutex and IS_WINDOWS:
            kernel32.CloseHandle(self._mutex)
            self._mutex = None


class SystemTrayController:
    """Background Win32 system tray controller running its own message loop thread."""

    def __init__(
        self,
        *,
        on_show: Callable[[], None],
        get_menu_items: Callable[[], list[dict]],
        initial_state: str = "disconnected",
        initial_tooltip: str = "ProxyPilot",
    ) -> None:
        self._on_show = on_show
        self._get_menu_items = get_menu_items
        self._state = initial_state
        self._tooltip = initial_tooltip[:127]
        self._balloon_title = ""
        self._balloon_msg = ""
        self._lock = threading.Lock()
        self._hwnd = 0
        self._registered = False
        self._icons: dict[str, int] = {}
        self._class_name = f"ProxyPilotTrayWnd_{os.getpid()}_{id(self)}"
        self._wndproc = None
        self._ready = threading.Event()
        self._thread: threading.Thread | None = None
        self._started = False

    @property
    def is_registered(self) -> bool:
        return bool(self._hwnd and self._registered)

    def start(self) -> bool:
        if not IS_WINDOWS or self._started:
            return False
        self._started = True
        self._ready.clear()
        self._thread = threading.Thread(target=self._run_loop, name="ProxyPilot-Tray", daemon=True)
        self._thread.start()
        self._ready.wait(timeout=3.0)
        return bool(self._hwnd)

    def update_status(self, state_code: str, tooltip: str) -> None:
        if not IS_WINDOWS:
            return
        with self._lock:
            self._state = state_code
            self._tooltip = (tooltip or "ProxyPilot")[:127]
            hwnd = self._hwnd
        if hwnd:
            user32.PostMessageW(hwnd, WM_APP_UPDATE, 0, 0)

    def show_balloon(self, title: str, message: str) -> None:
        if not IS_WINDOWS:
            return
        with self._lock:
            self._balloon_title = (title or "ProxyPilot")[:63]
            self._balloon_msg = (message or "")[:255]
            hwnd = self._hwnd
        if hwnd:
            user32.PostMessageW(hwnd, WM_APP_BALLOON, 0, 0)

    def stop(self) -> None:
        if not IS_WINDOWS or not self._started:
            return
        self._started = False
        with self._lock:
            hwnd = self._hwnd
        if hwnd:
            user32.PostMessageW(hwnd, WM_CLOSE, 0, 0)
        if self._thread is not None and self._thread.is_alive():
            self._thread.join(timeout=2.0)
        self._thread = None

    def _get_icon(self, state_code: str) -> int:
        key = state_code if state_code in STATE_ICON_RGB else "disconnected"
        if key not in self._icons:
            self._icons[key] = _create_win32_status_icon(STATE_ICON_RGB[key])
        return self._icons[key]

    def _make_nid(self, hwnd: int) -> NOTIFYICONDATAW:
        nid = NOTIFYICONDATAW()
        nid.cbSize = ctypes.sizeof(NOTIFYICONDATAW)
        nid.hWnd = hwnd
        nid.uID = 1
        return nid

    def _add_or_modify_icon(self, hwnd: int, action: int) -> bool:
        with self._lock:
            state = self._state
            tip = self._tooltip
        nid = self._make_nid(hwnd)
        nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP
        nid.uCallbackMessage = WM_TRAYICON
        nid.hIcon = self._get_icon(state)
        nid.szTip = tip
        return bool(shell32.Shell_NotifyIconW(action, ctypes.byref(nid)))

    def _send_balloon(self, hwnd: int) -> None:
        with self._lock:
            title = self._balloon_title
            msg = self._balloon_msg
        if not msg:
            return
        nid = self._make_nid(hwnd)
        nid.uFlags = NIF_INFO
        nid.szInfoTitle = title
        nid.szInfo = msg
        nid.dwInfoFlags = NIIF_INFO
        shell32.Shell_NotifyIconW(NIM_MODIFY, ctypes.byref(nid))

    def _show_popup_menu(self, hwnd: int) -> None:
        try:
            items = self._get_menu_items() or []
        except Exception:
            items = []
        if not items:
            return
        menu = user32.CreatePopupMenu()
        if not menu:
            return
        callbacks: dict[int, Callable[[], None]] = {}
        try:
            cmd_id = 1000
            for item in items:
                if item.get("separator"):
                    user32.AppendMenuW(menu, MF_SEPARATOR, 0, None)
                    continue
                cmd_id += 1
                flags = MF_STRING
                if not item.get("enabled", True):
                    flags |= MF_GRAYED | MF_DISABLED
                label = str(item.get("label", ""))
                user32.AppendMenuW(menu, flags, cmd_id, label)
                if item.get("default"):
                    user32.SetMenuDefaultItem(menu, cmd_id, 0)
                cb = item.get("callback")
                if callable(cb):
                    callbacks[cmd_id] = cb
            pt = POINT()
            user32.GetCursorPos(ctypes.byref(pt))
            user32.SetForegroundWindow(hwnd)
            chosen = user32.TrackPopupMenu(
                menu,
                TPM_LEFTALIGN | TPM_BOTTOMALIGN | TPM_RIGHTBUTTON | TPM_RETURNCMD,
                pt.x,
                pt.y,
                0,
                hwnd,
                None,
            )
            user32.PostMessageW(hwnd, 0, 0, 0)
            if chosen and chosen in callbacks:
                try:
                    callbacks[chosen]()
                except Exception:
                    pass
        finally:
            user32.DestroyMenu(menu)

    def _run_loop(self) -> None:
        hinst = kernel32.GetModuleHandleW(None)
        user32.RegisterWindowMessageW.argtypes = [wintypes.LPCWSTR]
        user32.RegisterWindowMessageW.restype = wintypes.UINT
        wm_taskbar_created = int(user32.RegisterWindowMessageW("TaskbarCreated") or 0)

        def _wnd_proc(hwnd: int, msg: int, wparam: int, lparam: int) -> int:
            if wm_taskbar_created and msg == wm_taskbar_created:
                self._registered = self._add_or_modify_icon(hwnd, NIM_ADD)
                return 0
            if msg == WM_TRAYICON:
                event = lparam & 0xFFFF
                if event in (WM_LBUTTONUP, WM_LBUTTONDBLCLK):
                    try:
                        self._on_show()
                    except Exception:
                        pass
                    return 0
                if event in (WM_RBUTTONUP, WM_CONTEXTMENU):
                    self._show_popup_menu(hwnd)
                    return 0
            elif msg == WM_APP_UPDATE:
                self._add_or_modify_icon(hwnd, NIM_MODIFY)
                return 0
            elif msg == WM_APP_BALLOON:
                self._send_balloon(hwnd)
                return 0
            elif msg == WM_CLOSE:
                nid = self._make_nid(hwnd)
                shell32.Shell_NotifyIconW(NIM_DELETE, ctypes.byref(nid))
                user32.DestroyWindow(hwnd)
                return 0
            elif msg == WM_DESTROY:
                user32.PostQuitMessage(0)
                return 0
            return int(user32.DefWindowProcW(hwnd, msg, wparam, lparam))

        self._wndproc = WNDPROC(_wnd_proc)
        wc = WNDCLASSW()
        wc.lpfnWndProc = self._wndproc
        wc.hInstance = hinst
        wc.lpszClassName = self._class_name
        user32.RegisterClassW(ctypes.byref(wc))

        hwnd = user32.CreateWindowExW(
            0, self._class_name, "ProxyPilotTray", 0,
            0, 0, 0, 0, 0, 0, hinst, None,
        )
        with self._lock:
            self._hwnd = int(hwnd or 0)
        if hwnd:
            self._registered = self._add_or_modify_icon(hwnd, NIM_ADD)
        self._ready.set()

        if hwnd:
            msg_obj = MSG()
            while user32.GetMessageW(ctypes.byref(msg_obj), 0, 0, 0) > 0:
                user32.TranslateMessage(ctypes.byref(msg_obj))
                user32.DispatchMessageW(ctypes.byref(msg_obj))

        with self._lock:
            self._hwnd = 0
        for hicon in self._icons.values():
            if hicon:
                user32.DestroyIcon(hicon)
        self._icons.clear()
        try:
            user32.UnregisterClassW(self._class_name, hinst)
        except Exception:
            pass
