"""Small visible Windows controller for the existing loopback editor.

No tray, service, startup task, credential store or second scheduler is added.
Only fixed diagnostic text is shown; server exception strings are never rendered.
"""
from __future__ import annotations

import ctypes
from ctypes import wintypes
import os
import threading
import webbrowser


ERRORS = {
    'MV-DESKTOP-START': 'Memento could not start. Check access to the app and local data, then try again.',
    'MV-DESKTOP-DEPENDENCIES': 'The local app runtime is incomplete. Keep your saved data and repair the app installation.',
    'MV-DESKTOP-PORT': 'Port 8768 or the selected local port is occupied. Close the other app using it, then open Memento again. No different port was selected.',
    'MV-DESKTOP-LOCK': 'Memento may already be open for these saved notes, or the local app lock is unavailable. Check its existing window before trying again.',
    'MV-DESKTOP-STATE': 'Memento could not open or validate the saved local data. Existing data and pending upgrade copies are retained. Do not reset or delete them; request a data review before another attempt.',
    'MV-DESKTOP-UPGRADE': 'Memento could not safely complete the local data upgrade. Original data and any pending copy are retained. Review the upgrade state before another attempt; nothing was automatically reset or cleaned up.',
    'MV-DESKTOP-WINDOW': 'The Memento control window could not open. No hidden app will be left running.',
    'MV-DESKTOP-SERVER': 'The local editor stopped unexpectedly. Saved outcomes remain unchanged; an uncertain attempt must not be retried automatically.',
}


def error_text(code):
    code = code if code in ERRORS else 'MV-DESKTOP-START'
    return ERRORS[code] + '\n\nDiagnostic: ' + code


def show_error(code):
    """Display only a known diagnostic, including when pythonw has no stderr."""
    if os.name != 'nt':
        return
    user32 = ctypes.WinDLL('user32', use_last_error=True)
    user32.MessageBoxW.argtypes = [wintypes.HWND, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.UINT]
    user32.MessageBoxW.restype = ctypes.c_int
    user32.MessageBoxW(None, error_text(code), 'Memento Vivere', 0x10 | 0x10000)


class ServerWorker:
    """Keep one existing Uvicorn server alive until its normal lifecycle drains."""
    def __init__(self, server, listener):
        self.server = server
        self.listener = listener
        self.finished = threading.Event()
        self.failed = False
        self.thread = threading.Thread(target=self._run, name='Memento local editor')

    def _run(self):
        try:
            self.server.run(sockets=[self.listener])
            self.failed = not self.server.started
        except BaseException:
            # Never put exception bodies, user content or local paths in UI/logs.
            self.failed = True
        finally:
            self.finished.set()

    def start(self):
        self.thread.start()

    def join(self):
        if self.thread.ident is not None:
            self.thread.join()


class Controller:
    """Platform-independent controls; Windows messages only call these methods."""
    def __init__(self, server, worker, address, *, auto_open=True, browser=None):
        self.server = server
        self.worker = worker
        self.address = address
        self.auto_open = auto_open
        self.browser = browser or webbrowser.open
        self.stopping = False
        self.open_attempted = False
        self.browser_failed = False

    def stop(self):
        self.stopping = True
        self.server.should_exit = True

    def open_editor(self):
        if not self.server.started or self.stopping or self.worker.finished.is_set():
            return False
        self.open_attempted = True
        try:
            self.browser_failed = not bool(self.browser(self.address, new=2))
        except Exception:
            self.browser_failed = True
        return not self.browser_failed

    def poll(self):
        """Return a finite status; a finished worker is not delivery evidence."""
        if self.worker.finished.is_set():
            return 'FAILED' if self.worker.failed or not self.stopping else 'STOPPED'
        if self.stopping:
            return 'STOPPING'
        if self.server.started:
            if self.auto_open and not self.open_attempted:
                self.open_editor()
            return 'BROWSER_FAILED' if self.browser_failed else 'RUNNING'
        return 'STARTING'

    def text(self, status):
        return {
            'STARTING': 'Starting the local editor. Reminder permission is unchanged.',
            'RUNNING': 'Memento is running. Open the editor to review notes, timing and local delivery status.\r\n' + self.address,
            'BROWSER_FAILED': 'The browser did not open. Use Open editor again, or type this address in your browser:\r\n' + self.address,
            'STOPPING': 'Stopping Memento. Waiting for submitted local work to finish. Do not resubmit a pending reminder.',
            'STOPPED': 'Memento stopped.',
            'FAILED': error_text('MV-DESKTOP-SERVER'),
        }[status]


class NativeWindow:
    """Native Win32 controls, using only the already bundled ctypes runtime."""
    OPEN = 101
    STOP = 102

    def __init__(self, control):
        if os.name != 'nt':
            raise OSError('WINDOWS_REQUIRED')
        self.control = control
        self.user = ctypes.WinDLL('user32', use_last_error=True)
        self.kernel = ctypes.WinDLL('kernel32', use_last_error=True)
        self.gdi = ctypes.WinDLL('gdi32', use_last_error=True)
        self.hwnd = None
        self.label = None
        self.open_button = None
        self.stop_button = None
        self.last_status = None
        self.exit_code = 0
        self._bind()

    def _bind(self):
        pointer = ctypes.c_ssize_t
        self.WNDPROC = ctypes.WINFUNCTYPE(pointer, wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM)
        class WNDCLASS(ctypes.Structure):
            _fields_ = [('style', wintypes.UINT), ('lpfnWndProc', self.WNDPROC),
                ('cbClsExtra', ctypes.c_int), ('cbWndExtra', ctypes.c_int),
                ('hInstance', wintypes.HINSTANCE), ('hIcon', wintypes.HICON),
                ('hCursor', wintypes.HANDLE), ('hbrBackground', wintypes.HBRUSH),
                ('lpszMenuName', wintypes.LPCWSTR), ('lpszClassName', wintypes.LPCWSTR)]
        self.WNDCLASS = WNDCLASS
        signatures = {
            'RegisterClassW': ([ctypes.POINTER(WNDCLASS)], wintypes.ATOM),
            'UnregisterClassW': ([wintypes.LPCWSTR, wintypes.HINSTANCE], wintypes.BOOL),
            'CreateWindowExW': ([wintypes.DWORD, wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.DWORD,
                ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int, wintypes.HWND,
                wintypes.HMENU, wintypes.HINSTANCE, wintypes.LPVOID], wintypes.HWND),
            'DefWindowProcW': ([wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM], pointer),
            'DestroyWindow': ([wintypes.HWND], wintypes.BOOL),
            'ShowWindow': ([wintypes.HWND, ctypes.c_int], wintypes.BOOL),
            'IsWindowVisible': ([wintypes.HWND], wintypes.BOOL),
            'UpdateWindow': ([wintypes.HWND], wintypes.BOOL),
            'SetWindowTextW': ([wintypes.HWND, wintypes.LPCWSTR], wintypes.BOOL),
            'EnableWindow': ([wintypes.HWND, wintypes.BOOL], wintypes.BOOL),
            'SetTimer': ([wintypes.HWND, ctypes.c_size_t, wintypes.UINT, wintypes.LPVOID], ctypes.c_size_t),
            'KillTimer': ([wintypes.HWND, ctypes.c_size_t], wintypes.BOOL),
            'GetMessageW': ([ctypes.POINTER(wintypes.MSG), wintypes.HWND, wintypes.UINT, wintypes.UINT], wintypes.BOOL),
            'IsDialogMessageW': ([wintypes.HWND, ctypes.POINTER(wintypes.MSG)], wintypes.BOOL),
            'TranslateMessage': ([ctypes.POINTER(wintypes.MSG)], wintypes.BOOL),
            'DispatchMessageW': ([ctypes.POINTER(wintypes.MSG)], pointer),
            'SendMessageW': ([wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM], pointer),
            'PostQuitMessage': ([ctypes.c_int], None),
        }
        for name, (arguments, result) in signatures.items():
            function = getattr(self.user, name)
            function.argtypes, function.restype = arguments, result
        self.kernel.GetModuleHandleW.argtypes = [wintypes.LPCWSTR]
        self.kernel.GetModuleHandleW.restype = wintypes.HMODULE
        self.gdi.GetStockObject.argtypes = [ctypes.c_int]
        self.gdi.GetStockObject.restype = wintypes.HANDLE

    def _tick(self):
        status = self.control.poll()
        if status != self.last_status:
            self.user.SetWindowTextW(self.label, self.control.text(status))
            available = status in ('RUNNING', 'BROWSER_FAILED')
            self.user.EnableWindow(self.open_button, available)
            self.user.EnableWindow(self.stop_button, status not in ('STOPPING', 'STOPPED', 'FAILED'))
            self.last_status = status
        if status in ('STOPPED', 'FAILED'):
            if status == 'FAILED':
                self.exit_code = 1
                show_error('MV-DESKTOP-SERVER')
            self.user.DestroyWindow(self.hwnd)

    def _message(self, hwnd, message, wparam, lparam):
        if message == 0x0010:  # WM_CLOSE: keep visible until normal shutdown drains.
            self.control.stop()
            self._tick()
            return 0
        if message == 0x0111:  # WM_COMMAND
            if wparam & 0xffff == self.OPEN:
                self.control.open_editor()
                self._tick()
                return 0
            if wparam & 0xffff == self.STOP:
                self.control.stop()
                self._tick()
                return 0
        if message == 0x0113:  # WM_TIMER
            self._tick()
            return 0
        if message == 0x0002:  # WM_DESTROY
            self.user.PostQuitMessage(0)
            return 0
        return self.user.DefWindowProcW(hwnd, message, wparam, lparam)

    def _show_and_start(self):
        # The first ShowWindow can honor STARTUPINFO's SW_HIDE instead of its
        # explicit flag (for example a shortcut launched with WindowStyle Hidden).
        # A subsequent call honors SW_SHOW. Never start a hidden server worker.
        self.user.ShowWindow(self.hwnd, 5)
        visible = self.user.IsWindowVisible(self.hwnd)
        if not visible:
            self.user.ShowWindow(self.hwnd, 5)
            visible = self.user.IsWindowVisible(self.hwnd)
        if not visible:
            raise OSError('WINDOW_VISIBILITY_REQUIRED')
        self.user.UpdateWindow(self.hwnd)
        if not self.user.SetTimer(self.hwnd, 1, 100, None):
            raise OSError('WINDOW_TIMER_FAILED')
        self.control.worker.start()

    def run(self):
        instance = self.kernel.GetModuleHandleW(None)
        name = 'MementoVivereLocalControl-' + str(os.getpid())
        self.callback = self.WNDPROC(self._message)  # Keep callback alive.
        definition = self.WNDCLASS()
        definition.lpfnWndProc = self.callback
        definition.hInstance = instance
        definition.hbrBackground = 6  # COLOR_WINDOW + 1
        definition.lpszClassName = name
        if not self.user.RegisterClassW(ctypes.byref(definition)):
            raise OSError('WINDOW_REGISTRATION_FAILED')
        try:
            # Ordinary visible taskbar window; Tab/Enter work through the native
            # dialog-message handler. Closing it stops, never hides, the app.
            self.hwnd = self.user.CreateWindowExW(0x00010000, name, 'Memento Vivere',
                0x00CA0000, 0x80000000, 0x80000000, 620, 260, None, None, instance, None)
            if not self.hwnd:
                raise OSError('WINDOW_CREATION_FAILED')
            self.label = self.user.CreateWindowExW(0, 'STATIC', self.control.text('STARTING'),
                0x50000000, 20, 20, 565, 95, self.hwnd, None, instance, None)
            self.open_button = self.user.CreateWindowExW(0, 'BUTTON', '&Open editor',
                0x50010001, 20, 135, 180, 38, self.hwnd, self.OPEN, instance, None)
            self.stop_button = self.user.CreateWindowExW(0, 'BUTTON', '&Stop Memento',
                0x50010000, 220, 135, 180, 38, self.hwnd, self.STOP, instance, None)
            if not all((self.label, self.open_button, self.stop_button)):
                raise OSError('CONTROL_CREATION_FAILED')
            font = self.gdi.GetStockObject(17)  # DEFAULT_GUI_FONT, system owned.
            for handle in (self.label, self.open_button, self.stop_button):
                self.user.SendMessageW(handle, 0x0030, font, 1)  # WM_SETFONT
            self.user.EnableWindow(self.open_button, False)
            self._show_and_start()
            message = wintypes.MSG()
            while True:
                result = self.user.GetMessageW(ctypes.byref(message), None, 0, 0)
                if result == -1:
                    raise OSError('WINDOW_MESSAGES_FAILED')
                if result == 0:
                    break
                if not self.user.IsDialogMessageW(self.hwnd, ctypes.byref(message)):
                    self.user.TranslateMessage(ctypes.byref(message))
                    self.user.DispatchMessageW(ctypes.byref(message))
            return self.exit_code
        finally:
            self.control.stop()
            self.control.worker.join()
            if self.hwnd:
                self.user.KillTimer(self.hwnd, 1)
                self.user.DestroyWindow(self.hwnd)
            self.user.UnregisterClassW(name, instance)


def run(server, listener, address, *, no_browser=False):
    worker = ServerWorker(server, listener)
    control = Controller(server, worker, address, auto_open=not no_browser)
    return NativeWindow(control).run()
