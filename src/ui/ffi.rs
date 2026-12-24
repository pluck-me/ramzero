//! Minimal hand-written Win32 bindings used by the GUI (`user32`, `gdi32`, `shell32`, `kernel32`).
//! Newer or undocumented entry points (`dwmapi`, `uxtheme`, per-monitor DPI) are resolved at runtime.

#![allow(non_snake_case, clippy::upper_case_acronyms)]

use super::paint::scale;
use std::ffi::c_void;
use std::mem::transmute;
use std::ptr;

pub type Handle = *mut c_void;
pub type WndProc = unsafe extern "system" fn(Handle, u32, usize, isize) -> isize;

pub const WM_DESTROY: u32 = 0x0002;
pub const WM_SIZE: u32 = 0x0005;
pub const WM_SETFOCUS: u32 = 0x0007;
pub const WM_SETTEXT: u32 = 0x000C;
pub const WM_PAINT: u32 = 0x000F;
pub const WM_CLOSE: u32 = 0x0010;
pub const WM_QUERYENDSESSION: u32 = 0x0011;
pub const WM_ENDSESSION: u32 = 0x0016;
pub const WM_ERASEBKGND: u32 = 0x0014;
pub const WM_SYSCOLORCHANGE: u32 = 0x0015;
pub const WM_SETTINGCHANGE: u32 = 0x001A;
pub const WM_GETMINMAXINFO: u32 = 0x0024;
pub const WM_DRAWITEM: u32 = 0x002B;
pub const WM_MEASUREITEM: u32 = 0x002C;
pub const WM_SETFONT: u32 = 0x0030;
pub const WM_GETOBJECT: u32 = 0x003D;
pub const WM_NOTIFY: u32 = 0x004E;
pub const WM_NCDESTROY: u32 = 0x0082;
pub const WM_NCPAINT: u32 = 0x0085;
pub const WM_NCACTIVATE: u32 = 0x0086;
pub const WM_UAHDRAWMENU: u32 = 0x0091;
pub const WM_UAHDRAWMENUITEM: u32 = 0x0092;
pub const WM_KEYDOWN: u32 = 0x0100;
pub const WM_COMMAND: u32 = 0x0111;
pub const WM_SYSCOMMAND: u32 = 0x0112;
pub const WM_TIMER: u32 = 0x0113;
pub const WM_INITMENUPOPUP: u32 = 0x0117;
pub const WM_CTLCOLORSTATIC: u32 = 0x0138;
pub const WM_MOUSEMOVE: u32 = 0x0200;
pub const WM_LBUTTONDOWN: u32 = 0x0201;
pub const WM_LBUTTONUP: u32 = 0x0202;
pub const WM_LBUTTONDBLCLK: u32 = 0x0203;
pub const WM_MBUTTONUP: u32 = 0x0208;
pub const WM_CONTEXTMENU: u32 = 0x007B;
pub const WM_CAPTURECHANGED: u32 = 0x0215;
pub const WM_EXITSIZEMOVE: u32 = 0x0232;
pub const WM_MOUSELEAVE: u32 = 0x02A3;
pub const WM_DPICHANGED: u32 = 0x02E0;
pub const WM_HOTKEY: u32 = 0x0312;
pub const WM_THEMECHANGED: u32 = 0x031A;
pub const WM_NULL: u32 = 0x0000;
pub const WM_APP: u32 = 0x8000;
pub const NIN_SELECT: u32 = 0x0400;
pub const NIN_KEYSELECT: u32 = 0x0401;

pub const WS_OVERLAPPED: u32 = 0;
pub const WS_CAPTION: u32 = 0x00C0_0000;
pub const WS_SYSMENU: u32 = 0x0008_0000;
pub const WS_MINIMIZEBOX: u32 = 0x0002_0000;
pub const WS_OVERLAPPEDWINDOW: u32 = 0x00CF_0000;
pub const WS_CLIPCHILDREN: u32 = 0x0200_0000;
pub const WS_VISIBLE: u32 = 0x1000_0000;
pub const WS_CHILD: u32 = 0x4000_0000;
pub const WS_EX_TOPMOST: u32 = 0x0000_0008;

pub const SW_HIDE: i32 = 0;
pub const SW_SHOW: i32 = 5;
pub const SW_RESTORE: i32 = 9;

pub const SWP_NOSIZE: u32 = 0x0001;
pub const SWP_NOMOVE: u32 = 0x0002;
pub const SWP_NOZORDER: u32 = 0x0004;
pub const SWP_NOACTIVATE: u32 = 0x0010;
pub const SWP_FRAMECHANGED: u32 = 0x0020;
pub const HWND_TOPMOST: Handle = -1isize as Handle;
pub const HWND_NOTOPMOST: Handle = -2isize as Handle;

pub const SC_MINIMIZE: usize = 0xF020;

pub const MF_STRING: u32 = 0x0000;
pub const MF_GRAYED: u32 = 0x0001;
pub const MF_CHECKED: u32 = 0x0008;
pub const MF_POPUP: u32 = 0x0010;
pub const MF_SEPARATOR: u32 = 0x0800;
pub const MF_BYCOMMAND: u32 = 0x0000;
pub const MF_BYPOSITION: u32 = 0x0400;

pub const TPM_RIGHTBUTTON: u32 = 0x0002;
pub const TPM_BOTTOMALIGN: u32 = 0x0020;
pub const TPM_RETURNCMD: u32 = 0x0100;

pub const MB_OK: u32 = 0x0000;
pub const MB_YESNO: u32 = 0x0004;
pub const MB_ICONERROR: u32 = 0x0010;
pub const MB_ICONQUESTION: u32 = 0x0020;
pub const MB_ICONWARNING: u32 = 0x0030;
pub const MB_ICONINFORMATION: u32 = 0x0040;
pub const MB_DEFBUTTON2: u32 = 0x0100;
pub const MB_SETFOREGROUND: u32 = 0x0001_0000;
pub const IDYES: i32 = 6;

pub const DT_LEFT: u32 = 0x0000;
pub const DT_CENTER: u32 = 0x0001;
pub const DT_RIGHT: u32 = 0x0002;
pub const DT_VCENTER: u32 = 0x0004;
pub const DT_SINGLELINE: u32 = 0x0020;
pub const DT_NOCLIP: u32 = 0x0100;
pub const DT_CALCRECT: u32 = 0x0400;
pub const DT_NOPREFIX: u32 = 0x0800;
pub const DT_END_ELLIPSIS: u32 = 0x8000;
pub const DT_HIDEPREFIX: u32 = 0x0010_0000;

pub const ODS_SELECTED: u32 = 0x0001;
pub const ODS_GRAYED: u32 = 0x0002;
pub const ODS_FOCUS: u32 = 0x0010;
pub const ODS_HOTLIGHT: u32 = 0x0040;
pub const ODS_NOACCEL: u32 = 0x0100;

pub const NIM_ADD: u32 = 0;
pub const NIM_MODIFY: u32 = 1;
pub const NIM_DELETE: u32 = 2;
pub const NIM_SETVERSION: u32 = 4;
pub const NIF_MESSAGE: u32 = 0x01;
pub const NIF_ICON: u32 = 0x02;
pub const NIF_TIP: u32 = 0x04;
pub const NIF_INFO: u32 = 0x10;
pub const NIF_SHOWTIP: u32 = 0x80;
pub const NIIF_INFO: u32 = 0x01;
pub const NIIF_WARNING: u32 = 0x02;
pub const NOTIFYICON_VERSION_4: u32 = 4;

pub const MOD_CONTROL: u32 = 0x0002;
pub const MOD_NOREPEAT: u32 = 0x4000;
pub const VK_TAB: usize = 0x09;
pub const VK_RETURN: usize = 0x0D;
pub const VK_SHIFT: i32 = 0x10;
pub const VK_ESCAPE: usize = 0x1B;
pub const VK_SPACE: usize = 0x20;
pub const VK_LEFT: usize = 0x25;
pub const VK_UP: usize = 0x26;
pub const VK_RIGHT: usize = 0x27;
pub const VK_DOWN: usize = 0x28;
pub const VK_F1: usize = 0x70;
pub const VK_F2: usize = 0x71;
pub const VK_F3: usize = 0x72;

pub const SM_CXICON: i32 = 11;
pub const SM_CXSMICON: i32 = 49;

pub const SRCCOPY: u32 = 0x00CC_0020;
pub const TRANSPARENT: i32 = 1;
pub const ERROR_ACCESS_DENIED: u32 = 5;
pub const ERROR_ALREADY_EXISTS: u32 = 183;

#[repr(C)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Rect {
    pub left: i32,
    pub top: i32,
    pub right: i32,
    pub bottom: i32,
}

impl Rect {
    pub fn new(left: i32, top: i32, right: i32, bottom: i32) -> Self {
        Self {
            left,
            top,
            right,
            bottom,
        }
    }

    pub fn contains(&self, x: i32, y: i32) -> bool {
        x >= self.left && x < self.right && y >= self.top && y < self.bottom
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Point {
    pub x: i32,
    pub y: i32,
}

#[repr(C)]
pub struct Msg {
    pub hwnd: Handle,
    pub message: u32,
    pub w_param: usize,
    pub l_param: isize,
    pub time: u32,
    pub pt: Point,
}

#[repr(C)]
pub struct WndClassExW {
    pub cb_size: u32,
    pub style: u32,
    pub wnd_proc: WndProc,
    pub cls_extra: i32,
    pub wnd_extra: i32,
    pub instance: Handle,
    pub icon: Handle,
    pub cursor: Handle,
    pub background: Handle,
    pub menu_name: *const u16,
    pub class_name: *const u16,
    pub icon_sm: Handle,
}

#[repr(C)]
pub struct PaintStruct {
    pub hdc: Handle,
    pub erase: i32,
    pub paint: Rect,
    pub restore: i32,
    pub inc_update: i32,
    pub reserved: [u8; 32],
}

#[repr(C)]
pub struct TrackMouseEventData {
    pub cb_size: u32,
    pub flags: u32,
    pub hwnd: Handle,
    pub hover_time: u32,
}

#[repr(C)]
pub struct IconInfo {
    pub is_icon: i32,
    pub x_hotspot: u32,
    pub y_hotspot: u32,
    pub mask: Handle,
    pub color: Handle,
}

#[repr(C)]
pub struct BitmapInfoHeader {
    pub size: u32,
    pub width: i32,
    pub height: i32,
    pub planes: u16,
    pub bit_count: u16,
    pub compression: u32,
    pub size_image: u32,
    pub x_ppm: i32,
    pub y_ppm: i32,
    pub clr_used: u32,
    pub clr_important: u32,
}

#[repr(C)]
pub struct NotifyIconDataW {
    pub cb_size: u32,
    pub hwnd: Handle,
    pub id: u32,
    pub flags: u32,
    pub callback_message: u32,
    pub icon: Handle,
    pub tip: [u16; 128],
    pub state: u32,
    pub state_mask: u32,
    pub info: [u16; 256],
    pub version: u32,
    pub info_title: [u16; 64],
    pub info_flags: u32,
    pub guid_item: [u8; 16],
    pub balloon_icon: Handle,
}

#[repr(C)]
pub struct MonitorInfo {
    pub cb_size: u32,
    pub monitor: Rect,
    pub work: Rect,
    pub flags: u32,
}

#[repr(C)]
pub struct MenuBarInfo {
    pub cb_size: u32,
    pub bar: Rect,
    pub menu: Handle,
    pub hwnd_menu: Handle,
    pub flags: i32,
}

#[repr(C)]
pub struct UahMenu {
    pub menu: Handle,
    pub hdc: Handle,
    pub flags: u32,
}

#[repr(C)]
pub struct DrawItemStruct {
    pub ctl_type: u32,
    pub ctl_id: u32,
    pub item_id: u32,
    pub item_action: u32,
    pub item_state: u32,
    pub hwnd_item: Handle,
    pub hdc: Handle,
    pub rc_item: Rect,
    pub item_data: usize,
}

#[repr(C)]
pub struct MeasureItemStruct {
    pub ctl_type: u32,
    pub ctl_id: u32,
    pub item_id: u32,
    pub item_width: u32,
    pub item_height: u32,
    pub item_data: usize,
}

#[repr(C)]
pub struct MinMaxInfo {
    pub reserved: Point,
    pub max_size: Point,
    pub max_position: Point,
    pub min_track_size: Point,
    pub max_track_size: Point,
}

#[repr(C)]
pub struct NmHdr {
    pub from: Handle,
    pub id: usize,
    pub code: u32,
}

#[repr(C)]
pub struct NmCustomDraw {
    pub hdr: NmHdr,
    pub stage: u32,
    pub hdc: Handle,
    pub rc: Rect,
    pub item: usize,
    pub state: u32,
    pub item_data: isize,
}

#[repr(C)]
pub struct LvItemW {
    pub mask: u32,
    pub item: i32,
    pub sub_item: i32,
    pub state: u32,
    pub state_mask: u32,
    pub text: *mut u16,
    pub text_max: i32,
    pub image: i32,
    pub data: isize,
    pub indent: i32,
    pub group_id: i32,
    pub columns: u32,
    pub column_list: *mut u32,
    pub column_formats: *mut i32,
    pub group: i32,
}

#[repr(C)]
pub struct LvColumnW {
    pub mask: u32,
    pub format: i32,
    pub width: i32,
    pub text: *const u16,
    pub text_max: i32,
    pub sub_item: i32,
    pub image: i32,
    pub order: i32,
    pub min_width: i32,
    pub default_width: i32,
    pub ideal_width: i32,
}

#[repr(C)]
pub struct NmLvFindItemW {
    pub hdr: NmHdr,
    pub start: i32,
    pub find: LvFindInfoW,
}

#[repr(C)]
pub struct LvFindInfoW {
    pub flags: u32,
    pub text: *const u16,
    pub data: isize,
    pub point: Point,
    pub direction: u32,
}

#[repr(C)]
struct ActCtxW {
    cb_size: u32,
    flags: u32,
    source: *const u16,
    architecture: u16,
    language: u16,
    directory: *const u16,
    resource: usize,
    application: *const u16,
    module: Handle,
}

/// Leading fields of the `UAHDRAWMENUITEM` message payload.
#[repr(C)]
pub struct UahDrawMenuItem {
    pub dis: DrawItemStruct,
    pub menu: UahMenu,
    pub position: i32,
}

#[link(name = "user32")]
extern "system" {
    pub fn RegisterClassExW(class: *const WndClassExW) -> u16;
    pub fn CreateWindowExW(
        ex_style: u32,
        class_name: *const u16,
        window_name: *const u16,
        style: u32,
        x: i32,
        y: i32,
        width: i32,
        height: i32,
        parent: Handle,
        menu: Handle,
        instance: Handle,
        param: *mut c_void,
    ) -> Handle;
    pub fn DefWindowProcW(hwnd: Handle, msg: u32, w: usize, l: isize) -> isize;
    pub fn DestroyWindow(hwnd: Handle) -> i32;
    pub fn ShowWindow(hwnd: Handle, cmd: i32) -> i32;
    pub fn UpdateWindow(hwnd: Handle) -> i32;
    pub fn GetMessageW(msg: *mut Msg, hwnd: Handle, min: u32, max: u32) -> i32;
    pub fn TranslateMessage(msg: *const Msg) -> i32;
    pub fn DispatchMessageW(msg: *const Msg) -> isize;
    pub fn PostQuitMessage(code: i32);
    pub fn PostMessageW(hwnd: Handle, msg: u32, w: usize, l: isize) -> i32;
    pub fn SendMessageW(hwnd: Handle, msg: u32, w: usize, l: isize) -> isize;
    pub fn CallWindowProcW(proc_: Option<WndProc>, hwnd: Handle, msg: u32, w: usize, l: isize) -> isize;
    pub fn SetWindowLongPtrW(hwnd: Handle, index: i32, value: isize) -> isize;
    pub fn SetFocus(hwnd: Handle) -> Handle;
    pub fn GetFocus() -> Handle;
    pub fn NotifyWinEvent(event: u32, hwnd: Handle, object: i32, child: i32);
    pub fn SendMessageTimeoutW(
        hwnd: Handle,
        msg: u32,
        w: usize,
        l: isize,
        flags: u32,
        timeout: u32,
        result: *mut usize,
    ) -> isize;
    pub fn BeginPaint(hwnd: Handle, ps: *mut PaintStruct) -> Handle;
    pub fn EndPaint(hwnd: Handle, ps: *const PaintStruct) -> i32;
    pub fn InvalidateRect(hwnd: Handle, rect: *const Rect, erase: i32) -> i32;
    pub fn GetClientRect(hwnd: Handle, rect: *mut Rect) -> i32;
    pub fn GetWindowRect(hwnd: Handle, rect: *mut Rect) -> i32;
    pub fn SetWindowPos(
        hwnd: Handle,
        after: Handle,
        x: i32,
        y: i32,
        cx: i32,
        cy: i32,
        flags: u32,
    ) -> i32;
    pub fn SetTimer(hwnd: Handle, id: usize, ms: u32, proc_: *const c_void) -> usize;
    pub fn KillTimer(hwnd: Handle, id: usize) -> i32;
    pub fn GetKeyState(key: i32) -> i16;
    pub fn AllowSetForegroundWindow(process_id: u32) -> i32;
    pub fn GetLastActivePopup(hwnd: Handle) -> Handle;
    pub fn AdjustWindowRectEx(rect: *mut Rect, style: u32, menu: i32, ex_style: u32) -> i32;
    pub fn GetMonitorInfoW(monitor: Handle, info: *mut MonitorInfo) -> i32;
    pub fn LoadCursorW(instance: Handle, name: usize) -> Handle;
    pub fn LoadImageW(
        instance: Handle,
        name: usize,
        kind: u32,
        cx: i32,
        cy: i32,
        flags: u32,
    ) -> Handle;
    pub fn CreateMenu() -> Handle;
    pub fn CreatePopupMenu() -> Handle;
    pub fn AppendMenuW(menu: Handle, flags: u32, id: usize, text: *const u16) -> i32;
    pub fn GetMenu(hwnd: Handle) -> Handle;
    pub fn GetMenuState(menu: Handle, id: u32, flags: u32) -> u32;
    pub fn DrawMenuBar(hwnd: Handle) -> i32;
    pub fn DestroyMenu(menu: Handle) -> i32;
    pub fn CheckMenuItem(menu: Handle, id: u32, flags: u32) -> u32;
    pub fn CheckMenuRadioItem(menu: Handle, first: u32, last: u32, check: u32, flags: u32) -> i32;
    pub fn EnableMenuItem(menu: Handle, id: u32, flags: u32) -> i32;
    pub fn GetMenuStringW(menu: Handle, item: u32, text: *mut u16, max: i32, flags: u32) -> i32;
    pub fn GetMenuBarInfo(hwnd: Handle, object: i32, item: i32, info: *mut MenuBarInfo) -> i32;
    pub fn TrackPopupMenu(
        menu: Handle,
        flags: u32,
        x: i32,
        y: i32,
        reserved: i32,
        hwnd: Handle,
        rect: *const Rect,
    ) -> i32;
    pub fn GetActiveWindow() -> Handle;
    pub fn SetForegroundWindow(hwnd: Handle) -> i32;
    pub fn GetShellWindow() -> Handle;
    pub fn GetWindowThreadProcessId(hwnd: Handle, process_id: *mut u32) -> u32;
    pub fn ClientToScreen(hwnd: Handle, point: *mut Point) -> i32;
    pub fn MapWindowPoints(from: Handle, to: Handle, points: *mut Point, count: u32) -> i32;
    pub fn RegisterHotKey(hwnd: Handle, id: i32, modifiers: u32, vk: u32) -> i32;
    pub fn UnregisterHotKey(hwnd: Handle, id: i32) -> i32;
    pub fn IsWindowVisible(hwnd: Handle) -> i32;
    pub fn IsIconic(hwnd: Handle) -> i32;
    pub fn IsZoomed(hwnd: Handle) -> i32;
    pub fn MessageBoxW(hwnd: Handle, text: *const u16, caption: *const u16, kind: u32) -> i32;
    pub fn RegisterWindowMessageW(name: *const u16) -> u32;
    pub fn ChangeWindowMessageFilterEx(
        hwnd: Handle,
        msg: u32,
        action: u32,
        status: *mut c_void,
    ) -> i32;
    pub fn FindWindowW(class_name: *const u16, window_name: *const u16) -> Handle;
    pub fn SetCapture(hwnd: Handle) -> Handle;
    pub fn ReleaseCapture() -> i32;
    pub fn TrackMouseEvent(event: *mut TrackMouseEventData) -> i32;
    pub fn GetWindowDC(hwnd: Handle) -> Handle;
    pub fn ReleaseDC(hwnd: Handle, hdc: Handle) -> i32;
    pub fn FillRect(hdc: Handle, rect: *const Rect, brush: Handle) -> i32;
    pub fn DrawTextW(hdc: Handle, text: *const u16, len: i32, rect: *mut Rect, fmt: u32) -> i32;
    pub fn CreateIconIndirect(info: *const IconInfo) -> Handle;
    pub fn DestroyIcon(icon: Handle) -> i32;
    pub fn DrawIconEx(
        hdc: Handle,
        x: i32,
        y: i32,
        icon: Handle,
        cx: i32,
        cy: i32,
        step: u32,
        brush: Handle,
        flags: u32,
    ) -> i32;
    pub fn GetSystemMetrics(index: i32) -> i32;
    fn GetSysColor(index: i32) -> u32;
    pub fn SystemParametersInfoW(action: u32, param: u32, data: *mut c_void, ini: u32) -> i32;
    pub fn MonitorFromRect(rect: *const Rect, flags: u32) -> Handle;
}

#[link(name = "gdi32")]
extern "system" {
    pub fn CreateCompatibleDC(hdc: Handle) -> Handle;
    pub fn CreateCompatibleBitmap(hdc: Handle, cx: i32, cy: i32) -> Handle;
    pub fn CreateDIBSection(
        hdc: Handle,
        info: *const BitmapInfoHeader,
        usage: u32,
        bits: *mut *mut c_void,
        section: Handle,
        offset: u32,
    ) -> Handle;
    pub fn CreateBitmap(
        width: i32,
        height: i32,
        planes: u32,
        bit_count: u32,
        bits: *const c_void,
    ) -> Handle;
    pub fn SelectObject(hdc: Handle, object: Handle) -> Handle;
    pub fn DeleteObject(object: Handle) -> i32;
    pub fn DeleteDC(hdc: Handle) -> i32;
    pub fn BitBlt(
        dst: Handle,
        x: i32,
        y: i32,
        cx: i32,
        cy: i32,
        src: Handle,
        sx: i32,
        sy: i32,
        rop: u32,
    ) -> i32;
    pub fn CreateSolidBrush(color: u32) -> Handle;
    pub fn SetBkMode(hdc: Handle, mode: i32) -> i32;
    pub fn SetTextColor(hdc: Handle, color: u32) -> u32;
    pub fn SetDCBrushColor(hdc: Handle, color: u32) -> u32;
    pub fn GetStockObject(kind: i32) -> Handle;
    pub fn CreateFontW(
        height: i32,
        width: i32,
        escapement: i32,
        orientation: i32,
        weight: i32,
        italic: u32,
        underline: u32,
        strike_out: u32,
        char_set: u32,
        out_precision: u32,
        clip_precision: u32,
        quality: u32,
        pitch_and_family: u32,
        face: *const u16,
    ) -> Handle;
    pub fn GdiFlush() -> i32;
}

#[link(name = "shell32")]
extern "system" {
    pub fn Shell_NotifyIconW(message: u32, data: *const NotifyIconDataW) -> i32;
}

#[link(name = "kernel32")]
extern "system" {
    pub fn GetModuleHandleW(name: *const u16) -> Handle;
    fn LoadLibraryExW(name: *const u16, file: Handle, flags: u32) -> Handle;
    pub fn GetProcAddress(module: Handle, name: *const u8) -> *const c_void;
    pub fn CreateMutexW(attributes: *const c_void, owner: i32, name: *const u16) -> Handle;
    pub fn CloseHandle(handle: Handle) -> i32;
    pub fn GetLastError() -> u32;
    fn GetStdHandle(kind: u32) -> Handle;
    fn SetHandleInformation(handle: Handle, mask: u32, flags: u32) -> i32;
    fn CreateActCtxW(context: *const ActCtxW) -> Handle;
    fn ActivateActCtx(context: Handle, cookie: *mut usize) -> i32;
    fn DeactivateActCtx(flags: u32, cookie: usize) -> i32;
    fn ReleaseActCtx(context: Handle);
}

#[link(name = "advapi32")]
extern "system" {
    fn RegGetValueW(
        key: isize,
        sub_key: *const u16,
        value: *const u16,
        flags: u32,
        kind: *mut u32,
        data: *mut c_void,
        size: *mut u32,
    ) -> i32;
}

/// Clear the inherit flag on our own standard handles before spawning a detached child.
pub fn stop_inheriting_std_handles() {
    const HANDLE_FLAG_INHERIT: u32 = 1;
    // STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE
    for kind in [-10i32, -11, -12] {
        unsafe {
            SetHandleInformation(GetStdHandle(kind as u32), HANDLE_FLAG_INHERIT, 0);
        }
    }
}

/// Resolve `symbol` (NUL-terminated, or an ordinal cast to a pointer) from a system DLL.
pub fn proc_address(dll: &str, symbol: *const u8) -> Option<*const c_void> {
    // System32 only: an elevated GUI must never pick up a DLL planted beside the executable.
    const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x800;
    let name = crate::winapi::to_wide(dll);
    // The handle is intentionally never freed: these DLLs stay loaded for the process lifetime.
    let module = unsafe {
        let loaded = GetModuleHandleW(name.as_ptr());
        if loaded.is_null() {
            LoadLibraryExW(name.as_ptr(), ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32)
        } else {
            loaded
        }
    };
    if module.is_null() {
        return None;
    }
    let address = unsafe { GetProcAddress(module, symbol) };
    (!address.is_null()).then_some(address)
}

/// Prepare this thread for calls from other programs. It has a message loop, as they need.
pub fn start_com() -> bool {
    type Init = unsafe extern "system" fn(*const c_void, u32) -> i32;
    const COINIT_APARTMENTTHREADED: u32 = 2;
    proc_address("ole32.dll", c"CoInitializeEx".as_ptr().cast())
        .is_some_and(|p| unsafe { transmute::<*const c_void, Init>(p)(ptr::null(), COINIT_APARTMENTTHREADED) } >= 0)
}

/// Copy a NUL-terminated text into a string that another program frees.
pub fn bstr(text: &[u16]) -> *const u16 {
    type Alloc = unsafe extern "system" fn(*const u16) -> *const u16;
    proc_address("oleaut32.dll", c"SysAllocString".as_ptr().cast())
        .map_or(ptr::null(), |p| unsafe { transmute::<*const c_void, Alloc>(p)(text.as_ptr()) })
}

/// Opt into per-monitor-v2 DPI awareness (Windows 10 1703+).
pub fn enable_dpi_awareness() {
    type Set = unsafe extern "system" fn(isize) -> i32;
    if let Some(p) = proc_address("user32.dll", c"SetProcessDpiAwarenessContext".as_ptr().cast()) {
        unsafe {
            transmute::<*const c_void, Set>(p)(-4);
        }
    }
}

pub fn system_dpi() -> u32 {
    type Get = unsafe extern "system" fn() -> u32;
    proc_address("user32.dll", c"GetDpiForSystem".as_ptr().cast())
        .map(|p| unsafe { transmute::<*const c_void, Get>(p)() })
        .filter(|&d| d > 0)
        .unwrap_or(96)
}

pub fn window_dpi(hwnd: Handle) -> u32 {
    type Get = unsafe extern "system" fn(Handle) -> u32;
    proc_address("user32.dll", c"GetDpiForWindow".as_ptr().cast())
        .map(|p| unsafe { transmute::<*const c_void, Get>(p)(hwnd) })
        .filter(|&d| d > 0)
        .unwrap_or_else(system_dpi)
}

/// Window of the taskbar, null while Explorer is not running.
pub fn taskbar() -> Handle {
    let class = crate::winapi::to_wide("Shell_TrayWnd");
    unsafe { FindWindowW(class.as_ptr(), ptr::null()) }
}

/// Whether the program that owns `window` does not answer within `wait_ms`. `false` for null.
pub fn hangs(window: Handle, wait_ms: u32) -> bool {
    // SMTO_BLOCK: no message may come in meanwhile, because the caller is using the app state.
    const SMTO_BLOCK: u32 = 1;
    const SMTO_ABORTIFHUNG: u32 = 2;
    let flags = SMTO_BLOCK | SMTO_ABORTIFHUNG;
    let mut reply = 0usize;
    !window.is_null()
        && unsafe { SendMessageTimeoutW(window, WM_NULL, 0, 0, flags, wait_ms, &mut reply) } == 0
}

/// Notification-area icon size on the monitor that hosts the taskbar. `SM_CXSMICON` alone is
/// frozen at the DPI the user logged on with.
pub fn tray_icon_size() -> i32 {
    type Metrics = unsafe extern "system" fn(i32, u32) -> i32;
    let taskbar = taskbar();
    let per_dpi = proc_address("user32.dll", c"GetSystemMetricsForDpi".as_ptr().cast())
        .filter(|_| !taskbar.is_null())
        .map(|p| unsafe {
            transmute::<*const c_void, Metrics>(p)(SM_CXSMICON, window_dpi(taskbar))
        });
    per_dpi
        .unwrap_or_else(|| unsafe { GetSystemMetrics(SM_CXSMICON) })
        .max(16)
}

/// Work area (without the taskbar) of the monitor nearest to `rect`.
pub fn work_area(rect: &Rect) -> Option<Rect> {
    const MONITOR_DEFAULTTONEAREST: u32 = 2;
    let mut info = MonitorInfo {
        cb_size: std::mem::size_of::<MonitorInfo>() as u32,
        monitor: Rect::default(),
        work: Rect::default(),
        flags: 0,
    };
    let found =
        unsafe { GetMonitorInfoW(MonitorFromRect(rect, MONITOR_DEFAULTTONEAREST), &mut info) };
    (found != 0).then_some(info.work)
}

/// Outer window size needed for a client area of `width` x `height`, optionally with a menu bar.
pub fn outer_size(width: i32, height: i32, style: u32, menu: bool, dpi: u32) -> (i32, i32) {
    type Adjust = unsafe extern "system" fn(*mut Rect, u32, i32, u32, u32) -> i32;
    let mut rect = Rect::new(0, 0, width, height);
    if let Some(p) = proc_address("user32.dll", c"AdjustWindowRectExForDpi".as_ptr().cast()) {
        unsafe {
            transmute::<*const c_void, Adjust>(p)(&mut rect, style, i32::from(menu), 0, dpi);
        }
    } else {
        // Before Windows 10 1607 every monitor shares the system DPI.
        unsafe {
            AdjustWindowRectEx(&mut rect, style, i32::from(menu), 0);
        }
    }
    (rect.right - rect.left, rect.bottom - rect.top)
}

/// The text size that the user picked in the settings of Windows, in percent.
fn text_size() -> u32 {
    const HKEY_CURRENT_USER: isize = 0x8000_0001_u32 as i32 as isize;
    const RRF_RT_REG_DWORD: u32 = 0x10;
    let key = crate::winapi::to_wide(r"Software\Microsoft\Accessibility");
    let name = crate::winapi::to_wide("TextScaleFactor");
    let (mut percent, mut size) = (100u32, 4u32);
    let data = ptr::addr_of_mut!(percent).cast();
    unsafe {
        RegGetValueW(HKEY_CURRENT_USER, key.as_ptr(), name.as_ptr(), RRF_RT_REG_DWORD, ptr::null_mut(), data, &mut size);
    }
    percent.clamp(100, 225)
}

/// Dots per inch for the content of a window: the scaling of the monitor and the text size, but not
/// more than what fits. `size` is the content at 96 dots per inch, `room` the place for it.
fn content_dpi(dpi: u32, text_size: u32, size: (i32, i32), room: (i32, i32)) -> u32 {
    // The largest value for which `scale` stays inside.
    let most = |length: i32, room: i32| ((i64::from(room.max(1)) * 96 + 47) / i64::from(length)) as u32;
    (dpi * text_size / 100).min(most(size.0, room.0)).min(most(size.1, room.1)).max(1)
}

/// [`content_dpi`] for a window at `place`, whose title bar, menu and borders take `frame`.
pub fn fitting_dpi(place: &Rect, dpi: u32, size: (i32, i32), frame: (i32, i32)) -> u32 {
    let area = work_area(place).unwrap_or(Rect::new(0, 0, i32::MAX, i32::MAX));
    let room = (area.right - area.left - frame.0, area.bottom - area.top - frame.1);
    content_dpi(dpi, text_size(), size, room)
}

/// Fit `window` to a content that has this `size` at 96 dots per inch. Returns the dots per inch to
/// draw it with.
pub fn fit_window(window: Handle, style: u32, menu: bool, dpi: u32, size: (i32, i32)) -> u32 {
    let flags = SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE;
    let mut frame = outer_size(0, 0, style, menu, dpi);
    let mut content = dpi;
    let (mut outer, mut client) = (Rect::default(), Rect::default());
    unsafe {
        GetWindowRect(window, &mut outer);
    }
    for _ in 0..3 {
        content = fitting_dpi(&outer, dpi, size, frame);
        let (width, height) = (scale(size.0, content) + frame.0, scale(size.1, content) + frame.1);
        unsafe {
            SetWindowPos(window, ptr::null_mut(), 0, 0, width, height, flags);
            GetWindowRect(window, &mut outer);
            GetClientRect(window, &mut client);
        }
        // The menu grows with the text size too, and can need a second line.
        let real = (outer.right - outer.left - client.right, outer.bottom - outer.top - client.bottom);
        if real == frame || unsafe { IsIconic(window) } != 0 {
            break;
        }
        frame = real;
    }
    content
}

/// Whether a window has a size of its own: it is not maximized, minimized or snapped to an edge.
pub fn is_free(window: Handle) -> bool {
    type Ask = unsafe extern "system" fn(Handle) -> i32;
    // Windows 10 before 1903 does not have it.
    let is_snapped = proc_address("user32.dll", c"IsWindowArranged".as_ptr().cast())
        .is_some_and(|p| unsafe { transmute::<*const c_void, Ask>(p)(window) } != 0);
    !is_snapped && unsafe { IsZoomed(window) == 0 && IsIconic(window) == 0 }
}

/// Create a list view. A program without a manifest gets the old common controls, which flicker and
/// have no dark scroll bar. Shell32.dll has a manifest for the current ones, so borrow that.
pub fn create_list_view(parent: Handle, name: *const u16, style: u32) -> Handle {
    type Init = unsafe extern "system" fn(*const [u32; 2]) -> i32;
    const RESOURCE_NAME_VALID: u32 = 0x08;
    const HMODULE_VALID: u32 = 0x80;
    const INVALID_HANDLE: Handle = -1isize as Handle;
    const ICC_LISTVIEW_CLASSES: u32 = 1;
    let (shell, class) = (crate::winapi::to_wide("shell32.dll"), crate::winapi::to_wide("SysListView32"));
    let none = ptr::null_mut();
    unsafe {
        let context = CreateActCtxW(&ActCtxW {
            cb_size: std::mem::size_of::<ActCtxW>() as u32,
            flags: RESOURCE_NAME_VALID | HMODULE_VALID,
            source: ptr::null(),
            architecture: 0,
            language: 0,
            directory: ptr::null(),
            resource: 124,
            application: ptr::null(),
            module: GetModuleHandleW(shell.as_ptr()),
        });
        let mut cookie = 0;
        let active = context != INVALID_HANDLE && ActivateActCtx(context, &mut cookie) != 0;
        if let Some(p) = proc_address("comctl32.dll", c"InitCommonControlsEx".as_ptr().cast()) {
            transmute::<*const c_void, Init>(p)(&[8, ICC_LISTVIEW_CLASSES]);
        }
        let list = CreateWindowExW(0, class.as_ptr(), name, style, 0, 0, 0, 0, parent, none, none, none);
        if active {
            DeactivateActCtx(0, cookie);
        }
        if context != INVALID_HANDLE {
            ReleaseActCtx(context);
        }
        list
    }
}

/// The colors that the user picked for a contrast theme of Windows.
#[derive(Clone, Copy)]
pub struct Contrast {
    pub window: u32,
    pub text: u32,
    pub selected: u32,
    pub selected_text: u32,
    pub button: u32,
    pub button_text: u32,
    pub link: u32,
}

/// `None` while no contrast theme is on.
pub fn contrast() -> Option<Contrast> {
    #[repr(C)]
    struct HighContrast {
        cb_size: u32,
        flags: u32,
        scheme: *const u16,
    }
    const SPI_GETHIGHCONTRAST: u32 = 0x0042;
    const HCF_HIGHCONTRASTON: u32 = 1;
    let size = std::mem::size_of::<HighContrast>() as u32;
    let mut state = HighContrast { cb_size: size, flags: 0, scheme: ptr::null() };
    let color = |index| unsafe { GetSysColor(index) };
    unsafe {
        SystemParametersInfoW(SPI_GETHIGHCONTRAST, size, ptr::addr_of_mut!(state).cast(), 0);
    }
    (state.flags & HCF_HIGHCONTRASTON != 0).then(|| Contrast {
        window: color(5),
        text: color(8),
        selected: color(13),
        selected_text: color(14),
        button: color(15),
        button_text: color(18),
        link: color(26),
    })
}

/// Give the scroll bars of `window` the dark or the light look.
pub fn set_scroll_bar_theme(window: Handle, dark: bool) {
    type Set = unsafe extern "system" fn(Handle, *const u16, *const u16) -> i32;
    let theme = crate::winapi::to_wide(if dark { "DarkMode_Explorer" } else { "Explorer" });
    if let Some(p) = proc_address("uxtheme.dll", c"SetWindowTheme".as_ptr().cast()) {
        unsafe {
            transmute::<*const c_void, Set>(p)(window, theme.as_ptr(), ptr::null());
        }
    }
}

/// Toggle the Windows 10/11 immersive dark title bar.
pub fn set_dark_title_bar(hwnd: Handle, dark: bool) {
    type Set = unsafe extern "system" fn(Handle, u32, *const c_void, u32) -> i32;
    const DWMWA_USE_IMMERSIVE_DARK_MODE: u32 = 20;
    const DWMWA_USE_IMMERSIVE_DARK_MODE_BEFORE_20H1: u32 = 19;
    if let Some(p) = proc_address("dwmapi.dll", c"DwmSetWindowAttribute".as_ptr().cast()) {
        let value: i32 = i32::from(dark);
        for attribute in [
            DWMWA_USE_IMMERSIVE_DARK_MODE,
            DWMWA_USE_IMMERSIVE_DARK_MODE_BEFORE_20H1,
        ] {
            let result = unsafe {
                transmute::<*const c_void, Set>(p)(hwnd, attribute, ptr::addr_of!(value).cast(), 4)
            };
            if result >= 0 {
                break;
            }
        }
    }
}

/// Ask `uxtheme` (ordinals 135/136) to render popup menus dark or light. No-op where unavailable.
pub fn set_menu_theme(dark: bool) {
    type SetMode = unsafe extern "system" fn(i32) -> i32;
    type Flush = unsafe extern "system" fn();
    const FORCE_DARK: i32 = 2;
    const FORCE_LIGHT: i32 = 3;
    // Before 1809 these ordinals are absent or unrelated; in 1809 ordinal 135 takes a plain BOOL.
    let mode = match crate::winapi::nt::get_os_version_cached().build {
        0..=17762 => return,
        17763..=18361 => i32::from(dark),
        _ if dark => FORCE_DARK,
        _ => FORCE_LIGHT,
    };
    if let Some(p) = proc_address("uxtheme.dll", 135usize as *const u8) {
        unsafe {
            transmute::<*const c_void, SetMode>(p)(mode);
        }
    }
    if let Some(p) = proc_address("uxtheme.dll", 136usize as *const u8) {
        unsafe {
            transmute::<*const c_void, Flush>(p)();
        }
    }
}

/// GDI plus USER objects currently owned by this process.
#[cfg(test)]
pub fn gui_object_count() -> u32 {
    #[link(name = "user32")]
    extern "system" {
        fn GetGuiResources(process: Handle, kind: u32) -> u32;
    }
    const CURRENT_PROCESS: Handle = -1isize as Handle;
    unsafe { GetGuiResources(CURRENT_PROCESS, 0) + GetGuiResources(CURRENT_PROCESS, 1) }
}

#[cfg(test)]
mod tests {
    #[test]
    fn only_a_window_that_does_not_answer_hangs() {
        use super::*;
        const HWND_MESSAGE: Handle = -3isize as Handle;
        let window = || unsafe {
            let class = crate::winapi::to_wide("STATIC");
            let (name, none) = (ptr::null(), ptr::null_mut());
            CreateWindowExW(0, class.as_ptr(), name, 0, 0, 0, 0, 0, HWND_MESSAGE, none, none, none)
        };
        assert!(!hangs(ptr::null_mut(), 50));
        let own = window();
        assert!(!own.is_null() && !hangs(own, 50));

        // The thread of this one waits for the end of the test and never looks at its messages.
        let (created, handle) = std::sync::mpsc::channel();
        let (end, ended) = std::sync::mpsc::channel::<()>();
        let owner = std::thread::spawn(move || {
            created.send(window() as usize).unwrap();
            let _ = ended.recv();
        });
        assert!(hangs(handle.recv().unwrap() as Handle, 50));
        drop(end);
        owner.join().unwrap();
    }

    #[test]
    fn content_follows_the_text_size_until_the_screen_is_full() {
        use super::content_dpi;
        let (main, screen) = ((336, 377), (1904, 973));
        // The text size of 100 % changes nothing.
        assert_eq!([96, 120, 144].map(|dpi| content_dpi(dpi, 100, main, screen)), [96, 120, 144]);
        assert_eq!([115, 150, 225].map(|text| content_dpi(96, text, main, screen)), [110, 144, 216]);
        // 300 % on a monitor with 1080 lines, also with a larger text on top. Width counts too.
        assert_eq!([100, 225].map(|text| content_dpi(288, text, main, screen)), [247, 247]);
        assert_eq!(content_dpi(288, 100, main, (500, 2000)), 142);
        for dpi in 40..600 {
            let content = content_dpi(dpi, 225, main, screen);
            let height = |dpi| super::scale(main.1, dpi);
            assert!(height(content) <= screen.1 && (content == dpi * 9 / 4 || height(content + 1) > screen.1));
        }
        assert_eq!(content_dpi(96, 100, main, (-5, -5)), 1, "no place at all");
    }

    #[test]
    fn a_window_gets_exactly_its_content_and_stays_on_the_screen() {
        use super::*;
        let (class, none, size) = (crate::winapi::to_wide("STATIC"), ptr::null_mut(), (336, 377));
        unsafe {
            let window =
                CreateWindowExW(0, class.as_ptr(), ptr::null(), WS_OVERLAPPEDWINDOW, 0, 0, 9, 9, none, none, none, none);
            for dpi in [96, 144, 288, 960] {
                let content = fit_window(window, WS_OVERLAPPEDWINDOW, false, dpi, size);
                let (mut outer, mut client) = (Rect::default(), Rect::default());
                GetWindowRect(window, &mut outer);
                GetClientRect(window, &mut client);
                assert_eq!((client.right, client.bottom), (scale(size.0, content), scale(size.1, content)));
                let area = work_area(&outer).unwrap();
                assert!(content <= dpi * text_size() / 100);
                assert!(outer.right - outer.left <= area.right - area.left, "{outer:?}");
                assert!(outer.bottom - outer.top <= area.bottom - area.top, "{outer:?}");
            }
            DestroyWindow(window);
        }
    }

    #[test]
    #[cfg(target_pointer_width = "64")]
    fn win32_struct_layouts_match_x64_abi() {
        use std::mem::size_of;
        assert_eq!(size_of::<super::NotifyIconDataW>(), 976);
        assert_eq!(size_of::<super::WndClassExW>(), 80);
        assert_eq!(size_of::<super::PaintStruct>(), 72);
        assert_eq!(size_of::<super::Msg>(), 48);
        assert_eq!(size_of::<super::MenuBarInfo>(), 48);
        assert_eq!(size_of::<super::MonitorInfo>(), 40);
        assert_eq!(size_of::<super::BitmapInfoHeader>(), 40);
        assert_eq!(size_of::<super::DrawItemStruct>(), 64);
        assert_eq!(size_of::<super::MeasureItemStruct>(), 32);
        assert_eq!(size_of::<super::MinMaxInfo>(), 40);
        assert_eq!(size_of::<super::NmCustomDraw>(), 80);
        assert_eq!(size_of::<super::LvItemW>(), 88);
        assert_eq!(size_of::<super::NmHdr>(), 24);
        assert_eq!(size_of::<super::LvColumnW>(), 56);
        assert_eq!(size_of::<super::NmLvFindItemW>(), 72);
        assert_eq!(size_of::<super::ActCtxW>(), 56);
    }
}
