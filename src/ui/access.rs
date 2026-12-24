//! Tells screen readers what is in a hand-drawn window.
//!
//! Each window has one object with the methods of `IAccessible`. The controls and texts are its
//! numbered children. UI Automation, which Narrator uses, translates this by itself.

use super::ffi::*;
use super::paint::Hit;
use crate::winapi::processes::get_foreground_pid;
use crate::winapi::to_wide;
use std::ffi::c_void;
use std::mem::transmute;
use std::ptr;

pub const TEXT: u32 = 0x29;
pub const BUTTON: u32 = 0x2B;
pub const CHECK_BOX: u32 = 0x2C;
pub const SLIDER: u32 = 0x33;
const CLIENT: u32 = 0x0A;

pub const FOCUSED: u32 = 0x4;
pub const CHECKED: u32 = 0x10;
pub const FOCUSABLE: u32 = 0x10_0000;

pub const EVENT_FOCUS: u32 = 0x8005;
pub const EVENT_STATE: u32 = 0x800A;
pub const EVENT_VALUE: u32 = 0x800E;

/// To the window itself: press part `wParam`, or only move the focus there if `lParam` is 1.
pub const WM_APP_ACT: u32 = WM_APP + 6;

/// A control or a text in a window.
#[derive(Default)]
pub struct Part {
    pub name: String,
    pub value: String,
    pub role: u32,
    pub state: u32,
    /// The verb for a press on it. Empty for a text.
    pub action: &'static str,
    pub area: Rect,
    /// What the window itself calls it.
    pub hit: Hit,
}

/// The window and its parts, or `None` while nobody can look at them.
type Parts = fn() -> Option<(Handle, Vec<Part>)>;

/// The object for one window. It is never freed, so nobody has to count who uses it.
#[repr(C)]
pub struct Access {
    methods: &'static Methods,
    title: &'static str,
    parts: Parts,
}

/// The methods of `IAccessible`. Only Windows reads them.
#[allow(dead_code)]
struct Methods([*const (); 28]);

// SAFETY: these are addresses of functions.
unsafe impl Sync for Methods {}

macro_rules! methods {
    ($($method:ident)*) => { Methods([$($method as *const ()),*]) };
}

/// In the order of `oleacc.h`. Nobody needs the ones that say `none`.
static METHODS: Methods = methods![
    query_interface count count
    none none none none
    parent child_count child name value none role state none none none focus none action
    select location none hit_test press none none
];

const OK: i32 = 0;
const NOTHING: i32 = 1;
const E_NOINTERFACE: i32 = 0x8000_4002u32 as i32;
const E_INVALIDARG: i32 = 0x8007_0057u32 as i32;
const E_NOT_SUPPORTED: i32 = 0x8002_0003u32 as i32;

type Guid = [u8; 16];
const IID_IUNKNOWN: Guid = [0, 0, 0, 0, 0, 0, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46];
const IID_IDISPATCH: Guid = [0, 4, 2, 0, 0, 0, 0, 0, 0xC0, 0, 0, 0, 0, 0, 0, 0x46];
const IID_IACCESSIBLE: Guid =
    [0xE0, 0x36, 0x87, 0x61, 0x3D, 0x3C, 0xCF, 0x11, 0x81, 0x0C, 0, 0xAA, 0, 0x38, 0x9B, 0x71];

/// `VARIANT`, which is a number here: a child, a role or a state. The caller leaves anything in the
/// other fields.
#[repr(C, align(8))]
#[derive(Clone, Copy)]
struct Variant {
    kind: u16,
    reserved: [u16; 3],
    value: u32,
    unused: [u32; 3],
}

const EMPTY: u16 = 0;
const NUMBER: u16 = 3;

impl Variant {
    fn number(value: u32) -> Self {
        Self { kind: NUMBER, reserved: [0; 3], value, unused: [0; 3] }
    }
}

impl Access {
    pub const fn new(title: &'static str, parts: Parts) -> Self {
        Self { methods: &METHODS, title, parts }
    }

    /// The part that `child` means. Number 0 is the window itself.
    fn find(&self, child: Variant) -> Option<(Handle, Part)> {
        let (window, mut parts) = (self.parts)()?;
        let index = child.value as usize;
        if child.kind != NUMBER || index > parts.len() {
            return None;
        }
        if index == 0 {
            let mut area = Rect::default();
            unsafe {
                GetClientRect(window, &mut area);
            }
            let (name, role, state) = (self.title.to_string(), CLIENT, FOCUSABLE);
            return Some((window, Part { name, role, state, area, ..Part::default() }));
        }
        Some((window, parts.swap_remove(index - 1)))
    }
}

/// The caller cleans the stack on every 64-bit Windows, so this fits every method.
extern "system" fn none() -> i32 {
    E_NOT_SUPPORTED
}

/// AddRef and Release.
extern "system" fn count(_: &Access) -> u32 {
    1
}

unsafe extern "system" fn query_interface(this: &Access, id: &Guid, out: *mut *const Access) -> i32 {
    let is_known = [IID_IUNKNOWN, IID_IDISPATCH, IID_IACCESSIBLE].contains(id);
    *out = if is_known { this } else { ptr::null() };
    if is_known { OK } else { E_NOINTERFACE }
}

unsafe extern "system" fn parent(this: &Access, out: *mut *const c_void) -> i32 {
    type Get = unsafe extern "system" fn(Handle, u32, &Guid, *mut *const c_void) -> i32;
    const OBJID_WINDOW: u32 = 0;
    *out = ptr::null();
    match ((this.parts)(), proc_address("oleacc.dll", c"AccessibleObjectFromWindow".as_ptr().cast())) {
        (Some((window, _)), Some(get)) => {
            transmute::<*const c_void, Get>(get)(window, OBJID_WINDOW, &IID_IDISPATCH, out)
        }
        _ => E_INVALIDARG,
    }
}

unsafe extern "system" fn child_count(this: &Access, out: *mut i32) -> i32 {
    *out = (this.parts)().map_or(0, |(_, parts)| parts.len() as i32);
    OK
}

/// No part has an object of its own.
unsafe extern "system" fn child(_: &Access, _: Variant, out: *mut *const c_void) -> i32 {
    *out = ptr::null();
    NOTHING
}

unsafe extern "system" fn name(this: &Access, child: Variant, out: *mut *const u16) -> i32 {
    give_text(this.find(child).map(|(_, part)| part.name), out)
}

unsafe extern "system" fn value(this: &Access, child: Variant, out: *mut *const u16) -> i32 {
    give_text(this.find(child).map(|(_, part)| part.value), out)
}

unsafe extern "system" fn action(this: &Access, child: Variant, out: *mut *const u16) -> i32 {
    give_text(this.find(child).map(|(_, part)| part.action.to_string()), out)
}

unsafe fn give_text(text: Option<String>, out: *mut *const u16) -> i32 {
    let is_empty = text.as_ref().map(String::is_empty);
    *out = text.filter(|text| !text.is_empty()).map_or(ptr::null(), |text| bstr(&to_wide(&text)));
    is_empty.map_or(E_INVALIDARG, i32::from)
}

unsafe extern "system" fn role(this: &Access, child: Variant, out: *mut Variant) -> i32 {
    give_number(this.find(child).map(|(_, part)| part.role), out)
}

unsafe extern "system" fn state(this: &Access, child: Variant, out: *mut Variant) -> i32 {
    let state = this.find(child).map(|(window, part)| {
        if GetFocus() == window { part.state } else { part.state & !FOCUSED }
    });
    give_number(state, out)
}

unsafe fn give_number(number: Option<u32>, out: *mut Variant) -> i32 {
    *out = Variant::number(number.unwrap_or(0));
    if number.is_some() { OK } else { E_INVALIDARG }
}

unsafe extern "system" fn focus(this: &Access, out: *mut Variant) -> i32 {
    let found = (this.parts)().filter(|(window, _)| GetFocus() == *window);
    give_child(found.map(|(_, parts)| parts.iter().position(|part| part.state & FOCUSED != 0)), out)
}

unsafe extern "system" fn hit_test(this: &Access, x: i32, y: i32, out: *mut Variant) -> i32 {
    let found = (this.parts)().and_then(|(window, parts)| {
        let (mut point, mut client) = (Point { x, y }, Rect::default());
        MapWindowPoints(ptr::null_mut(), window, &mut point, 1);
        GetClientRect(window, &mut client);
        let is_there = |area: &Rect| area.contains(point.x, point.y);
        // The last one, because a button can lie on its row.
        is_there(&client).then(|| parts.iter().rposition(|part| is_there(&part.area)))
    });
    give_child(found, out)
}

/// `None` is outside the window, and `Some(None)` is the window itself.
unsafe fn give_child(child: Option<Option<usize>>, out: *mut Variant) -> i32 {
    *out = Variant::number(child.flatten().map_or(0, |index| index as u32 + 1));
    if child.is_some() {
        return OK;
    }
    (*out).kind = EMPTY;
    NOTHING
}

unsafe extern "system" fn location(
    this: &Access,
    x: *mut i32,
    y: *mut i32,
    width: *mut i32,
    height: *mut i32,
    child: Variant,
) -> i32 {
    let Some((window, Part { area, .. })) = this.find(child) else {
        return E_INVALIDARG;
    };
    let mut corner = Point { x: area.left, y: area.top };
    ClientToScreen(window, &mut corner);
    (*x, *y) = (corner.x, corner.y);
    (*width, *height) = (area.right - area.left, area.bottom - area.top);
    OK
}

unsafe extern "system" fn select(this: &Access, flags: i32, child: Variant) -> i32 {
    const TAKE_FOCUS: i32 = 1;
    let can = |part: &Part| flags & TAKE_FOCUS != 0 && part.state & FOCUSABLE != 0;
    act(this.find(child).filter(|(_, part)| can(part)), child, 1)
}

unsafe extern "system" fn press(this: &Access, child: Variant) -> i32 {
    act(this.find(child).filter(|(_, part)| !part.action.is_empty()), child, 0)
}

/// Not at once, because the caller would wait until the user has answered a question.
unsafe fn act(found: Option<(Handle, Part)>, child: Variant, only_focus: isize) -> i32 {
    let Some((window, _)) = found else {
        return E_INVALIDARG;
    };
    PostMessageW(window, WM_APP_ACT, child.value.wrapping_sub(1) as usize, only_focus);
    OK
}

const OBJID_CLIENT: i32 = -4;

/// Answer `WM_GETOBJECT`, with which a screen reader asks for the object of a window.
pub unsafe fn answer(access: &'static Access, window: Handle, w: usize, l: isize) -> isize {
    type Wrap = unsafe extern "system" fn(&Guid, usize, &Access) -> isize;
    if l as i32 == OBJID_CLIENT && start_com() {
        if let Some(wrap) = proc_address("oleacc.dll", c"LresultFromObject".as_ptr().cast()) {
            return transmute::<*const c_void, Wrap>(wrap)(&IID_IACCESSIBLE, w, access);
        }
    }
    DefWindowProcW(window, WM_GETOBJECT, w, l)
}

/// Mark a text as one to say when it is new. Narrator ignores [`say`] without that. This loads a library,
/// so it is for `WM_GETOBJECT`, with which a screen reader asks for the object of a window. `child` is the
/// number of the text in the window, or 0 for a window that is only this text.
pub fn mark_live(window: Handle, child: usize) -> bool {
    /// `IAccPropServices`, which gives a property to an object that has no place for it.
    #[repr(C)]
    struct Services {
        methods: *const [*const (); 7],
    }
    #[repr(C)]
    struct Property(Guid);
    type Create = unsafe extern "system" fn(&Guid, *const c_void, u32, &Guid, *mut *const Services) -> i32;
    type Set = unsafe extern "system" fn(*const Services, Handle, i32, u32, Property, Variant) -> i32;
    type Release = unsafe extern "system" fn(*const Services) -> u32;
    const CLASS: Guid = [0x0B, 0x35, 0xF8, 0xB5, 0x48, 5, 0xB1, 0x48, 0xA6, 0xEE, 0x88, 0xBD, 0, 0xB4, 0xA5, 0xE7];
    const IID: Guid = [0x76, 0xE7, 0x26, 0x6E, 0xF0, 4, 0x5D, 0x49, 0x80, 0xE4, 0x33, 0x30, 0x35, 0x2E, 0x31, 0x69];
    const LIVE_SETTING: Guid =
        [0x8E, 0xCD, 0x2B, 0xC1, 0x8E, 0x2A, 0x50, 0x49, 0x8A, 0xE7, 0x36, 0x25, 0x11, 0x1D, 0x58, 0xEB];
    const IN_PROCESS: u32 = 1;
    const POLITE: u32 = 1;
    let Some(create) = proc_address("ole32.dll", c"CoCreateInstance".as_ptr().cast()).filter(|_| start_com()) else {
        return false;
    };
    let mut services = ptr::null();
    unsafe {
        if transmute::<*const c_void, Create>(create)(&CLASS, ptr::null(), IN_PROCESS, &IID, &mut services) < 0 {
            return false;
        }
        let [_, _, release, _, _, _, set] = *(*services).methods;
        let set = transmute::<*const (), Set>(set);
        let code = set(services, window, OBJID_CLIENT, child as u32, Property(LIVE_SETTING), Variant::number(POLITE));
        transmute::<*const (), Release>(release)(services);
        code >= 0
    }
}

/// Added to the number of a text for its timer, because the windows have timers with lower numbers.
const TEXT_TIMERS: usize = 100;

/// Let a screen reader say a text that is new, while the user works with RamZero. This waits a moment:
/// when a menu closes, NVDA stops speaking and says first where the user is now.
pub fn say(window: Handle, child: usize) {
    const MOMENT_MS: u32 = 300;
    unsafe {
        SetTimer(window, TEXT_TIMERS + child, MOMENT_MS, say_now as *const c_void);
    }
}

unsafe extern "system" fn say_now(window: Handle, _: u32, timer: usize, _: u32) {
    const EVENT_LIVE_REGION: u32 = 0x8019;
    KillTimer(window, timer);
    if get_foreground_pid() == Some(std::process::id()) {
        NotifyWinEvent(EVENT_LIVE_REGION, window, OBJID_CLIENT, (timer - TEXT_TIMERS) as i32);
    }
}

/// Tell screen readers that something happened to a part.
pub fn notify(window: Handle, event: u32, index: Option<usize>) {
    if let Some(index) = index {
        unsafe {
            NotifyWinEvent(event, window, OBJID_CLIENT, index as i32 + 1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::winapi::from_wide_slice;
    use std::cell::Cell;

    thread_local! {
        static WINDOW: Cell<Handle> = const { Cell::new(ptr::null_mut()) };
    }

    static SAMPLE: Access = Access::new("Sample", || {
        let part = |name: &str, action: &'static str, state, area| {
            let (name, value) = (name.to_string(), action.to_string());
            Part { name, value, role: BUTTON, state, action, area, ..Part::default() }
        };
        let label = part("Label", "", 0, Rect::new(0, 0, 90, 20));
        let button = part("Button", "Press", FOCUSABLE | FOCUSED, Rect::new(50, 0, 90, 20));
        let window = WINDOW.get();
        (!window.is_null()).then(|| (window, vec![label, button]))
    });

    #[test]
    fn windows_knows_how_to_mark_a_live_text() {
        let (class, none) = (to_wide("STATIC"), ptr::null_mut());
        unsafe {
            let window = CreateWindowExW(0, class.as_ptr(), ptr::null(), 0, 0, 0, 9, 9, none, none, none, none);
            assert!(mark_live(window, 0) && mark_live(window, 19));
            DestroyWindow(window);
        }
    }

    #[test]
    fn each_method_is_where_windows_expects_it_and_answers_for_each_child() {
        type Text = unsafe extern "system" fn(&Access, Variant, *mut *const u16) -> i32;
        type Number = unsafe extern "system" fn(&Access, Variant, *mut Variant) -> i32;
        const WS_POPUP: u32 = 0x8000_0000;
        // A caller only fills the fields that count.
        let given = |child| Variant { unused: [u32::MAX; 3], ..Variant::number(child) };
        let text = |slot: usize, child: u32| unsafe {
            let mut out = ptr::null();
            let method = std::mem::transmute::<*const (), Text>(METHODS.0[slot]);
            let code = method(&SAMPLE, given(child), &mut out);
            let length = if out.is_null() { 0 } else { (0..).take_while(|&i| *out.add(i) != 0).count() };
            (code, if out.is_null() { String::new() } else { from_wide_slice(std::slice::from_raw_parts(out, length)) })
        };
        let number = |slot: usize, child: u32| unsafe {
            let mut out = Variant::number(99);
            let method = std::mem::transmute::<*const (), Number>(METHODS.0[slot]);
            (method(&SAMPLE, given(child), &mut out), out.value)
        };
        // Before there is a window, and after it is gone.
        assert_eq!((text(10, 1).0, number(13, 0).0), (E_INVALIDARG, E_INVALIDARG));
        let (class, none) = (to_wide("STATIC"), ptr::null_mut());
        let window = unsafe {
            CreateWindowExW(0, class.as_ptr(), ptr::null(), WS_POPUP, 10, 20, 100, 50, none, none, none, none)
        };
        WINDOW.set(window);

        let says = |text: &str| (OK, text.to_string());
        assert_eq!([0, 1, 2].map(|i| text(10, i)), ["Sample", "Label", "Button"].map(says));
        assert_eq!([text(11, 2), text(20, 2), text(20, 1)], [says("Press"), says("Press"), (NOTHING, String::new())]);
        assert_eq!([number(13, 0), number(13, 2)], [(OK, CLIENT), (OK, BUTTON)]);
        // The window does not have the focus, so its button does not have it either.
        assert_eq!([number(14, 1), number(14, 2)], [(OK, 0), (OK, FOCUSABLE)]);
        for wrong in [3, u32::MAX] {
            assert_eq!((text(10, wrong).0, number(14, wrong).0), (E_INVALIDARG, E_INVALIDARG));
        }
        unsafe {
            let at = |x, y| {
                let mut out = Variant::number(99);
                (hit_test(&SAMPLE, x, y, &mut out), out.kind, out.value)
            };
            // The button lies on the label.
            assert_eq!([at(15, 25), at(65, 25), at(15, 65)], [(OK, 3, 1), (OK, 3, 2), (OK, 3, 0)]);
            assert_eq!(at(500, 25).0, NOTHING);
            let mut place = [0; 4];
            let [x, y, width, height] = &mut place;
            assert_eq!(location(&SAMPLE, x, y, width, height, given(2)), OK);
            assert_eq!(place, [60, 20, 40, 20]);
            assert_eq!(METHODS.0[22], location as *const ());
            assert_eq!(METHODS.0[24], hit_test as *const ());
            // Only the button can be pressed. The window gets the message for it.
            assert_eq!([1, 2].map(|child| press(&SAMPLE, given(child))), [E_INVALIDARG, OK]);
            assert_eq!([1, 2].map(|child| select(&SAMPLE, 1, given(child))), [E_INVALIDARG, OK]);
            let mut message: Msg = std::mem::zeroed();
            for only_focus in [0, 1] {
                GetMessageW(&mut message, window, WM_APP_ACT, WM_APP_ACT);
                assert_eq!((message.w_param, message.l_param), (1, only_focus));
            }
            DestroyWindow(window);
        }
        WINDOW.set(ptr::null_mut());
    }
}
