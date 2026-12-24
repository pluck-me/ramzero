//! Theme, layout and GDI rendering of the compact grouped memory view.
//! The same `render` routine draws the live window and the `--screenshot-bmp` export.

use super::access::{self, Part};
use super::ffi::*;
use crate::winapi::to_wide;
use std::io::Write;
use std::path::Path;
use std::ptr;

/// Logical (96 DPI) client width of the main window.
pub const WIDTH: i32 = 336;
const PAD: i32 = 12;
const TOP: i32 = 10;
const HEADER_H: i32 = 19;
const ROW_H: i32 = 18;
const GROUP_GAP: i32 = 5;
const BUTTON_GAP: i32 = 5;
const BUTTON_H: i32 = 25;
const ARROW_W: i32 = 26;
const STATUS_GAP: i32 = 4;
const STATUS_H: i32 = 17;
const BOTTOM: i32 = 4;

#[inline]
pub const fn rgb(r: u8, g: u8, b: u8) -> u32 {
    (r as u32) | ((g as u32) << 8) | ((b as u32) << 16)
}

pub const COLOR_OK: u32 = rgb(0x00, 0x80, 0x40);
pub const COLOR_WARNING: u32 = rgb(0xFF, 0x80, 0x40);
pub const COLOR_DANGER: u32 = rgb(0xEC, 0x1C, 0x24);

/// Scale a 96-DPI logical length to device pixels.
#[inline]
pub fn scale(value: i32, dpi: u32) -> i32 {
    ((i64::from(value) * i64::from(dpi) + 48) / 96) as i32
}

#[derive(Clone, Copy)]
pub struct Theme {
    pub bg: u32,
    pub strip: u32,
    pub line: u32,
    pub text: u32,
    pub dim: u32,
    pub warning: u32,
    pub danger: u32,
    pub button: u32,
    pub button_hot: u32,
    pub button_down: u32,
    pub button_border: u32,
    /// All that one sees of an empty check box.
    pub check_border: u32,
    pub button_text: u32,
    /// Text on `button_hot` and `button_down`.
    pub hot_text: u32,
    pub hot_dim: u32,
}

impl Theme {
    pub const DARK: Theme = Theme {
        bg: rgb(0x1F, 0x1F, 0x1F),
        strip: rgb(0x26, 0x26, 0x26),
        line: rgb(0x36, 0x36, 0x36),
        text: rgb(0xF0, 0xF0, 0xF0),
        dim: rgb(0x9A, 0x9A, 0x9A),
        warning: COLOR_WARNING,
        danger: rgb(0xF4, 0x43, 0x4A),
        button: rgb(0x26, 0x26, 0x26),
        button_hot: rgb(0x36, 0x36, 0x36),
        button_down: rgb(0x2C, 0x2C, 0x2C),
        button_border: rgb(0x5A, 0x5A, 0x5A),
        check_border: rgb(0x9A, 0x9A, 0x9A),
        button_text: rgb(0xF0, 0xF0, 0xF0),
        hot_text: rgb(0xF0, 0xF0, 0xF0),
        hot_dim: rgb(0xA4, 0xA4, 0xA4),
    };

    pub const LIGHT: Theme = Theme {
        bg: rgb(0xFF, 0xFF, 0xFF),
        strip: rgb(0xF3, 0xF3, 0xF3),
        line: rgb(0xE0, 0xE0, 0xE0),
        text: rgb(0x1A, 0x1A, 0x1A),
        dim: rgb(0x6B, 0x6B, 0x6B),
        warning: rgb(0xC0, 0x50, 0x00),
        danger: rgb(0xE0, 0x1B, 0x22),
        button: rgb(0xF3, 0xF3, 0xF3),
        button_hot: rgb(0xE5, 0xF1, 0xFB),
        button_down: rgb(0xCC, 0xE4, 0xF7),
        button_border: rgb(0xC4, 0xC4, 0xC4),
        check_border: rgb(0x6B, 0x6B, 0x6B),
        button_text: rgb(0x1A, 0x1A, 0x1A),
        hot_text: rgb(0x1A, 0x1A, 0x1A),
        hot_dim: rgb(0x6B, 0x6B, 0x6B),
    };

    pub fn of(dark: bool) -> Theme {
        Self::choose(dark, contrast())
    }

    /// A contrast theme replaces all colors of the app. Its link color marks a high usage, because
    /// it is the only other one that is readable on the background.
    pub fn choose(dark: bool, contrast: Option<Contrast>) -> Theme {
        match contrast {
            Some(user) => Theme {
                bg: user.window,
                strip: user.window,
                line: user.text,
                text: user.text,
                dim: user.text,
                warning: user.link,
                danger: user.link,
                button: user.button,
                button_hot: user.selected,
                button_down: user.selected,
                button_border: user.button_text,
                check_border: user.button_text,
                button_text: user.button_text,
                hot_text: user.selected_text,
                hot_dim: user.selected_text,
            },
            None if dark => Theme::DARK,
            None => Theme::LIGHT,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Level {
    #[default]
    Normal,
    Warning,
    Danger,
}

impl Level {
    pub fn of(percent: f64, warning: f64, danger: f64) -> Self {
        if percent >= danger {
            Self::Danger
        } else if percent >= warning {
            Self::Warning
        } else {
            Self::Normal
        }
    }
}

pub struct Row {
    pub label: &'static str,
    pub value: String,
}

pub struct Group {
    pub title: &'static str,
    pub level: Level,
    pub collapsed: bool,
    pub rows: Vec<Row>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Hit {
    #[default]
    None,
    Header(usize),
    Button,
    Arrow,
    Status,
    /// A row of the settings window, and the key that does the same as a press.
    Row(usize, usize),
}

/// Everything needed to draw one frame.
pub struct View {
    pub theme: Theme,
    pub groups: Vec<Group>,
    pub button: &'static str,
    /// Draw the UAC shield next to the button caption (process is not elevated).
    pub shield: bool,
    pub status: String,
    /// A click on the status line shows more.
    pub status_opens: bool,
    pub hover: Hit,
    pub pressed: Hit,
    /// The part that Space and Enter press.
    pub focus: Hit,
    /// Draw a frame around it, because the user works with the keyboard.
    pub shows_focus: bool,
}

impl View {
    /// The same frame in words.
    pub fn parts(&self, layout: &Layout) -> Vec<Part> {
        let mut parts = Vec::with_capacity(20);
        let mut add = |hit, name: &str, value: &str, action: &'static str, area| {
            let (role, mut state) =
                if action.is_empty() { (access::TEXT, 0) } else { (access::BUTTON, access::FOCUSABLE) };
            if hit == self.focus {
                state |= access::FOCUSED;
            }
            parts.push(Part { name: name.to_string(), value: value.to_string(), role, state, action, area, hit });
        };
        for (i, group) in self.groups.iter().enumerate() {
            let (value, action) = if group.collapsed { ("collapsed", "Expand") } else { ("expanded", "Collapse") };
            add(Hit::Header(i), group.title, value, action, layout.headers[i]);
            for (row, &area) in group.rows.iter().zip(&layout.rows[i]) {
                add(Hit::None, &format!("{}: {}", row.label, row.value), "", "", area);
            }
        }
        add(Hit::Button, self.button, "", "Press", layout.button);
        add(Hit::Arrow, "Clean once with another preset or area", "", "Open", layout.arrow);
        let (hit, action) = if self.status_opens { (Hit::Status, "Press") } else { (Hit::None, "") };
        add(hit, &self.status, "", action, layout.status);
        parts
    }
}

pub struct Layout {
    pub width: i32,
    pub height: i32,
    pub list: Rect,
    pub headers: Vec<Rect>,
    pub rows: Vec<Vec<Rect>>,
    pub button: Rect,
    pub arrow: Rect,
    pub status: Rect,
}

impl Layout {
    /// `groups` is `(row_count, collapsed)` per group. The window height does not depend on
    /// collapsed state, matching the fixed-size list of the classic layout.
    pub fn new(groups: &[(usize, bool)], dpi: u32) -> Self {
        let s = |v| scale(v, dpi);
        let width = s(WIDTH);
        let (left, right) = (s(PAD), width - s(PAD));
        let full: i32 = groups
            .iter()
            .map(|&(n, _)| HEADER_H + ROW_H * n as i32 + GROUP_GAP)
            .sum();
        let list = Rect::new(left, s(TOP), right, s(TOP + full));

        let mut y = TOP;
        let mut headers = Vec::with_capacity(groups.len());
        let mut rows = Vec::with_capacity(groups.len());
        for &(count, collapsed) in groups {
            headers.push(Rect::new(left, s(y), right, s(y + HEADER_H)));
            y += HEADER_H;
            let mut group_rows = Vec::new();
            if !collapsed {
                for _ in 0..count {
                    group_rows.push(Rect::new(left, s(y), right, s(y + ROW_H)));
                    y += ROW_H;
                }
            }
            rows.push(group_rows);
            y += GROUP_GAP;
        }

        let button_top = TOP + full + BUTTON_GAP;
        let button = Rect::new(left, s(button_top), right, s(button_top + BUTTON_H));
        let arrow = Rect::new(right - s(ARROW_W), button.top, right, button.bottom);
        let status_top = button_top + BUTTON_H + STATUS_GAP;
        let status = Rect::new(left, s(status_top), right, s(status_top + STATUS_H));

        Self {
            width,
            height: s(status_top + STATUS_H + BOTTOM),
            list,
            headers,
            rows,
            button,
            arrow,
            status,
        }
    }

    pub fn for_view(view: &View, dpi: u32) -> Self {
        let shape: Vec<(usize, bool)> = view
            .groups
            .iter()
            .map(|g| (g.rows.len(), g.collapsed))
            .collect();
        Self::new(&shape, dpi)
    }

    pub fn hit(&self, x: i32, y: i32) -> Hit {
        if self.arrow.contains(x, y) {
            Hit::Arrow
        } else if self.button.contains(x, y) {
            Hit::Button
        } else if self.status.contains(x, y) {
            Hit::Status
        } else {
            self.headers
                .iter()
                .position(|r| r.contains(x, y))
                .map_or(Hit::None, Hit::Header)
        }
    }
}

/// GDI fonts for one DPI.
pub struct Fonts {
    pub dpi: u32,
    pub text: Handle,
    pub small: Handle,
}

impl Fonts {
    pub fn new(dpi: u32) -> Self {
        Self {
            dpi,
            text: create_font("Segoe UI", -scale(12, dpi), 400),
            small: create_font("Segoe UI", -scale(11, dpi), 400),
        }
    }
}

impl Drop for Fonts {
    fn drop(&mut self) {
        unsafe {
            DeleteObject(self.text);
            DeleteObject(self.small);
        }
    }
}

pub fn create_font(face: &str, height: i32, weight: i32) -> Handle {
    const DEFAULT_CHARSET: u32 = 1;
    const CLEARTYPE_QUALITY: u32 = 5;
    let face = to_wide(face);
    unsafe {
        CreateFontW(
            height,
            0,
            0,
            0,
            weight,
            0,
            0,
            0,
            DEFAULT_CHARSET,
            0,
            0,
            CLEARTYPE_QUALITY,
            0,
            face.as_ptr(),
        )
    }
}

pub fn fill(hdc: Handle, rect: Rect, color: u32) {
    unsafe {
        let brush = CreateSolidBrush(color);
        FillRect(hdc, &rect, brush);
        DeleteObject(brush);
    }
}

/// 1px-per-DPI-step outline drawn with filled rectangles.
pub fn frame(hdc: Handle, r: Rect, color: u32, t: i32) {
    fill(hdc, Rect::new(r.left, r.top, r.right, r.top + t), color);
    fill(hdc, Rect::new(r.left, r.bottom - t, r.right, r.bottom), color);
    fill(hdc, Rect::new(r.left, r.top, r.left + t, r.bottom), color);
    fill(hdc, Rect::new(r.right - t, r.top, r.right, r.bottom), color);
}

pub fn text(hdc: Handle, value: &str, mut rect: Rect, color: u32, format: u32) {
    let wide = to_wide(value);
    unsafe {
        SetTextColor(hdc, color);
        DrawTextW(
            hdc,
            wide.as_ptr(),
            -1,
            &mut rect,
            format | DT_SINGLELINE | DT_VCENTER | DT_NOPREFIX,
        );
    }
}

pub fn text_width(hdc: Handle, value: &str) -> i32 {
    let wide = to_wide(value);
    let mut rect = Rect::default();
    unsafe {
        DrawTextW(
            hdc,
            wide.as_ptr(),
            -1,
            &mut rect,
            DT_CALCRECT | DT_SINGLELINE | DT_NOPREFIX,
        );
    }
    rect.right - rect.left
}

/// Small filled triangle pointing down (or up), centred on (`cx`, `cy`).
pub fn triangle(hdc: Handle, cx: i32, cy: i32, half: i32, up: bool, color: u32) {
    for i in 0..=half {
        let w = if up { i } else { half - i };
        let y = cy - half / 2 + i;
        fill(hdc, Rect::new(cx - w, y, cx + w + 1, y + 1), color);
    }
}

pub fn render(hdc: Handle, view: &View, layout: &Layout, fonts: &Fonts) {
    let theme = view.theme;
    let dpi = fonts.dpi;
    let s = |v| scale(v, dpi);
    let line = s(1).max(1);
    let center = layout.width / 2;

    fill(hdc, Rect::new(0, 0, layout.width, layout.height), theme.bg);
    let old = unsafe {
        SetBkMode(hdc, TRANSPARENT);
        SelectObject(hdc, fonts.text)
    };

    for &header in &layout.headers {
        fill(hdc, header, theme.strip);
    }

    // The two column rules of the classic list view: centre divider and right edge.
    let list = layout.list;
    fill(
        hdc,
        Rect::new(center, list.top, center + line, list.bottom),
        theme.line,
    );
    fill(
        hdc,
        Rect::new(list.right - line, list.top, list.right, list.bottom),
        theme.line,
    );

    for (i, group) in view.groups.iter().enumerate() {
        let header = layout.headers[i];
        let title = Rect::new(header.left + s(8), header.top, center - s(2), header.bottom);
        text(hdc, group.title, title, theme.text, DT_LEFT | DT_NOCLIP);
        if group.collapsed || view.hover == Hit::Header(i) {
            triangle(
                hdc,
                header.right - s(11),
                (header.top + header.bottom) / 2,
                s(4),
                !group.collapsed,
                theme.dim,
            );
        }

        let color = match group.level {
            Level::Normal => theme.text,
            Level::Warning => theme.warning,
            Level::Danger => theme.danger,
        };
        for (row, r) in group.rows.iter().zip(&layout.rows[i]) {
            let label = Rect::new(r.left, r.top, center - s(7), r.bottom);
            let value = Rect::new(center + s(8), r.top, r.right - s(4), r.bottom);
            text(hdc, row.label, label, color, DT_RIGHT);
            text(hdc, &row.value, value, color, DT_LEFT | DT_END_ELLIPSIS);
        }
    }

    // Split button.
    let button = layout.button;
    let arrow = layout.arrow;
    let face = |hit: Hit| {
        if view.pressed == hit {
            theme.button_down
        } else if view.hover == hit {
            theme.button_hot
        } else {
            theme.button
        }
    };
    let ink = |hit: Hit| if view.pressed == hit || view.hover == hit { theme.hot_text } else { theme.button_text };
    fill(
        hdc,
        Rect::new(button.left, button.top, arrow.left, button.bottom),
        face(Hit::Button),
    );
    fill(hdc, arrow, face(Hit::Arrow));
    frame(hdc, button, theme.button_border, line);
    fill(
        hdc,
        Rect::new(arrow.left, button.top + s(4), arrow.left + line, button.bottom - s(4)),
        theme.button_border,
    );
    triangle(
        hdc,
        (arrow.left + arrow.right) / 2,
        (arrow.top + arrow.bottom) / 2,
        s(4),
        false,
        ink(Hit::Arrow),
    );

    let caption_area = Rect::new(button.left, button.top, arrow.left, button.bottom);
    let shield = if view.shield { s(14) } else { 0 };
    let gap = if view.shield { s(6) } else { 0 };
    let total = shield + gap + text_width(hdc, view.button);
    let x = (caption_area.left + caption_area.right - total) / 2;
    if view.shield {
        const IDI_SHIELD: usize = 32518;
        const IMAGE_ICON: u32 = 1;
        const LR_SHARED: u32 = 0x8000;
        const DI_NORMAL: u32 = 3;
        unsafe {
            let icon = LoadImageW(
                ptr::null_mut(),
                IDI_SHIELD,
                IMAGE_ICON,
                shield,
                shield,
                LR_SHARED,
            );
            if !icon.is_null() {
                let y = (button.top + button.bottom - shield) / 2;
                DrawIconEx(hdc, x, y, icon, shield, shield, 0, ptr::null_mut(), DI_NORMAL);
            }
        }
    }
    text(
        hdc,
        view.button,
        Rect::new(x + shield + gap, button.top, arrow.left, button.bottom),
        ink(Hit::Button),
        DT_LEFT,
    );

    unsafe {
        SelectObject(hdc, fonts.small);
    }
    text(
        hdc,
        &view.status,
        layout.status,
        if view.hover == Hit::Status { theme.text } else { theme.dim },
        DT_CENTER | DT_END_ELLIPSIS,
    );
    // The caller deletes the fonts, so none may stay selected.
    unsafe {
        SelectObject(hdc, old);
    }
    if view.shows_focus {
        let inside = |r: Rect| Rect::new(r.left + s(3), r.top + s(3), r.right - s(3), r.bottom - s(3));
        let area = match view.focus {
            Hit::Header(i) => layout.headers.get(i).copied(),
            Hit::Button => Some(inside(caption_area)),
            Hit::Arrow => Some(inside(arrow)),
            Hit::Status => Some(layout.status),
            Hit::Row(..) | Hit::None => None,
        };
        if let Some(area) = area {
            frame(hdc, area, theme.dim, line);
        }
    }
}

/// Top-down 32bpp DIB section selected into its own memory DC.
pub struct Canvas {
    pub dc: Handle,
    pub bitmap: Handle,
    old: Handle,
    bits: *mut u32,
    pub width: i32,
    pub height: i32,
}

impl Canvas {
    pub fn new(width: i32, height: i32) -> Option<Self> {
        let header = BitmapInfoHeader {
            size: std::mem::size_of::<BitmapInfoHeader>() as u32,
            width,
            height: -height,
            planes: 1,
            bit_count: 32,
            compression: 0,
            size_image: 0,
            x_ppm: 0,
            y_ppm: 0,
            clr_used: 0,
            clr_important: 0,
        };
        unsafe {
            let dc = CreateCompatibleDC(ptr::null_mut());
            if dc.is_null() {
                return None;
            }
            let mut bits = ptr::null_mut();
            let bitmap = CreateDIBSection(dc, &header, 0, &mut bits, ptr::null_mut(), 0);
            if bitmap.is_null() || bits.is_null() {
                DeleteObject(bitmap);
                DeleteDC(dc);
                return None;
            }
            let old = SelectObject(dc, bitmap);
            Some(Self {
                dc,
                bitmap,
                old,
                bits: bits.cast(),
                width,
                height,
            })
        }
    }

    /// Take the bitmap out of the DC so another GDI call may use it. Drawing is over after this.
    pub fn deselect(&mut self) -> Handle {
        unsafe {
            SelectObject(self.dc, self.old);
        }
        self.bitmap
    }

    /// Pixels as `0xAARRGGBB`, top row first.
    pub fn pixels(&mut self) -> &mut [u32] {
        unsafe {
            GdiFlush();
            std::slice::from_raw_parts_mut(self.bits, (self.width * self.height) as usize)
        }
    }

    /// Write the canvas as a 24bpp bottom-up BMP file.
    pub fn save_bmp(&mut self, path: &Path) -> std::io::Result<()> {
        let (w, h) = (self.width as usize, self.height as usize);
        let stride = (w * 3 + 3) & !3;
        let data_len = stride * h;
        let mut out = Vec::with_capacity(54 + data_len);
        out.extend_from_slice(b"BM");
        out.extend_from_slice(&((54 + data_len) as u32).to_le_bytes());
        out.extend_from_slice(&[0; 4]);
        out.extend_from_slice(&54u32.to_le_bytes());
        out.extend_from_slice(&40u32.to_le_bytes());
        out.extend_from_slice(&self.width.to_le_bytes());
        out.extend_from_slice(&self.height.to_le_bytes());
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&24u16.to_le_bytes());
        out.extend_from_slice(&[0; 4]);
        out.extend_from_slice(&(data_len as u32).to_le_bytes());
        out.extend_from_slice(&[0; 16]);

        let pixels = self.pixels();
        for y in (0..h).rev() {
            let start = out.len();
            for &p in &pixels[y * w..(y + 1) * w] {
                out.extend_from_slice(&p.to_le_bytes()[..3]);
            }
            out.resize(start + stride, 0);
        }
        std::fs::File::create(path)?.write_all(&out)
    }
}

impl Drop for Canvas {
    fn drop(&mut self) {
        unsafe {
            SelectObject(self.dc, self.old);
            DeleteObject(self.bitmap);
            DeleteDC(self.dc);
        }
    }
}

/// Double-buffered `WM_PAINT`: `draw` renders into an off-screen bitmap that is blitted once.
pub fn paint_buffered(hwnd: Handle, draw: &mut dyn FnMut(Handle)) {
    unsafe {
        let mut ps: PaintStruct = std::mem::zeroed();
        let hdc = BeginPaint(hwnd, &mut ps);
        let mut client = Rect::default();
        GetClientRect(hwnd, &mut client);
        let mem = CreateCompatibleDC(hdc);
        let bitmap = CreateCompatibleBitmap(hdc, client.right, client.bottom);
        if mem.is_null() || bitmap.is_null() {
            // Out of GDI memory: flicker beats a black window.
            draw(hdc);
        } else {
            let old = SelectObject(mem, bitmap);
            draw(mem);
            BitBlt(hdc, 0, 0, client.right, client.bottom, mem, 0, 0, SRCCOPY);
            SelectObject(mem, old);
        }
        DeleteObject(bitmap);
        DeleteDC(mem);
        EndPaint(hwnd, &ps);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const fn contrast_theme(colors: [u32; 7]) -> Contrast {
        const fn color(hex: u32) -> u32 {
            rgb((hex >> 16) as u8, (hex >> 8) as u8, hex as u8)
        }
        let [window, text, selected, selected_text, button, button_text, link] = colors;
        Contrast {
            window: color(window),
            text: color(text),
            selected: color(selected),
            selected_text: color(selected_text),
            button: color(button),
            button_text: color(button_text),
            link: color(link),
        }
    }

    /// Night sky, Desert, Dusk and Aquatic of Windows 11.
    const CONTRAST_THEMES: [Contrast; 4] = [
        contrast_theme([0x000000, 0xFFFFFF, 0xD6B4FD, 0x2B2B2B, 0x000000, 0xFFEE32, 0x8080FF]),
        contrast_theme([0xFFFAEF, 0x3D3D3D, 0x903909, 0xFFF5E3, 0xFFFAEF, 0x202020, 0x1C5E75]),
        contrast_theme([0x2D3236, 0xFFFFFF, 0xA1BFDE, 0x212D3B, 0x2D3236, 0xB6F6F0, 0x70EBDE]),
        contrast_theme([0x202020, 0xFFFFFF, 0x8EE3F0, 0x263B50, 0x202020, 0xFFFFFF, 0x75E9FC]),
    ];

    #[test]
    fn layout_is_stable_across_collapse_and_hit_tests() {
        let open = Layout::new(&[(3, false); 4], 96);
        let collapsed = Layout::new(&[(3, true), (3, false), (3, false), (3, false)], 96);
        assert_eq!(open.width, 336);
        assert_eq!(open.height, collapsed.height);
        assert!(collapsed.rows[0].is_empty());
        assert_eq!(open.headers[1].top - collapsed.headers[1].top, 3 * ROW_H);

        let h = open.headers[2];
        assert_eq!(open.hit(h.left + 1, h.top + 1), Hit::Header(2));
        assert_eq!(open.hit(open.button.left + 1, open.button.top + 1), Hit::Button);
        assert_eq!(open.hit(open.arrow.left + 1, open.arrow.top + 1), Hit::Arrow);
        assert_eq!(open.hit(open.status.left + 1, open.status.top + 1), Hit::Status);
        assert_eq!(open.hit(1, 1), Hit::None);
        assert!(open.status.bottom <= open.height);

        let hidpi = Layout::new(&[(3, false); 4], 192);
        assert_eq!(hidpi.width, 672);
        assert_eq!(hidpi.height, open.height * 2);
    }

    #[test]
    fn pointer_and_keyboard_show_where_they_are() {
        let drawn = |hover, focus| {
            let view = View {
                theme: Theme::DARK,
                groups: Vec::new(),
                button: "",
                shield: false,
                status: "status".to_string(),
                status_opens: true,
                hover,
                pressed: Hit::None,
                focus,
                shows_focus: focus != Hit::None,
            };
            let layout = Layout::for_view(&view, 96);
            let mut canvas = Canvas::new(layout.width, layout.height).unwrap();
            render(canvas.dc, &view, &layout, &Fonts::new(96));
            canvas.pixels().to_vec()
        };
        let plain = drawn(Hit::None, Hit::None);
        assert!(drawn(Hit::Status, Hit::None) != plain);
        for focus in [Hit::Button, Hit::Arrow, Hit::Status] {
            assert!(drawn(Hit::None, focus) != plain, "{focus:?}");
        }
    }

    #[test]
    fn rendering_frames_releases_every_gdi_object() {
        let view = View {
            theme: Theme::DARK,
            groups: vec![Group {
                title: "Physical memory",
                level: Level::Danger,
                collapsed: false,
                rows: vec![Row {
                    label: "Usage",
                    value: "93.0%".to_string(),
                }],
            }],
            button: "Clean memory",
            shield: true,
            status: "status".to_string(),
            status_opens: true,
            hover: Hit::Header(0),
            pressed: Hit::Button,
            focus: Hit::Button,
            shows_focus: true,
        };
        let frame = |dpi| {
            let fonts = Fonts::new(dpi);
            let layout = Layout::for_view(&view, dpi);
            let canvas = Canvas::new(layout.width, layout.height).unwrap();
            render(canvas.dc, &view, &layout, &fonts);
        };
        frame(96); // Loads the shared shield icon.
        let before = gui_object_count();
        for i in 0..100 {
            frame([96, 144, 192][i % 3]);
        }
        // Tests run in parallel, so other tests may hold a few objects of their own.
        assert!(gui_object_count() < before + 50);
    }

    #[test]
    fn every_text_is_readable_in_every_theme() {
        // Contrast as in WCAG 2, where text needs 4.5 and a check box 3.
        let luminance = |color: u32| {
            let channel = |shift: u32| {
                let c = f64::from(color >> shift & 0xFF) / 255.0;
                if c <= 0.04045 { c / 12.92 } else { ((c + 0.055) / 1.055).powf(2.4) }
            };
            0.2126 * channel(0) + 0.7152 * channel(8) + 0.0722 * channel(16)
        };
        let of_the_user = CONTRAST_THEMES.map(|user| Theme::choose(true, Some(user)));
        for (i, theme) in [Theme::DARK, Theme::LIGHT].into_iter().chain(of_the_user).enumerate() {
            for (text, back) in [
                (theme.text, theme.bg),
                (theme.text, theme.strip),
                (theme.dim, theme.bg),
                (theme.warning, theme.bg),
                (theme.danger, theme.bg),
                (theme.button_text, theme.button),
                (theme.hot_text, theme.button_hot),
                (theme.hot_text, theme.button_down),
                (theme.hot_dim, theme.button_hot),
                (theme.check_border, theme.bg),
                (theme.check_border, theme.button),
            ] {
                let (a, b) = (luminance(text), luminance(back));
                let contrast = (a.max(b) + 0.05) / (a.min(b) + 0.05);
                assert!(contrast >= 4.5, "theme {i}: {contrast:.2} for {text:06x} on {back:06x}");
            }
        }
    }

    #[test]
    fn levels_follow_thresholds() {
        assert_eq!(Level::of(69.9, 70.0, 90.0), Level::Normal);
        assert_eq!(Level::of(70.0, 70.0, 90.0), Level::Warning);
        assert_eq!(Level::of(90.0, 70.0, 90.0), Level::Danger);
    }
}
