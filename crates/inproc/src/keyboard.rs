//! Keyboard modifiers forwarded to an intercepted window. State changes
//! run on its own UI thread, so `GetKeyState` agrees with the key messages
//! without sending global input or changing another thread's keyboard.

use std::cell::RefCell;
use std::collections::HashMap;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};

use windows_sys::Win32::Foundation::HWND;
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{GetKeyboardState, SetKeyboardState};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    DispatchMessageW, MSG, PM_REMOVE, PeekMessageW, PostMessageW, TranslateMessage, WM_CHAR,
    WM_DEADCHAR, WM_KEYDOWN, WM_KEYUP, WM_KILLFOCUS, WM_NCDESTROY, WM_SYSCHAR, WM_SYSDEADCHAR,
    WM_SYSKEYDOWN, WM_SYSKEYUP,
};

use crate::message::Message;
use crate::window::Window;

const SIDES: [usize; 6] = [0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5];
const AGGREGATES: [usize; 3] = [0x10, 0x11, 0x12];

thread_local! {
    // Only this UI thread's intercepted windows contribute held modifiers.
    static HELD: RefCell<HashMap<u32, u8>> = RefCell::new(HashMap::new());
}

fn release_message() -> u32 {
    static ID: OnceLock<u32> = OnceLock::new();
    *ID.get_or_init(|| crate::message::register("civ3-renderer/release-forwarded-modifiers/v1"))
}

/// Queues release of this window's held modifiers on its owning UI thread.
/// Use when the separate viewer loses focus; the hidden game's window may
/// receive no native focus-loss message. Queue order preserves prior input.
/// An unintercepted window is rejected without changing keyboard state.
pub fn release(window: Window) -> bool {
    crate::message::is_intercepted(window)
        && release_message() != 0
        && window.post_message(release_message(), 0)
}

const KEY_DOWN: usize = 1 << 16;
const CHARACTER: usize = 1 << 17;

fn forwarded_message() -> u32 {
    static ID: OnceLock<u32> = OnceLock::new();
    *ID.get_or_init(|| crate::message::register("civ3-renderer/ordered-forwarded-key/v1"))
}

/// The message a forwarded key or character is posted as (0 if it could
/// not be registered). A pump that takes only keyboard messages
/// (`WM_KEYDOWN..=WM_SYSDEADCHAR`, as a game's modal loop may) must take
/// these too: a forwarded key is never posted as `WM_KEYDOWN`, and left in
/// the queue it would reach whatever loop takes everything next.
pub fn forwarded_key_message() -> u32 {
    forwarded_message()
}

fn post(window: Window, wparam: usize, lparam: isize) -> bool {
    let id = forwarded_message();
    if id == 0 || !crate::message::is_intercepted(window) {
        return false;
    }
    // SAFETY: plain key values, copied into this process-owned window's
    // queue. No user input is injected into the desktop or another process.
    unsafe { PostMessageW(window.handle() as usize as HWND, id, wparam, lparam) != 0 }
}

pub(crate) fn post_key(window: Window, vk: u32, down: bool, lparam: isize) -> bool {
    vk <= 0xff
        && post(
            window,
            vk as usize | if down { KEY_DOWN } else { 0 },
            lparam,
        )
}

pub(crate) fn post_char(window: Window, unit: u16) -> bool {
    post(window, unit as usize | CHARACTER, 1)
}

/// Forwarded keys use an ordinary posted envelope so the game's outer
/// message loop cannot translate them ahead of the modifier state. Each
/// key and its translated characters finish before later queued keyups.
/// Typed text uses the same envelope to retain its place among keys.
pub(crate) fn dispatch_forwarded(message: Message) -> bool {
    let id = forwarded_message();
    if id == 0 || message.id != id {
        return false;
    }
    let character = message.wparam & CHARACTER != 0;
    let down = message.wparam & KEY_DOWN != 0;
    let id = if character {
        WM_CHAR
    } else if down {
        WM_KEYDOWN
    } else {
        WM_KEYUP
    };
    let key = Message {
        id,
        wparam: message.wparam & 0xffff,
        ..message
    };
    let mut native = MSG {
        hwnd: message.window.handle() as usize as HWND,
        message: key.id,
        wParam: key.wparam,
        lParam: key.lparam,
        ..Default::default()
    };
    if !character {
        // In particular, Shift/Ctrl/Alt is already correct when the system
        // translates this key. Dispatch below also retains native key
        // observation and the usual interceptor/original procedure chain.
        observe(key);
        unsafe {
            TranslateMessage(&native);
        }
    }
    unsafe {
        DispatchMessageW(&native);
    }
    if !character && down {
        // These two ranges deliberately skip WM_SYSKEYDOWN/WM_SYSKEYUP,
        // which lie between WM_DEADCHAR and WM_SYSCHAR numerically. Limit
        // draining to this owned window, leaving other windows' input alone.
        for (first, last) in [(WM_CHAR, WM_DEADCHAR), (WM_SYSCHAR, WM_SYSDEADCHAR)] {
            unsafe {
                while PeekMessageW(
                    &mut native,
                    message.window.handle() as usize as HWND,
                    first,
                    last,
                    PM_REMOVE,
                ) != 0
                {
                    DispatchMessageW(&native);
                }
            }
        }
    }
    true
}

fn side(vk: usize, lparam: isize) -> Option<usize> {
    match vk {
        0x10 => Some(if (lparam >> 16) & 0xff == 0x36 { 1 } else { 0 }),
        0x11 => Some(if lparam & (1 << 24) != 0 { 3 } else { 2 }),
        0x12 => Some(if lparam & (1 << 24) != 0 { 5 } else { 4 }),
        0xA0..=0xA5 => Some(vk - 0xA0),
        _ => None,
    }
}

fn set_down(state: &mut [u8; 256], vk: usize, down: bool) {
    state[vk] = state[vk] & 0x7f | if down { 0x80 } else { 0 };
}

/// Called only by the registered interceptor, before its handler and the
/// original WNDPROC. The OS calls both on the window's owning UI thread.
pub(crate) fn observe(message: Message) -> bool {
    let key = match message.id {
        WM_KEYDOWN | WM_SYSKEYDOWN => Some(true),
        WM_KEYUP | WM_SYSKEYUP => Some(false),
        _ => None,
    };
    let private = release_message();
    let explicit_release = private != 0 && message.id == private;
    let releasing = matches!(message.id, WM_KILLFOCUS | WM_NCDESTROY) || explicit_release;
    if key.is_none() && !releasing {
        return false;
    }
    let mut state = [0; 256];
    // SAFETY: these read and write this calling UI thread's 256-byte key
    // state only. No global/physical input or other thread is modified.
    if unsafe { GetKeyboardState(state.as_mut_ptr()) } == 0 {
        return explicit_release;
    }
    let _ = HELD.try_with(|held| {
        let Ok(mut held) = held.try_borrow_mut() else {
            return;
        };
        let window = message.window.handle();
        let mut changed = if releasing {
            held.remove(&window).unwrap_or(0)
        } else {
            0
        };
        if let Some(down) = key {
            if let Some(side) = side(message.wparam, message.lparam) {
                let mask = 1 << side;
                let owned = held.entry(window).or_default();
                if down {
                    *owned |= mask;
                } else {
                    *owned &= !mask;
                }
                changed |= mask;
                if *owned == 0 {
                    held.remove(&window);
                }
            }
        }
        let active = held.values().fold(0, |all, &mask| all | mask);
        for (i, &vk) in SIDES.iter().enumerate() {
            if (active | changed) & (1 << i) != 0 {
                set_down(&mut state, vk, active & (1 << i) != 0);
            }
        }
        for (i, &vk) in AGGREGATES.iter().enumerate() {
            if (active | changed) & (3 << (2 * i)) != 0 {
                let down = (state[SIDES[2 * i]] | state[SIDES[2 * i + 1]]) & 0x80 != 0;
                set_down(&mut state, vk, down);
            }
        }
        if active | changed != 0 && unsafe { SetKeyboardState(state.as_ptr()) } == 0 {
            log::warn!("could not synchronize forwarded keyboard modifiers");
        }
    });
    explicit_release
}

/// The modifier sides ([`SIDES`] bits) forwarded keys hold now on the
/// calling UI thread, as it dispatched them.
fn forwarded() -> u32 {
    HELD.try_with(|held| {
        held.try_borrow()
            .map_or(0, |held| held.values().fold(0, |all, &mask| all | u32::from(mask)))
    })
    .unwrap_or(0)
}

/// Whether forwarded keys (sides `held`) hold modifier `vk` (either side,
/// or one side): what `GetAsyncKeyState` must add to the system's answer.
/// The keys come from another window (the viewer's, which may not be the
/// system's at all), so the system's asynchronous state never sees them;
/// only the thread state ([`observe`]) does.
fn forwarded_down(held: u32, vk: u32) -> bool {
    let mask = match vk {
        0x10..=0x12 => 3 << (2 * (vk - 0x10)),
        0xA0..=0xA5 => 1 << (vk - 0xA0),
        _ => 0,
    };
    held & mask != 0
}

crate::stdcall_hook! {
    /// `SHORT GetAsyncKeyState(int)`.
    mod get_async_key_state(vk) -> i32;
}

/// Packed `(slot_addr << 32) | trampoline_addr` while [`AsyncKeyHook`] is live
/// (including after `std::mem::forget`); 0 when not installed.
static ASYNC_KEY_PATCH: AtomicU64 = AtomicU64::new(0);

/// A redirected `GetAsyncKeyState` import; restored when dropped.
pub struct AsyncKeyHook(get_async_key_state::Installed);

impl AsyncKeyHook {
    /// The IAT slot patched by this hook.
    pub fn slot(&self) -> Option<crate::mem::Ptr32<u32>> {
        self.0.patch_address().map(crate::mem::Ptr32::new)
    }

    /// The trampoline address written into the IAT slot.
    pub fn trampoline_address(&self) -> Option<u32> {
        self.0
            .patched_bytes()
            .and_then(|b| b.try_into().ok())
            .map(u32::from_le_bytes)
    }

    /// Re-writes this hook's IAT slot after an external memory restore (such
    /// as C3X's `.rdata` snapshot restore on scenario load).
    pub fn reapply(&self) -> Result<(), crate::hook::HookError> {
        self.0.reapply()
    }

    /// Mirrors this hook's patched IAT slot into a `.rdata` snapshot buffer
    /// covering `[rdata_base, rdata_base + rdata_size)`. Returns `Ok(true)` if
    /// the slot lies inside the region and was written into `snapshot_buf`.
    pub fn sync_snapshot(
        &self,
        rdata_base: u32,
        rdata_size: u32,
        snapshot_buf: u32,
    ) -> Result<bool, crate::mem::MemError> {
        let (Some(slot), Some(bytes)) = (self.0.patch_address(), self.0.patched_bytes()) else {
            return Ok(false);
        };
        crate::hook::sync_patch_to_snapshot(slot, bytes, rdata_base, rdata_size, snapshot_buf)
    }
}

impl Drop for AsyncKeyHook {
    fn drop(&mut self) {
        ASYNC_KEY_PATCH.store(0, Ordering::Release);
    }
}

impl std::fmt::Debug for AsyncKeyHook {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str("AsyncKeyHook") }
}

/// The active `GetAsyncKeyState` IAT patch (`(slot_addr, patched_le_bytes)`),
/// if [`hook_async_key_state`] is currently installed (including when the
/// returned [`AsyncKeyHook`] was forgotten for the life of the process).
pub fn async_key_state_patch() -> Option<(u32, [u8; 4])> {
    let packed = ASYNC_KEY_PATCH.load(Ordering::Acquire);
    if packed == 0 {
        return None;
    }
    let slot = (packed >> 32) as u32;
    let trampoline = packed as u32;
    Some((slot, trampoline.to_le_bytes()))
}

/// Re-applies the active `GetAsyncKeyState` IAT patch after an external
/// snapshot restore (e.g. C3X's `restore_memory_snapshot` overwriting `.rdata`).
/// Returns `Ok(true)` if the hook is installed and was re-applied, or
/// `Ok(false)` if it is not installed.
pub fn reapply_async_key_state() -> Result<bool, crate::hook::HookError> {
    let Some((slot, bytes)) = async_key_state_patch() else {
        return Ok(false);
    };
    crate::hook::write_code(slot, &bytes)?;
    Ok(true)
}

/// Mirrors the active `GetAsyncKeyState` IAT patch into a `.rdata` snapshot
/// buffer covering `[rdata_base, rdata_base + rdata_size)`. Returns `Ok(true)`
/// if installed and inside the region, `Ok(false)` otherwise.
pub fn sync_async_key_state_snapshot(
    rdata_base: u32,
    rdata_size: u32,
    snapshot_buf: u32,
) -> Result<bool, crate::mem::MemError> {
    let Some((slot, bytes)) = async_key_state_patch() else {
        return Ok(false);
    };
    crate::hook::sync_patch_to_snapshot(slot, &bytes, rdata_base, rdata_size, snapshot_buf)
}

/// `GetAsyncKeyState(vk)` as a program driven by forwarded keys should see
/// it: the system's answer, with the "down" bit (0x8000) also set for a
/// modifier a forwarded key holds. Civ3 reads Shift this way (Shift+click
/// in the city screen's production list queues the item, Shift speeds up
/// the unit slide), and C3X reads Ctrl and Shift.
pub fn async_key_state(vk: u32) -> i16 {
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::GetAsyncKeyState;
    // SAFETY: plain query of key state.
    combined(unsafe { GetAsyncKeyState(vk as i32) }, vk)
}

fn combined(system: i16, vk: u32) -> i16 {
    if forwarded_down(forwarded(), vk) { system | i16::MIN } else { system }
}

/// Redirects `module`'s `GetAsyncKeyState` import to [`async_key_state`]'s
/// answer. C3X calls through the game's import slot too. `None` if the
/// module does not import it. Once per process; safe to call from `DllMain`
/// (before C3X captures its `.rdata` snapshot), or re-apply / mirror into a
/// snapshot later via [`reapply_async_key_state`] and
/// [`sync_async_key_state_snapshot`].
pub fn hook_async_key_state(module: u32) -> Result<Option<AsyncKeyHook>, crate::hook::HookError> {
    let Some(slot) = crate::pe::import_slot(module, "USER32.dll", "GetAsyncKeyState")? else { return Ok(None) };
    let installed = get_async_key_state::install_slot(slot, |call| i32::from(combined(call.original() as i16, call.vk)))?;
    if let (Some(addr), Some(bytes)) = (installed.patch_address(), installed.patched_bytes()) {
        if let Ok(trampoline) = bytes.try_into().map(u32::from_le_bytes) {
            ASYNC_KEY_PATCH.store((u64::from(addr) << 32) | u64::from(trampoline), Ordering::Release);
        }
    }
    Ok(Some(AsyncKeyHook(installed)))
}

/// What the game's unit slide (`civ3_sys::unit_slide::slide_ms`) asks of the
/// keyboard: whether Shift is down now (`GetAsyncKeyState(VK_SHIFT)`, high
/// byte nonzero) and whether Caps Lock is on (`GetKeyState(VK_CAPITAL)`, low
/// bit), in the same calls.
pub fn shift_and_caps_lock() -> (bool, bool) {
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::GetKeyState;
    // SAFETY: plain query of key state.
    let (caps, shift) = (unsafe { GetKeyState(0x14) }, async_key_state(0x10));
    ((shift as u16) >> 8 != 0, caps & 1 != 0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};
    use windows_sys::Win32::Foundation::{HINSTANCE, HWND, LPARAM, LRESULT, WPARAM};
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::UI::Input::KeyboardAndMouse::GetKeyState;
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, HWND_MESSAGE, MSG,
        PM_REMOVE, PeekMessageW, RegisterClassW, SendMessageW, TranslateMessage, UnregisterClassW,
        WM_CHAR, WM_LBUTTONDOWN, WNDCLASSW,
    };

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    struct Seen {
        id: u32,
        vk: usize,
        held: u8,
    }

    thread_local! { static SEEN: RefCell<Vec<Seen>> = const { RefCell::new(Vec::new()) }; }
    static SERIAL: AtomicU32 = AtomicU32::new(0);

    fn modifiers() -> u8 {
        let mut held = 0;
        for (i, vk) in [0x10, 0x11, 0x12, 0xA0, 0xA1, 0xA2, 0xA3, 0xA4]
            .into_iter()
            .enumerate()
        {
            if unsafe { GetKeyState(vk) } < 0 {
                held |= 1 << i;
            }
        }
        held
    }

    unsafe extern "system" fn original(
        window: HWND,
        id: u32,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        if matches!(
            id,
            WM_KEYDOWN | WM_KEYUP | WM_SYSKEYDOWN | WM_SYSKEYUP | WM_CHAR | WM_KILLFOCUS
        ) {
            SEEN.with(|seen| {
                seen.borrow_mut().push(Seen {
                    id,
                    vk: wparam,
                    held: modifiers(),
                })
            });
            return 0;
        }
        if id == WM_LBUTTONDOWN {
            // What the game's click handlers ask (City_Form's production
            // list: GetAsyncKeyState(VK_SHIFT) queues the clicked item).
            let held = [0x10, 0x11, 0xA0, 0xA1].into_iter().enumerate()
                .filter(|&(_, vk)| async_key_state(vk) < 0).fold(0, |held, (i, _)| held | 1 << i);
            SEEN.with(|seen| seen.borrow_mut().push(Seen { id, vk: wparam, held }));
            return 0;
        }
        unsafe { DefWindowProcW(window, id, wparam, lparam) }
    }

    struct TestWindow {
        handle: HWND,
        instance: HINSTANCE,
        class: Vec<u16>,
        hook: Option<crate::message::Interceptor>,
        initial: [u8; 256],
    }

    impl TestWindow {
        fn new() -> Self {
            SEEN.with(|seen| seen.borrow_mut().clear());
            let mut initial = [0; 256];
            let clear = [0u8; 256];
            unsafe {
                assert_ne!(GetKeyboardState(initial.as_mut_ptr()), 0);
                assert_ne!(SetKeyboardState(clear.as_ptr()), 0);
            }
            let class: Vec<u16> = format!(
                "Civ3RendererKeyboardTest{}\0",
                SERIAL.fetch_add(1, Ordering::Relaxed)
            )
            .encode_utf16()
            .collect();
            let (instance, handle) = unsafe {
                let instance = GetModuleHandleW(std::ptr::null());
                let descriptor = WNDCLASSW {
                    lpfnWndProc: Some(original),
                    hInstance: instance,
                    lpszClassName: class.as_ptr(),
                    ..Default::default()
                };
                assert_ne!(RegisterClassW(&descriptor), 0);
                let handle = CreateWindowExW(
                    0,
                    class.as_ptr(),
                    class.as_ptr(),
                    0,
                    0,
                    0,
                    0,
                    0,
                    HWND_MESSAGE,
                    std::ptr::null_mut(),
                    instance,
                    std::ptr::null(),
                );
                assert!(!handle.is_null());
                (instance, handle)
            };
            let hook =
                crate::message::intercept(Window::from_handle(handle as usize as u32), |_| None)
                    .unwrap();
            Self {
                handle,
                instance,
                class,
                hook: Some(hook),
                initial,
            }
        }

        fn window(&self) -> Window {
            Window::from_handle(self.handle as usize as u32)
        }

        fn send(&self, id: u32, vk: usize, lparam: isize) {
            unsafe {
                SendMessageW(self.handle, id, vk, lparam);
            }
        }
    }

    impl Drop for TestWindow {
        fn drop(&mut self) {
            self.send(WM_KILLFOCUS, 0, 0);
            self.hook.take();
            unsafe {
                DestroyWindow(self.handle);
                UnregisterClassW(self.class.as_ptr(), self.instance);
                SetKeyboardState(self.initial.as_ptr());
            }
        }
    }

    fn pump() {
        let mut message = MSG::default();
        unsafe {
            while PeekMessageW(&mut message, std::ptr::null_mut(), 0, 0, PM_REMOVE) != 0 {
                TranslateMessage(&message);
                DispatchMessageW(&message);
            }
        }
    }

    fn seen() -> Vec<Seen> {
        SEEN.with(|seen| seen.borrow().clone())
    }

    #[test]
    fn immediate_keys_finish_before_return_and_reject_other_threads() {
        let test = TestWindow::new();
        let window = test.window();
        assert!(window.key_now(0x1B, true));
        assert!(window.key_now(0x1B, false));
        // (With its character: Civ3's context menu and tile box close on
        // the Escape character, never on the key alone.)
        assert_eq!(seen().iter().map(|s| (s.id, s.vk)).collect::<Vec<_>>(),
            vec![(WM_KEYDOWN, 0x1B), (WM_CHAR, 0x1B), (WM_KEYUP, 0x1B)],
            "Escape must reach the native handler before another dismissal is processed");
        let rejected = std::thread::spawn(move || !window.key_now(0x1B, true)).join().unwrap();
        assert!(rejected, "a foreign thread must not block sending a synchronous key");
        pump();
        assert_eq!(seen().len(), 3, "neither immediate delivery nor rejected delivery queues another Escape");
    }

    #[test]
    fn posted_chords_are_visible_to_get_key_state_and_character_translation() {
        let test = TestWindow::new();
        for (vk, down) in [
            (0x10, true),
            (0x0D, true),
            (0x0D, false),
            (0x41, true),
            (0x41, false),
            (0x10, false),
            (0x11, true),
            (0x41, true),
            (0x41, false),
            (0x11, false),
        ] {
            test.window().key(vk, down);
        }
        pump();
        let seen = seen();
        let keys: Vec<_> = seen
            .iter()
            .filter(|e| e.id == WM_KEYDOWN || e.id == WM_KEYUP)
            .copied()
            .collect();
        assert_eq!(keys[0].held & 1, 1, "Shift keydown state");
        assert_eq!(keys[1].vk, 0x0D);
        assert_eq!(keys[1].held & 1, 1, "Shift+Enter callback must see Shift");
        assert_eq!(keys[5].held & 1, 0, "Shift keyup state");
        assert_eq!(keys[7].held & 2, 2, "Ctrl+A callback must see Control");
        assert_eq!(keys[9].held & 3, 0, "all modifiers released");
        let chars: Vec<_> = seen
            .iter()
            .filter(|e| e.id == WM_CHAR)
            .map(|e| e.vk)
            .collect();
        assert!(
            chars.contains(&(b'A' as usize)),
            "Shift+A translation: {chars:?}"
        );
        assert!(chars.contains(&1), "Ctrl+A translation: {chars:?}");
        assert_eq!(modifiers() & 3, 0);
    }

    #[test]
    fn forwarded_modifiers_reach_get_async_key_state_in_message_order() {
        // Civ3 queues a build on a production-list click with Shift held
        // only if GetAsyncKeyState(VK_SHIFT) says so; keys forwarded from
        // the viewer's window never reach the system's asynchronous state.
        let test = TestWindow::new();
        let click = || unsafe { assert_ne!(PostMessageW(test.handle, WM_LBUTTONDOWN, 1, 0), 0) };
        click();
        test.window().key(0x10, true);
        click();
        test.window().key(0x10, false);
        click();
        test.window().key(0x11, true);
        click();
        test.window().key(0x11, false);
        pump();
        let clicks: Vec<_> = seen().into_iter().filter(|e| e.id == WM_LBUTTONDOWN).map(|e| e.held).collect();
        assert_eq!(clicks.len(), 4);
        assert_eq!(clicks[0] & 1, 0, "no Shift before its press");
        assert_eq!(clicks[1] & 0b101, 0b101, "Shift (and its left side) held at the click after its press");
        assert_eq!(clicks[2], 0, "nothing held after the release");
        assert_eq!(clicks[3] & 0b1011, 0b10, "Ctrl alone");
        assert!(!forwarded_down(forwarded(), 0x10), "all released");
    }

    #[test]
    fn forwarded_sides_map_to_virtual_keys() {
        assert!(forwarded_down(0b1, 0x10) && forwarded_down(0b10, 0x10) && forwarded_down(0b10, 0xA1));
        assert!(!forwarded_down(0b10, 0xA0) && !forwarded_down(0b1, 0x11) && !forwarded_down(0b111111, 0x41));
        assert!(forwarded_down(0b1000, 0x11) && forwarded_down(0b10_0000, 0x12) && forwarded_down(0b1_0000, 0xA4));
        assert_eq!(combined(0x0001, 0x41), 0x0001, "other keys pass the system's answer");
    }

    #[test]
    fn rapid_chord_characters_run_before_their_modifiers_are_released() {
        let test = TestWindow::new();
        for (modifier, vk) in [(0x10, 0x0d), (0x11, 0x41), (0x12, 0x41)] {
            for (key, down) in [(modifier, true), (vk, true), (vk, false), (modifier, false)] {
                test.window().key(key, down);
            }
        }
        test.window().key(0x41, true);
        test.window().key(0x41, false);
        pump();
        let characters: Vec<_> = seen().into_iter().filter(|e| e.id == WM_CHAR).collect();
        assert_eq!(characters.len(), 4, "each press translates exactly once");
        assert_eq!(characters[0].vk, 0x0d);
        assert_eq!(
            characters[0].held & 7,
            1,
            "Shift+Enter WM_CHAR must see Shift"
        );
        assert_eq!(characters[1].vk, 1);
        assert_eq!(characters[1].held & 7, 2, "Ctrl+A WM_CHAR must see Control");
        assert_eq!(characters[2].vk, b'a' as usize);
        assert_eq!(characters[2].held & 7, 4, "Alt+A WM_CHAR must see Alt");
        assert_eq!(characters[3].vk, b'a' as usize);
        assert_eq!(
            characters[3].held & 7,
            0,
            "later ordinary typing has no modifiers"
        );
        assert_eq!(modifiers(), 0, "every keyup has released its modifiers");
    }

    #[test]
    fn character_dispatch_keeps_later_text_and_another_windows_input_in_order() {
        let test = TestWindow::new();
        let other = TestWindow::new();
        for (vk, down) in [(0x10, true), (0x41, true), (0x41, false), (0x10, false)] {
            test.window().key(vk, down);
        }
        test.window().char('!');
        // Deliberately raw input to another window must not be stolen by
        // the first window's translated-character drain.
        unsafe {
            assert_ne!(PostMessageW(other.handle, WM_CHAR, b'?' as usize, 1), 0);
        }
        pump();
        let characters: Vec<_> = seen().into_iter().filter(|e| e.id == WM_CHAR).collect();
        assert_eq!(
            characters.iter().map(|e| e.vk).collect::<Vec<_>>(),
            [b'A' as usize, b'!' as usize, b'?' as usize]
        );
        assert_eq!(
            characters.iter().map(|e| e.held & 7).collect::<Vec<_>>(),
            [1, 0, 0]
        );
    }

    #[test]
    fn translated_character_drain_does_not_dispatch_later_native_system_keyups() {
        let test = TestWindow::new();
        test.send(WM_SYSKEYDOWN, 0x12, 0);
        test.window().key(0x0d, true);
        unsafe {
            assert_ne!(PostMessageW(test.handle, WM_SYSKEYUP, 0x12, 0), 0);
        }
        test.window().key(0x0d, false);
        let mut message = MSG::default();
        unsafe {
            assert_ne!(
                PeekMessageW(
                    &mut message,
                    test.handle,
                    forwarded_message(),
                    forwarded_message(),
                    PM_REMOVE
                ),
                0
            );
            DispatchMessageW(&message);
        }
        assert_eq!(modifiers() & 7, 4, "system keyup remains queued");
        assert!(!seen().iter().any(|e| e.id == WM_SYSKEYUP));
        let enter = seen()
            .into_iter()
            .find(|e| e.id == WM_CHAR && e.vk == 0x0d)
            .unwrap();
        assert_eq!(enter.held & 7, 4);
        pump();
        assert_eq!(modifiers() & 7, 0);
        assert!(seen().iter().any(|e| e.id == WM_SYSKEYUP));
    }

    #[test]
    fn side_specific_native_messages_keep_aggregate_until_both_sides_release() {
        let test = TestWindow::new();
        for (vk, scan) in [
            (0x10, 0x36 << 16),
            (0x10, 0x2a << 16),
            (0x11, 1 << 24),
            (0x11, 0),
            (0x12, 1 << 24),
            (0x12, 0),
        ] {
            test.send(WM_KEYDOWN, vk, scan);
        }
        assert_eq!(modifiers() & 0x7f, 0x7f);
        for vk in [0xA0, 0xA2, 0xA4] {
            test.send(WM_KEYUP, vk, 0);
        }
        assert_eq!(modifiers() & 7, 7, "right sides still hold aggregates");
        for vk in [0xA1, 0xA3, 0xA5] {
            test.send(WM_KEYUP, vk, 0);
        }
        assert_eq!(modifiers(), 0);
    }

    #[test]
    fn releasing_on_focus_loss_precedes_the_original_callback_and_retains_other_keys() {
        let test = TestWindow::new();
        let mut state = [0u8; 256];
        state[0x14] = 1; // Caps Lock toggle.
        state[0x90] = 0x81; // Num Lock toggle and unrelated held key.
        state[0x42] = 0x80;
        unsafe {
            assert_ne!(SetKeyboardState(state.as_ptr()), 0);
        }
        // Native Windows may reject manually seeding an ordinary held key
        // such as B. Preserve the state the API accepted, including toggles
        // and the unrelated Num Lock key, rather than the requested bytes.
        let mut accepted = [0; 256];
        unsafe {
            assert_ne!(GetKeyboardState(accepted.as_mut_ptr()), 0);
        }
        assert_eq!(accepted[0x14], 1);
        assert_eq!(accepted[0x90], 0x81);
        test.send(WM_KEYDOWN, 0x10, 0x2a << 16);
        test.send(WM_KEYDOWN, 0x11, 0);
        test.send(WM_SYSKEYDOWN, 0x12, 0);
        assert_eq!(modifiers() & 7, 7);
        test.send(WM_KILLFOCUS, 0, 0);
        assert_eq!(seen().last().unwrap().held, 0);
        let mut after = [0; 256];
        unsafe {
            assert_ne!(GetKeyboardState(after.as_mut_ptr()), 0);
        }
        for vk in 0..256 {
            if ![0x10, 0x11, 0x12, 0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5].contains(&vk) {
                assert_eq!(after[vk], accepted[vk], "unrelated key {vk:#x} changed");
            }
        }
    }

    #[test]
    fn explicit_viewer_focus_release_preserves_queue_order() {
        let test = TestWindow::new();
        test.window().key(0x10, true);
        test.window().key(0x0D, true);
        assert!(release(test.window()));
        test.window().key(0x0D, true);
        pump();
        let enters: Vec<_> = seen()
            .into_iter()
            .filter(|e| e.id == WM_KEYDOWN && e.vk == 0x0D)
            .collect();
        assert_eq!(enters.len(), 2);
        assert_eq!(enters[0].held & 1, 1);
        assert_eq!(enters[1].held & 1, 0);
        SEEN.with(|seen| seen.borrow_mut().clear());
        test.window().key(0x41, true);
        test.window().key(0x41, false);
        pump();
        assert!(
            seen()
                .iter()
                .any(|e| e.id == WM_CHAR && e.vk == b'a' as usize)
        );
    }

    #[test]
    fn destroying_the_intercepted_window_releases_held_modifiers() {
        let test = TestWindow::new();
        test.send(WM_KEYDOWN, 0x10, 0x2a << 16);
        test.send(WM_KEYDOWN, 0x11, 0);
        assert_eq!(modifiers() & 3, 3);
        unsafe {
            assert_ne!(DestroyWindow(test.handle), 0);
        }
        assert_eq!(modifiers() & 3, 0);
        assert!(!crate::message::is_intercepted(test.window()));
        assert!(!release(test.window()));
    }

    #[test]
    fn synchronization_does_not_change_another_threads_keyboard() {
        let _test = TestWindow::new();
        let before = modifiers();
        std::thread::spawn(|| {
            let other = TestWindow::new();
            other.send(WM_KEYDOWN, 0x10, 0x2a << 16);
            other.send(WM_KEYDOWN, 0x11, 0);
            assert_eq!(modifiers() & 3, 3);
        })
        .join()
        .unwrap();
        assert_eq!(modifiers(), before);
    }

    #[cfg(target_arch = "x86")]
    #[test]
    fn async_key_hook_tracks_patch_syncs_snapshot_and_reapplies() {
        let Some(hook) = hook_async_key_state(crate::pe::main_module()).expect("hook") else {
            return;
        };
        let slot = hook.slot().expect("slot");
        let trampoline = hook.trampoline_address().expect("trampoline");
        assert_eq!(async_key_state_patch(), Some((slot.raw(), trampoline.to_le_bytes())));

        // Mirror into a simulated .rdata snapshot covering the IAT slot.
        let base = slot.raw().wrapping_sub(16);
        let mut snapshot = vec![0xEEu8; 64];
        assert!(hook.sync_snapshot(base, 64, snapshot.as_mut_ptr() as u32).unwrap());
        assert_eq!(&snapshot[16..20], &trampoline.to_le_bytes());

        // Also works via module-level helper (for forgotten hooks).
        let mut snapshot2 = vec![0xDDu8; 64];
        assert!(sync_async_key_state_snapshot(base, 64, snapshot2.as_mut_ptr() as u32).unwrap());
        assert_eq!(&snapshot2[16..20], &trampoline.to_le_bytes());

        // Simulate C3X snapshot restore clobbering the IAT slot, then re-apply.
        let fake_orig = 0x0102_0304u32;
        crate::hook::write_code(slot.raw(), &fake_orig.to_le_bytes()).unwrap();
        assert_eq!(slot.read().unwrap(), fake_orig);
        assert!(reapply_async_key_state().unwrap());
        assert_eq!(slot.read().unwrap(), trampoline);

        drop(hook);
        assert_eq!(async_key_state_patch(), None);
        assert!(!reapply_async_key_state().unwrap());
    }
}
