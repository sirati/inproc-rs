//! Redirecting a foreign program's functions to Rust handlers.
//!
//! Two ways in, both reversible:
//!
//! * **Slot hooks** replace a function pointer the program calls through
//!   (a vtable entry). The cleanest option when it exists.
//! * **Inline hooks** overwrite the first instructions of a function with a
//!   jump; the overwritten instructions are moved into a *trampoline* that
//!   then continues into the rest of the function, so the original stays
//!   callable. The caller states the exact bytes it expects there: the patch
//!   is refused unless they match, which protects against the wrong build,
//!   another mod's patch, and prologues with position-dependent instructions
//!   (only declare bytes that can run unchanged from elsewhere).
//!
//! * **Call site hooks** point one `call rel32` instruction at a Rust
//!   handler ([`call_site_hook!`](crate::call_site_hook)), for when only
//!   some of a function's callers should be intercepted.
//!
//! The public way in is [`fastcall_hook!`](crate::fastcall_hook), which
//! generates a trampoline with the hooked function's signature.
//! [`thiscall_fn!`](crate::thiscall_fn) declares a foreign function to call.

use std::sync::{LazyLock, Mutex};
use std::sync::atomic::{AtomicU64, Ordering};

use crate::mem::{MemError, Ptr32};

/// One live code or slot patch recorded by [`SlotPatch`], [`InlinePatch`], or
/// [`CallSitePatch`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PatchSpan {
    pub addr: u32,
    pub bytes: Vec<u8>,
}

static NEXT_PATCH_ID: AtomicU64 = AtomicU64::new(1);
static ACTIVE_PATCHES: LazyLock<Mutex<Vec<(u64, PatchSpan)>>> = LazyLock::new(|| Mutex::new(Vec::new()));

fn register_patch(addr: u32, bytes: Vec<u8>) -> u64 {
    let id = NEXT_PATCH_ID.fetch_add(1, Ordering::Relaxed);
    ACTIVE_PATCHES
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .push((id, PatchSpan { addr, bytes }));
    id
}

fn unregister_patch(id: u64) {
    ACTIVE_PATCHES
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .retain(|(entry_id, _)| *entry_id != id);
}

/// Returns every currently active [`SlotPatch`], [`InlinePatch`], and
/// [`CallSitePatch`] in installation order (including hooks kept alive for the
/// process with `std::mem::forget`).
pub fn active_patches() -> Vec<PatchSpan> {
    ACTIVE_PATCHES
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .iter()
        .map(|(_, span)| span.clone())
        .collect()
}

/// Re-applies every active patch overlapping `[start, start + len)`, in
/// installation order. Returns how many patches were written.
pub fn reapply_patches_in_range(start: u32, len: u32) -> Result<usize, HookError> {
    if len == 0 {
        return Ok(0);
    }
    let region_start = u64::from(start);
    let region_end = region_start + u64::from(len);
    let mut applied = 0usize;
    for patch in active_patches() {
        if patch.bytes.is_empty() {
            continue;
        }
        let patch_start = u64::from(patch.addr);
        let patch_end = patch_start + patch.bytes.len() as u64;
        if patch_start < region_end && patch_end > region_start {
            imp::write(patch.addr, &patch.bytes)?;
            applied += 1;
        }
    }
    Ok(applied)
}

/// Mirrors a single patch `[addr, addr + bytes.len())` into a snapshot buffer
/// covering `[region_base, region_base + region_size)` if the patch lies
/// completely inside the region.
pub fn sync_patch_to_snapshot(
    addr: u32,
    bytes: &[u8],
    region_base: u32,
    region_size: u32,
    snapshot_buf: u32,
) -> Result<bool, MemError> {
    if snapshot_buf == 0 {
        return Err(MemError::Null);
    }
    if bytes.is_empty() || region_size == 0 {
        return Ok(false);
    }
    let region_start = u64::from(region_base);
    let region_end = region_start + u64::from(region_size);
    let patch_start = u64::from(addr);
    let patch_end = patch_start + bytes.len() as u64;
    if patch_start < region_start || patch_end > region_end {
        return Ok(false);
    }
    let offset = patch_start - region_start;
    let dst = u64::from(snapshot_buf).checked_add(offset).ok_or(MemError::Overflow)?;
    crate::mem::write_bytes(dst, bytes)?;
    Ok(true)
}

/// Mirrors every active patch that lies completely inside
/// `[region_base, region_base + region_size)` into the snapshot buffer at
/// `snapshot_buf` (e.g. C3X's `.text`, `.rdata`, or `.c3xtxt` baseline
/// snapshots). Returns how many patches were written.
pub fn sync_patches_to_snapshot(
    region_base: u32,
    region_size: u32,
    snapshot_buf: u32,
) -> Result<usize, MemError> {
    if snapshot_buf == 0 {
        return Err(MemError::Null);
    }
    if region_size == 0 {
        return Ok(0);
    }
    let mut synced = 0usize;
    for patch in active_patches() {
        if sync_patch_to_snapshot(patch.addr, &patch.bytes, region_base, region_size, snapshot_buf)? {
            synced += 1;
        }
    }
    Ok(synced)
}

/// Pure slice variant of [`sync_patches_to_snapshot`]: copies every patch from
/// `patches` lying completely inside `[region_base, region_base + snapshot.len())`
/// into `snapshot` in order, returning how many patches were applied.
pub fn sync_patches_to_slice(patches: &[PatchSpan], region_base: u32, snapshot: &mut [u8]) -> usize {
    let region_start = u64::from(region_base);
    let Some(region_end) = region_start.checked_add(snapshot.len() as u64) else {
        return 0;
    };
    let mut synced = 0usize;
    for patch in patches {
        if patch.bytes.is_empty() {
            continue;
        }
        let patch_start = u64::from(patch.addr);
        let Some(patch_end) = patch_start.checked_add(patch.bytes.len() as u64) else {
            continue;
        };
        if patch_start >= region_start && patch_end <= region_end {
            let off = (patch_start - region_start) as usize;
            snapshot[off..off + patch.bytes.len()].copy_from_slice(&patch.bytes);
            synced += 1;
        }
    }
    synced
}

/// Runs a hook handler inside `catch_unwind` so a panic never unwinds across
/// FFI into the host program. If the handler panicked after already invoking
/// the original function (`already()` returns `Some`), returns that saved
/// result without re-executing the original function; otherwise falls back to
/// `fallback()`.
#[doc(hidden)]
pub fn run_hook<R: Copy>(
    name: &'static str,
    body: impl FnOnce() -> R,
    already: impl FnOnce() -> Option<R>,
    fallback: impl FnOnce() -> R,
) -> R {
    match ::std::panic::catch_unwind(::std::panic::AssertUnwindSafe(body)) {
        Ok(r) => r,
        Err(_) => {
            let saved = already();
            let _ = ::std::panic::catch_unwind(::std::panic::AssertUnwindSafe(|| {
                if saved.is_some() {
                    ::log::error!("hook {name} panicked after calling original; returning its result");
                } else {
                    ::log::error!("hook {name} panicked; calling original");
                }
            }));
            match saved {
                Some(r) => r,
                None => fallback(),
            }
        }
    }
}

/// A hook's handler, read by every call of the hooked function on the
/// game's thread without waiting for anyone. Installation and removal swap
/// it. A replaced handler is leaked, never freed: a call that loaded it
/// before the swap may still run it (hooks are installed a few times per
/// process, so the leak is bounded).
pub struct HandlerSlot<H>(std::sync::atomic::AtomicPtr<H>);

impl<H: Send + Sync + 'static> HandlerSlot<H> {
    pub const fn new() -> Self {
        Self(std::sync::atomic::AtomicPtr::new(std::ptr::null_mut()))
    }

    pub fn set(&self, handler: Option<H>) {
        let new = handler.map_or(std::ptr::null_mut(), |h| Box::into_raw(Box::new(h)));
        // The old handler is deliberately leaked (see the type's docs).
        self.0.swap(new, std::sync::atomic::Ordering::AcqRel);
    }

    pub fn get(&self) -> Option<&'static H> {
        let handler = self.0.load(std::sync::atomic::Ordering::Acquire);
        // SAFETY: a non-null pointer comes from `Box::into_raw` in `set`
        // and is never freed, so it stays valid for the process's life.
        unsafe { handler.as_ref() }
    }
}

impl<H: Send + Sync + 'static> Default for HandlerSlot<H> {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, thiserror::Error)]
pub enum HookError {
    #[error(transparent)]
    Mem(#[from] MemError),
    #[error("cannot change protection of {0:#x}")]
    Protect(u32),
    #[error("cannot allocate executable memory")]
    Alloc,
    #[error("code at {addr:#x} is {found:02x?}, expected {expected:02x?}")]
    UnexpectedCode { addr: u32, found: Vec<u8>, expected: Vec<u8> },
    #[error("an inline hook needs at least 5 bytes of prologue")]
    PrologueTooShort,
    #[error("this hook is already installed")]
    AlreadyInstalled,
    #[error("hooks need a 32-bit x86 process")]
    Unsupported,
}

/// A slot whose content was replaced; the original is put back on drop.
#[derive(Debug)]
pub struct SlotPatch {
    slot: Ptr32<u32>,
    original: u32,
    patched: [u8; 4],
    id: u64,
}

impl SlotPatch {
    /// The slot's previous content (the function that was there).
    pub fn original(&self) -> u32 {
        self.original
    }

    /// Address of the patched slot.
    pub fn address(&self) -> u32 {
        self.slot.raw()
    }

    /// The replacement value written into the slot.
    pub fn patched_value(&self) -> u32 {
        u32::from_le_bytes(self.patched)
    }

    /// The replacement bytes written into the slot.
    pub fn patched_bytes(&self) -> &[u8; 4] {
        &self.patched
    }

    /// Re-writes the replacement value into the slot (for recovering after an
    /// external snapshot restore overwrites the table).
    pub fn reapply(&self) -> Result<(), HookError> {
        imp::write(self.slot.raw(), &self.patched)
    }

    #[doc(hidden)]
    pub fn replace(slot: Ptr32<u32>, value: u32) -> Result<SlotPatch, HookError> {
        let original = slot.read()?;
        let bytes = value.to_le_bytes();
        imp::write(slot.raw(), &bytes)?;
        let id = register_patch(slot.raw(), bytes.to_vec());
        Ok(SlotPatch { slot, original, patched: bytes, id })
    }
}

/// Allocates `len` bytes of executable, writable memory for generated code
/// (never freed: code that may still run must stay). The caller writes it
/// with [`write_code`] before pointing anything at it.
pub fn alloc_code(len: usize) -> Result<u32, HookError> {
    imp::alloc_exec(len)
}

/// Writes generated code (or a patch) at `addr`, making the pages
/// writable meanwhile and flushing the instruction cache.
pub fn write_code(addr: u32, bytes: &[u8]) -> Result<(), HookError> {
    imp::write(addr, bytes)
}

impl Drop for SlotPatch {
    fn drop(&mut self) {
        unregister_patch(self.id);
        if let Err(e) = imp::write(self.slot.raw(), &self.original.to_le_bytes()) {
            log::error!("restoring hooked slot {:?}: {e}", self.slot);
        }
    }
}

/// A function whose prologue was replaced by a jump; restored on drop.
#[derive(Debug)]
pub struct InlinePatch {
    target: u32,
    original: Vec<u8>,
    patched: Vec<u8>,
    trampoline: u32,
    id: u64,
}

impl InlinePatch {
    /// Address that behaves like the original, unpatched function.
    pub fn trampoline(&self) -> u32 {
        self.trampoline
    }

    /// Start address of the patched function.
    pub fn address(&self) -> u32 {
        self.target
    }

    /// The replacement jump (and any NOP padding) written at `address()`.
    pub fn patched_bytes(&self) -> &[u8] {
        &self.patched
    }

    /// The original prologue bytes saved before patching.
    pub fn original_bytes(&self) -> &[u8] {
        &self.original
    }

    /// Re-writes the jump patch at `address()` (for recovering after an
    /// external snapshot restore overwrites the code section).
    pub fn reapply(&self) -> Result<(), HookError> {
        imp::write(self.target, &self.patched)
    }

    /// Verifies that `target` starts with exactly `expected`.
    #[doc(hidden)]
    pub fn check(target: u32, expected: &[u8]) -> Result<(), HookError> {
        if expected.len() < 5 {
            return Err(HookError::PrologueTooShort);
        }
        let found = Ptr32::<u8>::new(target).read_array(expected.len())?;
        if found != expected {
            return Err(HookError::UnexpectedCode { addr: target, found, expected: expected.to_vec() });
        }
        Ok(())
    }

    /// Builds the trampoline, reports it to `on_trampoline` (before the
    /// jump to `detour` is written), then patches `target`.
    #[doc(hidden)]
    pub fn install(
        target: u32,
        expected: &[u8],
        detour: u32,
        on_trampoline: impl FnOnce(u32),
    ) -> Result<InlinePatch, HookError> {
        Self::check(target, expected)?;
        // Trampoline: the stolen instructions, then jump back behind them.
        let trampoline = imp::alloc_exec(expected.len() + 5)?;
        let mut code = expected.to_vec();
        code.extend(jmp(trampoline + expected.len() as u32, target + expected.len() as u32));
        imp::write(trampoline, &code)?;
        on_trampoline(trampoline);
        // Target: jump to the detour, NOP-padded over the stolen bytes.
        let mut patch = jmp(target, detour).to_vec();
        patch.resize(expected.len(), 0x90);
        imp::write(target, &patch)?;
        let id = register_patch(target, patch.clone());
        Ok(InlinePatch { target, original: expected.to_vec(), patched: patch, trampoline, id })
    }
}

impl InlinePatch {
    /// Takes over a function that already starts with a `jmp rel32`
    /// (another mod's hook): the jump is pointed at `detour`; the old
    /// destination, reported to `on_original` first, still behaves like the
    /// function. No instructions are moved, so nothing position-dependent
    /// can break.
    #[doc(hidden)]
    pub fn install_over_jmp(target: u32, detour: u32, on_original: impl FnOnce(u32)) -> Result<InlinePatch, HookError> {
        let bytes = Ptr32::<u8>::new(target).read_array(5)?;
        if bytes[0] != 0xE9 {
            return Err(HookError::UnexpectedCode { addr: target, found: bytes, expected: vec![0xE9] });
        }
        let rel = i32::from_le_bytes([bytes[1], bytes[2], bytes[3], bytes[4]]);
        let destination = target.wrapping_add(5).wrapping_add(rel as u32);
        on_original(destination);
        let patch = jmp(target, detour).to_vec();
        imp::write(target, &patch)?;
        let id = register_patch(target, patch.clone());
        Ok(InlinePatch { target, original: bytes, patched: patch, trampoline: destination, id })
    }
}

impl Drop for InlinePatch {
    fn drop(&mut self) {
        unregister_patch(self.id);
        // The trampoline is leaked on purpose: a thread may still be in it.
        if let Err(e) = imp::write(self.target, &self.original) {
            log::error!("restoring inline-hooked function {:#x}: {e}", self.target);
        }
    }
}

/// `jmp rel32` located at `at`, jumping to `to`.
fn jmp(at: u32, to: u32) -> [u8; 5] {
    let rel = to.wrapping_sub(at.wrapping_add(5)).to_le_bytes();
    [0xE9, rel[0], rel[1], rel[2], rel[3]]
}

/// `call rel32` located at `at`, calling `to`.
fn call_rel(at: u32, to: u32) -> [u8; 5] {
    let mut code = jmp(at, to);
    code[0] = 0xE8;
    code
}

/// Where the `call rel32` `bytes` located at `at` goes, if it is one.
fn call_target(at: u32, bytes: &[u8]) -> Option<u32> {
    match *bytes {
        [0xE8, a, b, c, d] => Some(at.wrapping_add(5).wrapping_add(u32::from_le_bytes([a, b, c, d]))),
        _ => None,
    }
}

/// Verifies that the function at `address` starts with `prologue`, or with
/// a `jmp rel32` (another mod redirecting it, e.g. C3X) when `prologue` is
/// not one itself: the check before calling a foreign function.
pub fn check_function_start(address: u32, prologue: &[u8]) -> Result<(), HookError> {
    let first = Ptr32::<u8>::new(address).read()?;
    if first == 0xE9 && prologue.first() != Some(&0xE9) {
        return Ok(());
    }
    InlinePatch::check(address, prologue)
}

/// A `call rel32` instruction pointed at another function; restored on
/// drop. Only the instruction's target changes: the call stays a call,
/// with the caller's arguments and stack untouched.
#[derive(Debug)]
pub struct CallSitePatch {
    site: u32,
    original: [u8; 5],
    patched: [u8; 5],
    id: u64,
}

impl CallSitePatch {
    /// Address of the patched `call rel32` instruction.
    pub fn address(&self) -> u32 {
        self.site
    }

    /// The replacement `call rel32` bytes written at `address()`.
    pub fn patched_bytes(&self) -> &[u8; 5] {
        &self.patched
    }

    /// The original `call rel32` bytes saved before patching.
    pub fn original_bytes(&self) -> &[u8; 5] {
        &self.original
    }

    /// Re-writes the replacement call instruction at `address()`.
    pub fn reapply(&self) -> Result<(), HookError> {
        imp::write(self.site, &self.patched)
    }

    /// The function the `call rel32` at `site` calls, if its five bytes
    /// are exactly `expected` (which must be such a call).
    pub fn check(site: u32, expected: &[u8; 5]) -> Result<u32, HookError> {
        let found = Ptr32::<u8>::new(site).read_array(5)?;
        let unexpected = || HookError::UnexpectedCode { addr: site, found: found.clone(), expected: expected.to_vec() };
        if found != expected {
            return Err(unexpected());
        }
        call_target(site, expected).ok_or_else(unexpected)
    }

    /// Points the call at `site` (exactly `expected`) at `detour`;
    /// `on_original` hears the old callee before the call is changed.
    #[doc(hidden)]
    pub fn install(site: u32, expected: &[u8; 5], detour: u32, on_original: impl FnOnce(u32)) -> Result<CallSitePatch, HookError> {
        let callee = Self::check(site, expected)?;
        on_original(callee);
        let patched = call_rel(site, detour);
        imp::write(site, &patched)?;
        let id = register_patch(site, patched.to_vec());
        Ok(CallSitePatch { site, original: *expected, patched, id })
    }
}

impl Drop for CallSitePatch {
    fn drop(&mut self) {
        unregister_patch(self.id);
        if let Err(e) = imp::write(self.site, &self.original) {
            log::error!("restoring patched call at {:#x}: {e}", self.site);
        }
    }
}

#[cfg(all(windows, target_arch = "x86"))]
mod imp {
    use std::sync::Mutex;

    use super::HookError;
    use windows_sys::Win32::System::Diagnostics::Debug::{FlushInstructionCache, WriteProcessMemory};
    use windows_sys::Win32::System::Memory::{
        MEM_COMMIT, MEM_RESERVE, MEMORY_BASIC_INFORMATION, PAGE_EXECUTE_READWRITE, VirtualAlloc,
        VirtualProtect, VirtualQuery,
    };
    use windows_sys::Win32::System::Threading::GetCurrentProcess;

    static WRITE_LOCK: Mutex<()> = Mutex::new(());

    /// Writes `bytes` at `addr`, serializing page protection changes and
    /// preserving each page's individual original protection across page
    /// boundaries.
    pub fn write(addr: u32, bytes: &[u8]) -> Result<(), HookError> {
        if bytes.is_empty() {
            return Ok(());
        }
        let start = addr as usize;
        let end = start.checked_add(bytes.len()).ok_or(HookError::Mem(crate::MemError::Overflow))?;
        let _lock = WRITE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        let mut regions: Vec<(usize, usize, u32)> = Vec::new();
        let mut cursor = start;
        while cursor < end {
            // SAFETY: plain struct filled by VirtualQuery.
            let mut info: MEMORY_BASIC_INFORMATION = unsafe { core::mem::zeroed() };
            let queried = unsafe {
                VirtualQuery(cursor as *const _, &mut info, core::mem::size_of::<MEMORY_BASIC_INFORMATION>())
            };
            if queried == 0 {
                return Err(HookError::Protect(cursor as u32));
            }
            let next = (info.BaseAddress as usize)
                .checked_add(info.RegionSize)
                .ok_or(HookError::Protect(cursor as u32))?;
            if next <= cursor {
                return Err(HookError::Protect(cursor as u32));
            }
            let chunk_end = next.min(end);
            regions.push((cursor, chunk_end - cursor, 0));
            cursor = chunk_end;
        }
        // SAFETY: VirtualProtect/WriteProcessMemory validate the address and
        // fail on unmapped memory; we never dereference it ourselves. Each
        // distinct protection region keeps its own saved protection.
        unsafe {
            for i in 0..regions.len() {
                let (r_addr, r_len, _) = regions[i];
                let mut old = 0u32;
                if VirtualProtect(r_addr as *mut _, r_len, PAGE_EXECUTE_READWRITE, &mut old) == 0 {
                    for &(prev_addr, prev_len, prev_old) in regions[..i].iter().rev() {
                        let mut ignored = 0u32;
                        VirtualProtect(prev_addr as *mut _, prev_len, prev_old, &mut ignored);
                    }
                    return Err(HookError::Protect(r_addr as u32));
                }
                regions[i].2 = old;
            }
            let ptr = start as *mut core::ffi::c_void;
            let mut done = 0usize;
            let ok = WriteProcessMemory(GetCurrentProcess(), ptr, bytes.as_ptr().cast(), bytes.len(), &mut done);
            for &(r_addr, r_len, old) in regions.iter().rev() {
                let mut ignored = 0u32;
                VirtualProtect(r_addr as *mut _, r_len, old, &mut ignored);
            }
            FlushInstructionCache(GetCurrentProcess(), ptr, bytes.len());
            if ok == 0 || done != bytes.len() {
                return Err(HookError::Mem(crate::MemError::Unreadable { addr: addr as u64, len: bytes.len() }));
            }
        }
        Ok(())
    }

    pub fn alloc_exec(len: usize) -> Result<u32, HookError> {
        // SAFETY: plain allocation; the pointer is only used as an address.
        let p = unsafe { VirtualAlloc(core::ptr::null(), len, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE) };
        if p.is_null() { Err(HookError::Alloc) } else { Ok(p as usize as u32) }
    }
}

#[cfg(not(all(windows, target_arch = "x86")))]
mod imp {
    use super::HookError;
    pub fn write(_addr: u32, _bytes: &[u8]) -> Result<(), HookError> {
        Err(HookError::Unsupported)
    }
    pub fn alloc_exec(_len: usize) -> Result<u32, HookError> {
        Err(HookError::Unsupported)
    }
}

/// Defines a hook for a `__fastcall` (or `__thiscall`-compatible) function
/// of a 32-bit x86 program: a module with `install_slot(slot, handler)` and
/// `install_inline(function, prologue, handler)`.
///
/// ```ignore
/// inproc::fastcall_hook! {
///     /// Map_Renderer::Draw_Tiles(this, edx, a, b, c)
///     pub mod draw_tiles(this, edx; a, b, c) -> ();
/// }
/// let hook = draw_tiles::install_slot(slot, |call| {
///     before();
///     call.original();          // run the game's function
///     after();
/// })?;
/// ```
///
/// The handler receives a `Call` with the register arguments (`this` = ecx,
/// `edx`) and the stack arguments, all as `u32` (wrap them in `Ptr32` to
/// read through them), and decides itself whether to call
/// `call.original()`.
///
/// The declaration is the one assumption that cannot be checked: the
/// function must be `__fastcall` with exactly the listed stack arguments
/// (the callee pops them, so a wrong count corrupts the stack). A hook
/// module can be installed once at a time (`AlreadyInstalled` otherwise).
#[macro_export]
macro_rules! fastcall_hook {
    ($(#[$m:meta])* $vis:vis mod $name:ident($this:ident, $edx:ident; $($arg:ident),*) -> $ret:ty;) => {
        $(#[$m])*
        $vis mod $name {
            #![allow(unsafe_code, dead_code, unused_imports)]
            use super::*;

            /// One invocation of the hooked function.
            pub struct Call {
                pub $this: u32,
                pub $edx: u32,
                $(pub $arg: u32,)*
                original: u32,
                original_result: ::core::cell::Cell<::core::option::Option<$ret>>,
            }

            impl Call {
                #[cfg(target_arch = "x86")]
                fn original_raw(&self, $this: u32, $($arg: u32),*) -> $ret {
                    type Raw = extern "fastcall" fn(u32, u32 $(, $crate::__ident_u32!($arg))*) -> $ret;
                    // SAFETY: `original` is the hooked function (or its
                    // trampoline), whose signature is this macro
                    // invocation's documented contract.
                    let f: Raw = unsafe { ::core::mem::transmute::<usize, Raw>(self.original as usize) };
                    f($this, self.$edx $(, $arg)*)
                }

                /// Runs the game's original function with the same arguments.
                pub fn original(&self) -> $ret {
                    self.original_with(self.$this, $(self.$arg),*)
                }

                /// Runs the game's original function with other arguments.
                pub fn original_with(&self, $this: u32, $($arg: u32),*) -> $ret {
                    #[cfg(target_arch = "x86")]
                    {
                        let _original = $crate::hook_time::Original::enter();
                        let result = self.original_raw($this, $($arg),*);
                        self.original_result.set(::core::option::Option::Some(result));
                        result
                    }
                    #[cfg(not(target_arch = "x86"))]
                    { let _ = ($this, $($arg),*); unreachable!("hooks only run in 32-bit x86 processes") }
                }
            }

            #[cfg(target_arch = "x86")]
            extern "fastcall" fn trampoline($this: u32, $edx: u32 $(, $arg: u32)*) -> $ret {
                let call = Call {
                    $this,
                    $edx,
                    $($arg,)*
                    original: ORIGINAL.load(SeqCst),
                    original_result: ::core::cell::Cell::new(::core::option::Option::None),
                };
                let Some(handler) = HANDLER.get() else {
                    return call.original_raw(call.$this, $(call.$arg),*);
                };
                $crate::hook::run_hook(
                    stringify!($name),
                    || {
                        let _timed = $crate::hook_time::Hook::enter(&STAT);
                        handler(&call)
                    },
                    || call.original_result.take(),
                    || call.original_raw(call.$this, $(call.$arg),*),
                )
            }

            $crate::__hook_common!($name, $ret);
        }
    };
}

#[doc(hidden)]
#[macro_export]
macro_rules! __ident_u32 {
    ($i:ident) => {
        u32
    };
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;

    #[test]
    fn jmp_encodes_relative_targets() {
        assert_eq!(super::jmp(0x1000, 0x1005), [0xE9, 0, 0, 0, 0]);
        assert_eq!(super::jmp(0x1000, 0x0FFB), [0xE9, 0xF6, 0xFF, 0xFF, 0xFF]);
    }

    #[test]
    fn call_sites_decode_and_encode() {
        // Civ3's modal loop: `call 0x624B90` at 0x6053B4.
        let bytes = [0xE8, 0xD7, 0xF7, 0x01, 0x00];
        assert_eq!(super::call_target(0x60_53B4, &bytes), Some(0x62_4B90));
        assert_eq!(super::call_rel(0x60_53B4, 0x62_4B90), bytes);
        assert_eq!(super::call_target(0x1000, &[0xE9, 0, 0, 0, 0]), None);
        assert_eq!(super::call_target(0x1000, &[0xE8, 0, 0]), None);
        let to = 0x1000_2000;
        assert_eq!(super::call_target(0x60_53B4, &super::call_rel(0x60_53B4, to)), Some(to));
    }

    #[test]
    fn run_hook_catches_panic_before_original_and_falls_back_once() {
        let original_calls = Cell::new(0u32);
        let saved = Cell::new(None);
        let out = super::run_hook(
            "before_original",
            || -> u32 { panic!("boom before original") },
            || saved.take(),
            || {
                original_calls.set(original_calls.get() + 1);
                42
            },
        );
        assert_eq!(out, 42);
        assert_eq!(original_calls.get(), 1);
    }

    #[test]
    fn run_hook_does_not_reexecute_original_when_handler_panics_after_calling_it() {
        let original_calls = Cell::new(0u32);
        let saved = Cell::new(None);
        let out = super::run_hook(
            "after_original",
            || -> u32 {
                original_calls.set(original_calls.get() + 1);
                saved.set(Some(99));
                panic!("boom after original");
            },
            || saved.take(),
            || {
                original_calls.set(original_calls.get() + 1);
                123
            },
        );
        assert_eq!(out, 99);
        assert_eq!(original_calls.get(), 1);
    }

    #[test]
    fn sync_patches_to_slice_mirrors_in_range_patches_and_skips_out_of_range() {
        let mut rdata = vec![0xAAu8; 0x100];
        let patches = [
            // Inside .rdata: simulated GetAsyncKeyState IAT slot at 0x6650_0020.
            super::PatchSpan { addr: 0x6650_0020, bytes: 0x1234_5678u32.to_le_bytes().to_vec() },
            // Later patch overwriting part of the same region wins in order.
            super::PatchSpan { addr: 0x6650_0020, bytes: 0xDEAD_BEEFu32.to_le_bytes().to_vec() },
            // Inside .text (outside .rdata): must be skipped.
            super::PatchSpan { addr: 0x0040_1000, bytes: vec![0xE9, 1, 2, 3, 4] },
            // Partially straddling end of .rdata: must be skipped safely.
            super::PatchSpan { addr: 0x6650_00FE, bytes: vec![1, 2, 3, 4] },
            // Overflowing u32::MAX: must be skipped safely.
            super::PatchSpan { addr: u32::MAX - 1, bytes: vec![1, 2, 3, 4] },
        ];
        let synced = super::sync_patches_to_slice(&patches, 0x6650_0000, &mut rdata);
        assert_eq!(synced, 2);
        assert_eq!(&rdata[0x20..0x24], &0xDEAD_BEEFu32.to_le_bytes());
        assert_eq!(rdata[0x1F], 0xAA);
        assert_eq!(rdata[0x24], 0xAA);
        assert_eq!(rdata[0xFE], 0xAA);
        assert_eq!(rdata[0xFF], 0xAA);
    }

    #[test]
    fn sync_patch_to_snapshot_rejects_null_buffer() {
        assert_eq!(
            super::sync_patch_to_snapshot(0x6650_0020, &[1, 2, 3, 4], 0x6650_0000, 0x100, 0),
            Err(crate::MemError::Null)
        );
        assert_eq!(
            super::sync_patches_to_snapshot(0x6650_0000, 0x100, 0),
            Err(crate::MemError::Null)
        );
    }
}

/// Redirects one `call rel32` instruction (a call site) of a foreign
/// program to a Rust handler, for a function taking no arguments (cdecl,
/// so nothing to pop): a module with `install(site, expected, handler)`.
///
/// ```ignore
/// inproc::call_site_hook! {
///     /// The message pump call in the modal loop.
///     pub mod modal_pump() -> u32;
/// }
/// fn handler(call: &modal_pump::Call) -> u32 { before(); call.original() }
/// let hook = modal_pump::install(0x60_53B4, &[0xE8, 0xD7, 0xF7, 0x01, 0x00], handler)?;
/// ```
///
/// Unlike the function hooks, the handler is a plain `fn` kept in an
/// atomic, and no lock is held while it runs: it may call back into the
/// program, and the program may reach the same call site again from in
/// there (a nested dialog). The declared signature is the one assumption
/// that cannot be checked; the five bytes at the site are.
#[macro_export]
macro_rules! call_site_hook {
    ($(#[$m:meta])* $vis:vis mod $name:ident() -> $ret:ty;) => {
        $(#[$m])*
        $vis mod $name {
            #![allow(unsafe_code, dead_code, unused_imports)]
            use ::std::sync::atomic::Ordering::SeqCst;

            /// One pass through the call site.
            pub struct Call {
                original: u32,
                original_result: ::core::cell::Cell<::core::option::Option<$ret>>,
            }

            impl Call {
                #[cfg(target_arch = "x86")]
                fn original_raw(&self) -> $ret {
                    type Raw = extern "C" fn() -> $ret;
                    // SAFETY: `original` is the target of the checked
                    // `call rel32`, whose signature this macro
                    // invocation declares.
                    let f: Raw = unsafe { ::core::mem::transmute::<usize, Raw>(self.original as usize) };
                    f()
                }

                /// Calls the function the site called before.
                pub fn original(&self) -> $ret {
                    #[cfg(target_arch = "x86")]
                    {
                        let _original = $crate::hook_time::Original::enter();
                        let result = self.original_raw();
                        self.original_result.set(::core::option::Option::Some(result));
                        result
                    }
                    #[cfg(not(target_arch = "x86"))]
                    { unreachable!("call site hooks only run in 32-bit x86 processes") }
                }
            }

            /// The handler, a `fn(&Call) -> $ret` as an address (0: none).
            static HANDLER: ::std::sync::atomic::AtomicUsize = ::std::sync::atomic::AtomicUsize::new(0);
            static ORIGINAL: ::std::sync::atomic::AtomicU32 = ::std::sync::atomic::AtomicU32::new(0);
            static STAT: $crate::hook_time::Stat = $crate::hook_time::Stat::new(stringify!($name));
            static ACTIVE: ::std::sync::atomic::AtomicBool = ::std::sync::atomic::AtomicBool::new(false);

            #[cfg(target_arch = "x86")]
            extern "C" fn detour() -> $ret {
                let call = Call {
                    original: ORIGINAL.load(SeqCst),
                    original_result: ::core::cell::Cell::new(::core::option::Option::None),
                };
                let handler = HANDLER.load(SeqCst);
                if handler == 0 {
                    return call.original_raw();
                }
                // SAFETY: only `install` stores here, and only a
                // `fn(&Call) -> $ret`.
                let handler = unsafe { ::core::mem::transmute::<usize, fn(&Call) -> $ret>(handler) };
                $crate::hook::run_hook(
                    stringify!($name),
                    || {
                        let _timed = $crate::hook_time::Hook::enter(&STAT);
                        handler(&call)
                    },
                    || call.original_result.take(),
                    || call.original_raw(),
                )
            }

            /// An active patch; the call site is restored when dropped.
            pub struct Installed(Option<$crate::hook::CallSitePatch>);

            impl Installed {
                /// Address of the patched call site.
                pub fn patch_address(&self) -> Option<u32> {
                    self.0.as_ref().map($crate::hook::CallSitePatch::address)
                }

                /// Replacement bytes written at `patch_address()`.
                pub fn patched_bytes(&self) -> Option<&[u8]> {
                    self.0.as_ref().map(|p| p.patched_bytes().as_slice())
                }

                /// Re-writes the call site patch after an external restore.
                pub fn reapply(&self) -> Result<(), $crate::hook::HookError> {
                    match &self.0 {
                        Some(p) => p.reapply(),
                        None => Ok(()),
                    }
                }
            }

            impl Drop for Installed {
                fn drop(&mut self) {
                    drop(self.0.take());
                    HANDLER.store(0, SeqCst);
                    ACTIVE.store(false, SeqCst);
                }
            }

            /// Points the `call rel32` at `site`, whose bytes must be
            /// exactly `expected`, at `handler`.
            pub fn install(site: u32, expected: &[u8; 5], handler: fn(&Call) -> $ret) -> Result<Installed, $crate::hook::HookError> {
                #[cfg(target_arch = "x86")]
                {
                    if ACTIVE.swap(true, SeqCst) {
                        return Err($crate::hook::HookError::AlreadyInstalled);
                    }
                    let result = $crate::hook::CallSitePatch::install(site, expected, detour as *const () as usize as u32, |callee| {
                        ORIGINAL.store(callee, SeqCst);
                        HANDLER.store(handler as usize, SeqCst);
                    });
                    result.map(|p| Installed(Some(p))).inspect_err(|_| {
                        HANDLER.store(0, SeqCst);
                        ACTIVE.store(false, SeqCst);
                    })
                }
                #[cfg(not(target_arch = "x86"))]
                { let _ = (site, expected, handler); Err($crate::hook::HookError::Unsupported) }
            }
        }
    };
}

/// Declares a `__thiscall` function of a foreign 32-bit x86 program (called
/// as `__fastcall` with `edx` 0) that Rust code may call: a module with a
/// `Function` handle made by `Function::at(address, prologue)`, which
/// checks the function's first bytes (or a mod's `jmp rel32` there, see
/// [`check_function_start`]), and `Function::call(this, args...)`.
///
/// ```ignore
/// inproc::thiscall_fn! {
///     /// `Unit *Main_Screen_Form::find_visible_unit(this, x, y, excluded)`
///     pub fn find_visible_unit(this; x, y, excluded) -> u32;
/// }
/// let f = find_visible_unit::Function::at(0x4E_3F50, &[0x83, 0xEC, 0x1C, 0x53, 0x55])?;
/// let unit = f.call(screen, 10, 20, 0);
/// ```
///
/// What cannot be checked is the declaration (exactly these stack
/// arguments, the callee pops them) and the moment: call only on the
/// program's own thread, at a point where it would call the function
/// itself.
#[macro_export]
macro_rules! thiscall_fn {
    ($(#[$m:meta])* $vis:vis fn $name:ident($this:ident; $($arg:ident),*) -> $ret:ty;) => {
        $(#[$m])*
        $vis mod $name {
            #![allow(unsafe_code, dead_code)]

            /// The function, its start checked.
            #[derive(Copy, Clone, Debug, PartialEq, Eq)]
            pub struct Function(u32);

            impl Function {
                /// The function at `address`, which must start with
                /// `prologue` (or another mod's `jmp rel32`).
                pub fn at(address: u32, prologue: &[u8]) -> Result<Function, $crate::hook::HookError> {
                    #[cfg(target_arch = "x86")]
                    {
                        $crate::hook::check_function_start(address, prologue)?;
                        Ok(Function(address))
                    }
                    #[cfg(not(target_arch = "x86"))]
                    { let _ = (address, prologue); Err($crate::hook::HookError::Unsupported) }
                }

                pub fn address(self) -> u32 {
                    self.0
                }

                /// Calls it.
                pub fn call(self, $this: u32 $(, $arg: u32)*) -> $ret {
                    #[cfg(target_arch = "x86")]
                    {
                        type Raw = extern "fastcall" fn(u32, u32 $(, $crate::__ident_u32!($arg))*) -> $ret;
                        // SAFETY: `at` checked the function's start; the
                        // signature is this macro invocation's contract.
                        let f: Raw = unsafe { ::core::mem::transmute::<usize, Raw>(self.0 as usize) };
                        f($this, 0 $(, $arg)*)
                    }
                    #[cfg(not(target_arch = "x86"))]
                    { let _ = ($this $(, $arg)*); unreachable!("no foreign functions outside 32-bit x86 processes") }
                }
            }
        }
    };
}

/// Declares a `__cdecl` function of a foreign 32-bit x86 program (the
/// caller pops its arguments), as [`thiscall_fn!`](crate::thiscall_fn)
/// does for methods: `Function::at(address, prologue)` and
/// `Function::call(args...)`. The same caveats hold.
#[macro_export]
macro_rules! cdecl_fn {
    ($(#[$m:meta])* $vis:vis fn $name:ident($($arg:ident),*) -> $ret:ty;) => {
        $(#[$m])*
        $vis mod $name {
            #![allow(unsafe_code, dead_code)]

            /// The function, its start checked.
            #[derive(Copy, Clone, Debug, PartialEq, Eq)]
            pub struct Function(u32);

            impl Function {
                /// The function at `address`, which must start with
                /// `prologue` (or another mod's `jmp rel32`).
                pub fn at(address: u32, prologue: &[u8]) -> Result<Function, $crate::hook::HookError> {
                    #[cfg(target_arch = "x86")]
                    {
                        $crate::hook::check_function_start(address, prologue)?;
                        Ok(Function(address))
                    }
                    #[cfg(not(target_arch = "x86"))]
                    { let _ = (address, prologue); Err($crate::hook::HookError::Unsupported) }
                }

                pub fn address(self) -> u32 {
                    self.0
                }

                /// Calls it.
                pub fn call(self $(, $arg: u32)*) -> $ret {
                    #[cfg(target_arch = "x86")]
                    {
                        type Raw = extern "C" fn($($crate::__ident_u32!($arg)),*) -> $ret;
                        // SAFETY: `at` checked the function's start; the
                        // signature is this macro invocation's contract.
                        let f: Raw = unsafe { ::core::mem::transmute::<usize, Raw>(self.0 as usize) };
                        f($($arg),*)
                    }
                    #[cfg(not(target_arch = "x86"))]
                    { let _ = ($($arg,)*); unreachable!("no foreign functions outside 32-bit x86 processes") }
                }
            }
        }
    };
}

/// The parts of a hook module shared by all calling conventions: the
/// handler and original-function slots, `Installed`, `install_slot` and
/// `install_inline`. Expects `Call` and `trampoline` in the module.
#[doc(hidden)]
#[macro_export]
macro_rules! __hook_common {
    ($name:ident, $ret:ty) => {
            type Handler = ::std::boxed::Box<dyn Fn(&Call) -> $ret + Send + Sync>;
        static HANDLER: $crate::hook::HandlerSlot<Handler> = $crate::hook::HandlerSlot::new();
        /// This hook's time on the watched thread (`crate::hook_time`).
        static STAT: $crate::hook_time::Stat = $crate::hook_time::Stat::new(stringify!($name));
        /// The function to call as "original"; stays valid after
        /// uninstalling (slot: the old pointer; inline: the leaked
        /// trampoline), so a call racing an uninstall still works.
        static ORIGINAL: ::std::sync::atomic::AtomicU32 = ::std::sync::atomic::AtomicU32::new(0);
        static ACTIVE: ::std::sync::atomic::AtomicBool = ::std::sync::atomic::AtomicBool::new(false);
        use ::std::sync::atomic::Ordering::SeqCst;

            enum Patch {
            Slot($crate::hook::SlotPatch),
            Inline($crate::hook::InlinePatch),
            CallSite($crate::hook::CallSitePatch),
        }

        /// An active hook; uninstalls when dropped.
        pub struct Installed(Option<Patch>);

        impl Installed {
            /// Start address of the patched slot, prologue, or call site.
            pub fn patch_address(&self) -> Option<u32> {
                match self.0.as_ref()? {
                    Patch::Slot(p) => Some(p.address()),
                    Patch::Inline(p) => Some(p.address()),
                    Patch::CallSite(p) => Some(p.address()),
                }
            }

            /// Replacement bytes written at `patch_address()`.
            pub fn patched_bytes(&self) -> Option<&[u8]> {
                match self.0.as_ref()? {
                    Patch::Slot(p) => Some(p.patched_bytes().as_slice()),
                    Patch::Inline(p) => Some(p.patched_bytes()),
                    Patch::CallSite(p) => Some(p.patched_bytes().as_slice()),
                }
            }

            /// Re-writes this hook's patch after an external restore.
            pub fn reapply(&self) -> Result<(), $crate::hook::HookError> {
                match &self.0 {
                    Some(Patch::Slot(p)) => p.reapply(),
                    Some(Patch::Inline(p)) => p.reapply(),
                    Some(Patch::CallSite(p)) => p.reapply(),
                    None => Ok(()),
                }
            }
        }

        impl Drop for Installed {
            fn drop(&mut self) {
                // Restore the code first, then retire the handler (a call
                // still inside it keeps running it: it is never freed).
                drop(self.0.take());
                HANDLER.set(None);
                ACTIVE.store(false, SeqCst);
            }
        }

        fn claim() -> Result<(), $crate::hook::HookError> {
            if ACTIVE.swap(true, SeqCst) { Err($crate::hook::HookError::AlreadyInstalled) } else { Ok(()) }
        }

        /// Points the function-pointer `slot` at this hook.
        pub fn install_slot(
            slot: $crate::mem::Ptr32<u32>,
            handler: impl Fn(&Call) -> $ret + Send + Sync + 'static,
        ) -> Result<Installed, $crate::hook::HookError> {
            #[cfg(target_arch = "x86")]
            {
                claim()?;
                let result = (|| {
                    ORIGINAL.store(slot.read()?, SeqCst);
                    HANDLER.set(Some(Box::new(handler)));
                    $crate::hook::SlotPatch::replace(slot, trampoline as *const () as usize as u32)
                })();
                result.map(|p| Installed(Some(Patch::Slot(p)))).inspect_err(|_| {
                    HANDLER.set(None);
                    ACTIVE.store(false, SeqCst);
                })
            }
            #[cfg(not(target_arch = "x86"))]
            { let _ = (slot, handler); Err($crate::hook::HookError::Unsupported) }
        }

        /// Patches the start of `function`, whose first bytes must be
        /// exactly `prologue` (>= 5 bytes of self-contained instructions).
        pub fn install_inline(
            function: u32,
            prologue: &[u8],
            handler: impl Fn(&Call) -> $ret + Send + Sync + 'static,
        ) -> Result<Installed, $crate::hook::HookError> {
            #[cfg(target_arch = "x86")]
            {
                claim()?;
                let result = (|| {
                    $crate::hook::InlinePatch::check(function, prologue)?;
                    // Handler first: the jump may be taken the moment it
                    // is written. Until ORIGINAL is set, the trampoline
                    // cannot be reached (the jump is not written yet).
                    HANDLER.set(Some(Box::new(handler)));
                    $crate::hook::InlinePatch::install(function, prologue, trampoline as *const () as usize as u32, |t| {
                        ORIGINAL.store(t, SeqCst)
                    })
                })();
                result.map(|p| Installed(Some(Patch::Inline(p)))).inspect_err(|_| {
                    HANDLER.set(None);
                    ACTIVE.store(false, SeqCst);
                })
            }
            #[cfg(not(target_arch = "x86"))]
            { let _ = (function, prologue, handler); Err($crate::hook::HookError::Unsupported) }
        }

        /// Patches the start of `function`: like `install_inline` if it
        /// begins with `prologue`, like `install_over_jmp` if another mod
        /// (e.g. a newer release of it) redirects it with a `jmp rel32`.
        pub fn install_at_start(
            function: u32,
            prologue: &[u8],
            handler: impl Fn(&Call) -> $ret + Send + Sync + 'static,
        ) -> Result<Installed, $crate::hook::HookError> {
            let first = $crate::mem::Ptr32::<u8>::new(function).read()?;
            if first == 0xE9 && prologue.first() != Some(&0xE9) {
                install_over_jmp(function, handler)
            } else {
                install_inline(function, prologue, handler)
            }
        }

        /// Hooks a function another mod already redirects with a `jmp rel32`
        /// at its start (see `InlinePatch::install_over_jmp`).
        pub fn install_over_jmp(
            function: u32,
            handler: impl Fn(&Call) -> $ret + Send + Sync + 'static,
        ) -> Result<Installed, $crate::hook::HookError> {
            #[cfg(target_arch = "x86")]
            {
                claim()?;
                HANDLER.set(Some(Box::new(handler)));
                let result = $crate::hook::InlinePatch::install_over_jmp(function, trampoline as *const () as usize as u32, |t| {
                    ORIGINAL.store(t, SeqCst)
                });
                result.map(|p| Installed(Some(Patch::Inline(p)))).inspect_err(|_| {
                    HANDLER.set(None);
                    ACTIVE.store(false, SeqCst);
                })
            }
            #[cfg(not(target_arch = "x86"))]
            { let _ = (function, handler); Err($crate::hook::HookError::Unsupported) }
        }

        /// Points the `call rel32` at `site` (exactly `expected`) at this
        /// hook: only that caller is intercepted, and `original` calls the
        /// function it called. (The function then returns into the hook,
        /// not to the site: for a callee that looks at its return address,
        /// hook its caller's call instead.)
        pub fn install_call_site(
            site: u32,
            expected: &[u8; 5],
            handler: impl Fn(&Call) -> $ret + Send + Sync + 'static,
        ) -> Result<Installed, $crate::hook::HookError> {
            #[cfg(target_arch = "x86")]
            {
                claim()?;
                HANDLER.set(Some(Box::new(handler)));
                let result = $crate::hook::CallSitePatch::install(site, expected, trampoline as *const () as usize as u32, |callee| {
                    ORIGINAL.store(callee, SeqCst)
                });
                result.map(|p| Installed(Some(Patch::CallSite(p)))).inspect_err(|_| {
                    HANDLER.set(None);
                    ACTIVE.store(false, SeqCst);
                })
            }
            #[cfg(not(target_arch = "x86"))]
            { let _ = (site, expected, handler); Err($crate::hook::HookError::Unsupported) }
        }
    };
}

/// Like [`fastcall_hook!`] for `__stdcall` functions (Win32 APIs, callee
/// pops the stack arguments):
///
/// ```ignore
/// inproc::stdcall_hook! {
///     pub mod text_out(hdc, x, y, text, len) -> i32;
/// }
/// ```
#[macro_export]
macro_rules! stdcall_hook {
    ($(#[$m:meta])* $vis:vis mod $name:ident($($arg:ident),*) -> $ret:ty;) => {
        $(#[$m])*
        $vis mod $name {
            #![allow(unsafe_code, dead_code, unused_imports)]
            use super::*;

            /// One invocation of the hooked function.
            pub struct Call {
                $(pub $arg: u32,)*
                original: u32,
                original_result: ::core::cell::Cell<::core::option::Option<$ret>>,
            }

            impl Call {
                #[cfg(target_arch = "x86")]
                fn original_raw(&self, $($arg: u32),*) -> $ret {
                    type Raw = extern "stdcall" fn($($crate::__ident_u32!($arg)),*) -> $ret;
                    // SAFETY: `original` is the hooked function, whose
                    // signature is this macro invocation's contract.
                    let f: Raw = unsafe { ::core::mem::transmute::<usize, Raw>(self.original as usize) };
                    f($($arg),*)
                }

                /// Runs the original function with the same arguments.
                pub fn original(&self) -> $ret {
                    self.original_with($(self.$arg),*)
                }

                /// Runs the original function with other arguments.
                pub fn original_with(&self, $($arg: u32),*) -> $ret {
                    #[cfg(target_arch = "x86")]
                    {
                        let _original = $crate::hook_time::Original::enter();
                        let result = self.original_raw($($arg),*);
                        self.original_result.set(::core::option::Option::Some(result));
                        result
                    }
                    #[cfg(not(target_arch = "x86"))]
                    { let _ = ($($arg),*); unreachable!("hooks only run in 32-bit x86 processes") }
                }
            }

            #[cfg(target_arch = "x86")]
            extern "stdcall" fn trampoline($($arg: u32),*) -> $ret {
                let call = Call {
                    $($arg,)*
                    original: ORIGINAL.load(SeqCst),
                    original_result: ::core::cell::Cell::new(::core::option::Option::None),
                };
                let Some(handler) = HANDLER.get() else {
                    return call.original_raw($(call.$arg),*);
                };
                $crate::hook::run_hook(
                    stringify!($name),
                    || {
                        let _timed = $crate::hook_time::Hook::enter(&STAT);
                        handler(&call)
                    },
                    || call.original_result.take(),
                    || call.original_raw($(call.$arg),*),
                )
            }

            $crate::__hook_common!($name, $ret);
        }
    };
}

/// Like [`stdcall_hook!`] for `__cdecl` functions (the caller pops the
/// stack arguments):
///
/// ```ignore
/// inproc::cdecl_hook! {
///     pub mod present(rect) -> ();
/// }
/// ```
#[macro_export]
macro_rules! cdecl_hook {
    ($(#[$m:meta])* $vis:vis mod $name:ident($($arg:ident),*) -> $ret:ty;) => {
        $(#[$m])*
        $vis mod $name {
            #![allow(unsafe_code, dead_code, unused_imports)]
            use super::*;

            /// One invocation of the hooked function.
            pub struct Call {
                $(pub $arg: u32,)*
                original: u32,
                original_result: ::core::cell::Cell<::core::option::Option<$ret>>,
            }

            impl Call {
                #[cfg(target_arch = "x86")]
                fn original_raw(&self, $($arg: u32),*) -> $ret {
                    type Raw = extern "C" fn($($crate::__ident_u32!($arg)),*) -> $ret;
                    // SAFETY: `original` is the hooked function, whose
                    // signature is this macro invocation's contract.
                    let f: Raw = unsafe { ::core::mem::transmute::<usize, Raw>(self.original as usize) };
                    f($($arg),*)
                }

                /// Runs the original function with the same arguments.
                pub fn original(&self) -> $ret {
                    self.original_with($(self.$arg),*)
                }

                /// Runs the original function with other arguments.
                pub fn original_with(&self, $($arg: u32),*) -> $ret {
                    #[cfg(target_arch = "x86")]
                    {
                        let _original = $crate::hook_time::Original::enter();
                        let result = self.original_raw($($arg),*);
                        self.original_result.set(::core::option::Option::Some(result));
                        result
                    }
                    #[cfg(not(target_arch = "x86"))]
                    { let _ = ($($arg),*); unreachable!("hooks only run in 32-bit x86 processes") }
                }
            }

            #[cfg(target_arch = "x86")]
            extern "C" fn trampoline($($arg: u32),*) -> $ret {
                let call = Call {
                    $($arg,)*
                    original: ORIGINAL.load(SeqCst),
                    original_result: ::core::cell::Cell::new(::core::option::Option::None),
                };
                let Some(handler) = HANDLER.get() else {
                    return call.original_raw($(call.$arg),*);
                };
                $crate::hook::run_hook(
                    stringify!($name),
                    || {
                        let _timed = $crate::hook_time::Hook::enter(&STAT);
                        handler(&call)
                    },
                    || call.original_result.take(),
                    || call.original_raw($(call.$arg),*),
                )
            }

            $crate::__hook_common!($name, $ret);
        }
    };
}
