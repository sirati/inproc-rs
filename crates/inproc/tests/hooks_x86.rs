//! Hooks against real x86 code (32-bit Windows only; runs under Wine).
#![cfg(all(windows, target_arch = "x86"))]
#![allow(unsafe_code)]

use std::sync::atomic::{AtomicU32, Ordering};

// fastcall: ecx = this, edx = unused, one stack argument; returns this + 2·a.
// Starts with the same self-contained prologue as Civ III's
// Sprite_draw_on_map (sub esp,0Ch / push esi / push edi).
std::arch::global_asm!(
    ".globl _inproc_test_target",
    "_inproc_test_target:",
    ".byte 0x83, 0xec, 0x0c", // sub esp, 0Ch
    "push esi",
    "push edi",
    "mov eax, [esp+0x18]",
    "add eax, eax",
    "add eax, ecx",
    "pop edi",
    "pop esi",
    "add esp, 0x0c",
    "ret 4",
);

unsafe extern "fastcall" {
    fn inproc_test_target(this: u32, edx: u32, a: u32) -> u32;
}

fn call_target(this: u32, a: u32) -> u32 {
    // SAFETY: the assembly above has exactly this signature.
    unsafe { inproc_test_target(this, 0, a) }
}

// One hook module is shared by the cases, so one test runs them in turn
// (cargo runs tests in parallel).
#[test]
fn hook_cases_in_turn() {
    inline_hook_intercepts_calls_original_and_restores();
    inline_hook_refuses_unexpected_code();
    inline_hook_panic_does_not_unwind_or_double_call_original();
    inline_hook_reapplies_and_syncs_after_snapshot_restore();
}

inproc::fastcall_hook! {
    mod target_hook(this, edx; a) -> u32;
}

fn inline_hook_intercepts_calls_original_and_restores() {
    assert_eq!(call_target(10, 3), 16);
    let seen = std::sync::Arc::new(AtomicU32::new(0));
    let s = seen.clone();
    let addr = inproc_test_target as *const () as usize as u32;
    let hook = target_hook::install_inline(addr, &[0x83, 0xEC, 0x0C, 0x56, 0x57], move |call| {
        s.store(call.a, Ordering::SeqCst);
        // Through the trampoline, with a modified argument, plus 1000.
        call.original_with(call.this, call.a + 1) + 1000
    })
    .expect("install");
    assert_eq!(call_target(10, 3), 10 + 8 + 1000);
    assert_eq!(seen.load(Ordering::SeqCst), 3);
    drop(hook);
    assert_eq!(call_target(10, 3), 16);
}

fn inline_hook_refuses_unexpected_code() {
    let addr = inproc_test_target as *const () as usize as u32;
    let err = target_hook::install_inline(addr, &[0x90, 0x90, 0x90, 0x90, 0x90], |c| c.original());
    assert!(matches!(err, Err(inproc::hook::HookError::UnexpectedCode { .. })));
    assert_eq!(call_target(1, 1), 3);
}

fn inline_hook_panic_does_not_unwind_or_double_call_original() {
    let addr = inproc_test_target as *const () as usize as u32;
    let prologue = [0x83, 0xEC, 0x0C, 0x56, 0x57];

    // Panic before calling original: falls back to original once.
    let hook = target_hook::install_inline(addr, &prologue, |_call| -> u32 {
        panic!("panic before original");
    })
    .expect("install");
    assert_eq!(call_target(10, 3), 16);
    drop(hook);

    // Panic after calling original with modified args: returns the already
    // computed result rather than calling original a second time.
    let hook = target_hook::install_inline(addr, &prologue, |call| -> u32 {
        let _r = call.original_with(call.this, call.a + 10);
        panic!("panic after original");
    })
    .expect("install");
    assert_eq!(call_target(10, 3), 10 + 2 * 13);
    drop(hook);
}

fn inline_hook_reapplies_and_syncs_after_snapshot_restore() {
    let addr = inproc_test_target as *const () as usize as u32;
    let prologue = [0x83, 0xEC, 0x0C, 0x56, 0x57];
    let hook = target_hook::install_inline(addr, &prologue, |call| call.original() + 500)
        .expect("install");
    assert_eq!(call_target(10, 3), 516);
    assert_eq!(hook.patch_address(), Some(addr));

    // Mirror active patches into a simulated snapshot buffer.
    let mut snapshot = vec![0xCCu8; 32];
    let synced = inproc::hook::sync_patches_to_snapshot(
        addr.wrapping_sub(8),
        32,
        snapshot.as_mut_ptr() as u32,
    )
    .expect("sync");
    assert_eq!(synced, 1);
    assert_eq!(&snapshot[8..13], hook.patched_bytes().unwrap());

    // Simulate an external snapshot restore wiping our prologue jump.
    inproc::hook::write_code(addr, &prologue).expect("restore");
    assert_eq!(call_target(10, 3), 16);

    // Re-apply via range helper restores the hook cleanly.
    let reapplied = inproc::hook::reapply_patches_in_range(addr.wrapping_sub(8), 32)
        .expect("reapply");
    assert_eq!(reapplied, 1);
    assert_eq!(call_target(10, 3), 516);
    drop(hook);
    assert_eq!(call_target(10, 3), 16);
}
