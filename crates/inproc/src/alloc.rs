//! A sharded global allocator that keeps injected code off the host program's
//! process heap and eliminates cross-thread lock contention on the priority
//! (game) thread.
//!
//! Rust's default Windows allocator uses `HeapAlloc(GetProcessHeap())`, the
//! heap the game itself allocates from. Background bridge threads allocate
//! megabytes per second, so sharing either the process heap or a single
//! private heap stalls the game thread behind background frees and allocations.
//!
//! [`PrivateHeap`] maintains independent `HEAP_NO_SERIALIZE` private heaps:
//!
//! * Shard `0` is reserved exclusively for a pinned priority thread (set via
//!   [`pin_current_thread`] or [`PrivateHeap::pin_current_thread`]). Worker
//!   threads never acquire shard `0`'s lock.
//! * Shards `1..=32` serve all other threads, selected by hashing
//!   `GetCurrentThreadId()` with no OS TLS destructors.
//! * Every allocation carries an aligned two-word header storing the raw
//!   `HeapAlloc` pointer and owning shard index (reused as an intrusive lock-free
//!   Treiber stack link on cross-thread frees).
//! * Cross-thread frees involving shard `0` push lock-free onto the owning
//!   shard's Treiber stack and are drained in bounded batches only by the owning
//!   shard. Worker-to-worker cross-thread frees attempt a non-blocking
//!   `try_lock_once` first so exited or idle worker shards reclaim immediately
//!   without leaking.

use std::alloc::{GlobalAlloc, Layout};
use std::cell::UnsafeCell;
use std::ffi::c_void;
use std::sync::atomic::{AtomicBool, AtomicPtr, AtomicU32, AtomicU64, Ordering};

/// What `HeapAlloc` guarantees (`MEMORY_ALLOCATION_ALIGNMENT`).
#[cfg(target_pointer_width = "32")]
const HEAP_ALIGN: usize = 8;
#[cfg(target_pointer_width = "64")]
const HEAP_ALIGN: usize = 16;

/// Shard index reserved exclusively for the pinned priority (game) thread.
const PRIORITY_SHARD: usize = 0;

/// Number of worker shards (must be a power of two).
const WORKER_SHARDS: usize = 32;

/// Total shards per [`PrivateHeap`]: shard 0 (priority) plus `WORKER_SHARDS`.
const SHARD_COUNT: usize = 1 + WORKER_SHARDS;

/// Tag stored in [`AllocHeader`] for allocations served from `detach_heap`.
const SHARD_DETACH: usize = 0xFF;

/// Maximum deferred cross-thread frees drained during a single `alloc`,
/// `dealloc`, or `realloc` call so reclamation stays bounded in latency.
const DRAIN_BATCH: usize = 64;

/// Set when the process is terminating (`DllMain(DLL_PROCESS_DETACH)` with
/// `reserved != NULL`). Once set, other threads have already been terminated
/// by the OS without running `Drop`, so spinning on any shard guard would
/// deadlock.
static PROCESS_DETACHING: AtomicBool = AtomicBool::new(false);

/// Process-wide priority thread ID (0 when unset). Used by [`PrivateHeap`]
/// instances that do not configure a per-instance priority thread.
static GLOBAL_PRIORITY_TID: AtomicU32 = AtomicU32::new(0);

/// Marks the process as detaching during `ExitProcess` so [`PrivateHeap`]
/// never spins on a guard abandoned by a terminated thread.
pub fn mark_process_detaching() {
    PROCESS_DETACHING.store(true, Ordering::Release);
}

/// Dedicates shard `0` of every [`PrivateHeap`] (unless overridden on an
/// instance) exclusively to the calling thread.
///
/// Safe to call from `DllMain` or any hook (allocates nothing and takes no
/// locks). Returns the previous global priority thread ID, or `0` if none was
/// set.
pub fn pin_current_thread() -> u32 {
    set_priority_thread(sys::current_thread_id())
}

/// Sets the process-wide priority thread ID that owns shard `0` (`0` clears
/// the assignment). Returns the previous ID.
pub fn set_priority_thread(thread_id: u32) -> u32 {
    GLOBAL_PRIORITY_TID.swap(thread_id, Ordering::Release)
}

/// Returns the current process-wide priority thread ID (`0` if unset).
pub fn priority_thread_id() -> u32 {
    GLOBAL_PRIORITY_TID.load(Ordering::Relaxed)
}

/// Per-shard hold tracker for [`watchdog`], padded to 128 bytes to avoid
/// cache-line false sharing across x86 (64B) and Apple Silicon (128B) cores.
#[repr(align(128))]
struct WatchSlot {
    holder: AtomicU32,
    held_since: AtomicU64,
}

impl WatchSlot {
    const fn new() -> Self {
        Self {
            holder: AtomicU32::new(0),
            held_since: AtomicU64::new(0),
        }
    }
}

/// Who holds each shard's guard and since when (`GetTickCount64` ms), for
/// [`watchdog`]: `holder == 0` when free.
static WATCH_SLOTS: [WatchSlot; SHARD_COUNT] = [const { WatchSlot::new() }; SHARD_COUNT];

/// Intrusive union stored in [`AllocHeader`].
///
/// While an allocation is live, `shard` holds the owning shard index (or
/// [`SHARD_DETACH`]). Once a non-owning thread pushes the freed allocation onto
/// the owning shard's Treiber free list, `next` holds the next queued header
/// with full pointer provenance.
#[repr(C)]
union HeaderMeta {
    shard: usize,
    next: *mut AllocHeader,
}

/// Prefix written immediately before every returned allocation pointer.
///
/// Exactly `HEAP_ALIGN` bytes on both 32-bit (8 B) and 64-bit (16 B) targets,
/// so normal allocations (`align <= HEAP_ALIGN`) stay `HEAP_ALIGN`-aligned with
/// `raw_block == header` and remain eligible for in-place `HeapReAlloc`.
#[repr(C)]
struct AllocHeader {
    raw_block: *mut u8,
    meta: HeaderMeta,
}

const HEADER_SIZE: usize = std::mem::size_of::<AllocHeader>();
const _: () = assert!(HEADER_SIZE == HEAP_ALIGN);
const _: () = assert!(std::mem::align_of::<AllocHeader>() <= HEAP_ALIGN);

#[inline]
fn worker_shard_for_tid(tid: u32) -> usize {
    // Windows thread IDs are typically sequential multiples of 4. Mixing with
    // lowbias32 distributes both 4-aligned and sequential IDs evenly across
    // shards 1..=WORKER_SHARDS.
    let mut x = tid;
    x ^= x >> 16;
    x = x.wrapping_mul(0x7FEB_352D);
    x ^= x >> 15;
    x = x.wrapping_mul(0x846C_A68B);
    x ^= x >> 16;
    1 + ((x as usize) & (WORKER_SHARDS - 1))
}

#[repr(align(128))]
struct Shard {
    heap: AtomicPtr<c_void>,
    busy: AtomicBool,
    /// Lock-free MPSC Treiber stack of headers returned by other threads.
    pending_free: AtomicPtr<AllocHeader>,
    /// Remainder of drained `pending_free` blocks not yet freed. Accessed only
    /// while `busy` is held by the current thread.
    local_pending: UnsafeCell<*mut AllocHeader>,
}

// SAFETY: `heap`, `busy`, and `pending_free` are atomic; `local_pending` is
// accessed exclusively while holding a `Guard` over `busy`; all heap handles
// and queued header pointers are process-wide and valid from any thread.
unsafe impl Send for Shard {}
unsafe impl Sync for Shard {}

impl Shard {
    const fn new() -> Self {
        Self {
            heap: AtomicPtr::new(std::ptr::null_mut()),
            busy: AtomicBool::new(false),
            pending_free: AtomicPtr::new(std::ptr::null_mut()),
            local_pending: UnsafeCell::new(std::ptr::null_mut()),
        }
    }

    fn heap_or_create(&self, create: impl FnOnce() -> *mut c_void) -> *mut c_void {
        let heap = self.heap.load(Ordering::Acquire);
        if !heap.is_null() {
            return heap;
        }
        let created = create();
        if created.is_null() {
            // Never fall back to the host process heap with HEAP_NO_SERIALIZE.
            // A racing creator may have published a private heap; otherwise
            // allocation fails cleanly by returning null.
            return self.heap.load(Ordering::Acquire);
        }
        match self.heap.compare_exchange(
            std::ptr::null_mut(),
            created,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => created,
            Err(winner) => {
                // SAFETY: `created` is ours and nothing has allocated from it.
                unsafe { sys::heap_destroy(created) };
                winner
            }
        }
    }

    fn try_lock_once(&self, shard_id: usize) -> Option<Guard<'_>> {
        if !self.busy.swap(true, Ordering::Acquire) {
            let slot = &WATCH_SLOTS[shard_id];
            let tid = sys::current_thread_id();
            let claimed_watch = slot
                .holder
                .compare_exchange(0, tid, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok();
            if claimed_watch {
                slot.held_since.store(sys::tick_count_ms().max(1), Ordering::Release);
            }
            Some(Guard {
                busy: &self.busy,
                shard_id,
                claimed_watch,
            })
        } else {
            None
        }
    }

    fn lock(&self, shard_id: usize) -> Guard<'_> {
        let mut tries = 0u32;
        loop {
            if let Some(guard) = self.try_lock_once(shard_id) {
                return guard;
            }
            while self.busy.load(Ordering::Relaxed) {
                tries = tries.saturating_add(1);
                if tries < 64 {
                    std::hint::spin_loop();
                } else if tries < 4096 {
                    sys::switch_to_thread();
                } else {
                    // Holder descheduled for long (e.g. under emulation): timed
                    // sleep rather than an OS futex wait that can lose wakeups.
                    sys::sleep_ms(1);
                }
            }
        }
    }

    /// Lock-free push onto this shard's deferred free list.
    fn push_pending(&self, node: *mut AllocHeader) {
        let mut head = self.pending_free.load(Ordering::Relaxed);
        loop {
            // SAFETY: caller exclusively owns `node`; switch `meta` to `next`
            // before publishing it into the Treiber stack.
            unsafe { (*node).meta.next = head };
            match self.pending_free.compare_exchange_weak(
                head,
                node,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => return,
                Err(actual) => head = actual,
            }
        }
    }

    /// Drains up to `limit` deferred frees (`usize::MAX` for all) while the
    /// caller holds `_guard` for this shard.
    fn drain_locked(&self, _guard: &Guard<'_>, heap: *mut c_void, limit: usize) {
        let mut freed = 0usize;
        // SAFETY: `_guard` grants exclusive access to `self.local_pending`.
        let local = unsafe { &mut *self.local_pending.get() };
        loop {
            while freed < limit {
                let node = *local;
                if node.is_null() {
                    break;
                }
                // SAFETY: `node` was pushed by `push_pending` so `meta.next` is
                // active and `raw_block` belongs to `heap`. Copy both out before
                // freeing `raw_block`, because `node` resides inside it.
                let (next, raw_block) = unsafe { ((*node).meta.next, (*node).raw_block) };
                *local = next;
                // SAFETY: `raw_block` came from `heap`, serialized by `_guard`.
                unsafe { sys::heap_free(heap, sys::HEAP_NO_SERIALIZE, raw_block.cast()) };
                freed += 1;
            }
            if freed >= limit {
                break;
            }
            if self.pending_free.load(Ordering::Acquire).is_null() {
                break;
            }
            let batch = self.pending_free.swap(std::ptr::null_mut(), Ordering::AcqRel);
            if batch.is_null() {
                break;
            }
            *local = batch;
        }
    }
}

struct Guard<'a> {
    busy: &'a AtomicBool,
    shard_id: usize,
    claimed_watch: bool,
}

impl Drop for Guard<'_> {
    fn drop(&mut self) {
        if self.claimed_watch {
            let slot = &WATCH_SLOTS[self.shard_id];
            slot.held_since.store(0, Ordering::Relaxed);
            slot.holder.store(0, Ordering::Release);
        }
        self.busy.store(false, Ordering::Release);
    }
}

/// A sharded private heap for `#[global_allocator]`; see the module docs.
pub struct PrivateHeap {
    shards: [Shard; SHARD_COUNT],
    /// Serialized fallback heap used only if a shard's `busy` guard is
    /// abandoned during process detach.
    detach_heap: AtomicPtr<c_void>,
    /// Per-instance priority thread ID (0 defers to [`GLOBAL_PRIORITY_TID`]).
    priority_tid: AtomicU32,
    /// Per-instance detach flag (mirrors [`PROCESS_DETACHING`] for tests).
    detaching: AtomicBool,
}

impl Default for PrivateHeap {
    fn default() -> Self {
        Self::new()
    }
}

impl PrivateHeap {
    pub const fn new() -> Self {
        Self {
            shards: [const { Shard::new() }; SHARD_COUNT],
            detach_heap: AtomicPtr::new(std::ptr::null_mut()),
            priority_tid: AtomicU32::new(0),
            detaching: AtomicBool::new(false),
        }
    }

    /// Total number of shards (1 priority shard + 32 worker shards).
    pub const fn shard_count() -> usize {
        SHARD_COUNT
    }

    /// Dedicates shard `0` of this [`PrivateHeap`] exclusively to the calling
    /// thread. Returns the previous per-instance priority thread ID (`0` if
    /// unset).
    pub fn pin_current_thread(&self) -> u32 {
        self.set_priority_thread(sys::current_thread_id())
    }

    /// Sets the per-instance priority thread ID for shard `0` (`0` clears the
    /// override and defers to [`priority_thread_id`]). Returns the previous
    /// per-instance ID.
    pub fn set_priority_thread(&self, thread_id: u32) -> u32 {
        self.priority_tid.swap(thread_id, Ordering::Release)
    }

    /// Returns the effective priority thread ID for this heap (per-instance if
    /// non-zero, otherwise global).
    #[inline]
    pub fn priority_thread_id(&self) -> u32 {
        let inst = self.priority_tid.load(Ordering::Relaxed);
        if inst != 0 {
            inst
        } else {
            GLOBAL_PRIORITY_TID.load(Ordering::Relaxed)
        }
    }

    /// Drains all queued cross-thread frees across every shard.
    ///
    /// No-op during process detach.
    pub fn drain_pending(&self) {
        if self.is_detaching() {
            return;
        }
        for (shard_id, shard) in self.shards.iter().enumerate() {
            let heap = shard.heap.load(Ordering::Acquire);
            if heap.is_null() {
                continue;
            }
            let guard = shard.lock(shard_id);
            shard.drain_locked(&guard, heap, usize::MAX);
        }
    }

    #[inline]
    fn is_detaching(&self) -> bool {
        PROCESS_DETACHING.load(Ordering::Acquire) || self.detaching.load(Ordering::Acquire)
    }

    #[inline]
    fn shard_index_for(&self, tid: u32) -> usize {
        let prio = self.priority_thread_id();
        if tid != 0 && tid == prio {
            PRIORITY_SHARD
        } else {
            worker_shard_for_tid(tid)
        }
    }

    #[inline]
    fn current_shard_index(&self) -> usize {
        self.shard_index_for(sys::current_thread_id())
    }

    /// The fallback heap used only if a shard guard was abandoned during
    /// process detach. Created serialized (`flags = 0`) so it needs no spin
    /// guard and never touches a potentially torn shard heap.
    fn detach_heap(&self) -> *mut c_void {
        let existing = self.detach_heap.load(Ordering::Acquire);
        if !existing.is_null() {
            return existing;
        }
        // SAFETY: a fresh serialized private heap for process teardown.
        let created = unsafe { sys::heap_create(0) };
        if created.is_null() {
            return self.detach_heap.load(Ordering::Acquire);
        }
        match self.detach_heap.compare_exchange(
            std::ptr::null_mut(),
            created,
            Ordering::AcqRel,
            Ordering::Acquire,
        ) {
            Ok(_) => created,
            Err(winner) => {
                // SAFETY: `created` is ours and nothing has allocated from it.
                unsafe { sys::heap_destroy(created) };
                winner
            }
        }
    }

    fn raw_alloc(&self, layout: Layout, flags: u32) -> *mut u8 {
        self.raw_alloc_with(layout, flags, || {
            // SAFETY: growable private heap serialized by our shard guard.
            unsafe { sys::heap_create(sys::HEAP_NO_SERIALIZE) }
        })
    }

    fn raw_alloc_with(
        &self,
        layout: Layout,
        flags: u32,
        create: impl FnOnce() -> *mut c_void,
    ) -> *mut u8 {
        let over_aligned = layout.align() > HEAP_ALIGN;
        let total = if over_aligned {
            let Some(t) = layout
                .size()
                .checked_add(layout.align() - 1)
                .and_then(|n| n.checked_add(HEADER_SIZE))
            else {
                return std::ptr::null_mut();
            };
            t
        } else {
            let Some(t) = layout.size().checked_add(HEADER_SIZE) else {
                return std::ptr::null_mut();
            };
            t
        };

        let shard_id = self.current_shard_index();
        let shard = &self.shards[shard_id];

        let (raw_block, owner_tag) = if self.is_detaching() {
            match shard.try_lock_once(shard_id) {
                Some(_guard) => {
                    let heap = shard.heap_or_create(create);
                    if heap.is_null() {
                        return std::ptr::null_mut();
                    }
                    // SAFETY: valid heap handle, serialized by `_guard`.
                    let p = unsafe {
                        sys::heap_alloc(heap, sys::HEAP_NO_SERIALIZE | flags, total) as *mut u8
                    };
                    (p, shard_id)
                }
                None => {
                    // A terminated thread abandoned `shard.busy`; allocate from
                    // a fresh serialized heap instead of spinning or touching
                    // the potentially torn shard heap.
                    let heap = self.detach_heap();
                    if heap.is_null() {
                        return std::ptr::null_mut();
                    }
                    // SAFETY: `detach_heap` is serialized by the OS.
                    let p = unsafe { sys::heap_alloc(heap, flags, total) as *mut u8 };
                    (p, SHARD_DETACH)
                }
            }
        } else {
            let heap = shard.heap_or_create(create);
            if heap.is_null() {
                return std::ptr::null_mut();
            }
            let guard = shard.lock(shard_id);
            shard.drain_locked(&guard, heap, DRAIN_BATCH);
            // SAFETY: valid heap handle, serialized by `guard`.
            let p =
                unsafe { sys::heap_alloc(heap, sys::HEAP_NO_SERIALIZE | flags, total) as *mut u8 };
            (p, shard_id)
        };

        if raw_block.is_null() {
            return std::ptr::null_mut();
        }

        let aligned = if over_aligned {
            let raw_addr = raw_block as usize;
            let start = raw_addr + HEADER_SIZE;
            let mask = layout.align() - 1;
            let aligned_addr = (start + mask) & !mask;
            // SAFETY: `aligned_addr - raw_addr <= HEADER_SIZE + align - 1`,
            // keeping `[aligned .. aligned + layout.size())` inside `total`.
            unsafe { raw_block.add(aligned_addr - raw_addr) }
        } else {
            // SAFETY: `total == layout.size() + HEADER_SIZE`.
            unsafe { raw_block.add(HEADER_SIZE) }
        };

        // SAFETY: `aligned - HEADER_SIZE >= raw_block` and is aligned to
        // `max(HEAP_ALIGN, layout.align())`, which is a multiple of
        // `HEADER_SIZE >= align_of::<AllocHeader>()`.
        let header = unsafe { (aligned as *mut AllocHeader).sub(1) };
        unsafe {
            header.write(AllocHeader {
                raw_block,
                meta: HeaderMeta { shard: owner_tag },
            });
        }
        aligned
    }

    fn raw_free(&self, ptr: *mut u8, _layout: Layout) {
        if ptr.is_null() || self.is_detaching() {
            // During `ExitProcess` (`DLL_PROCESS_DETACH`), other threads may
            // have died mid-allocation and the OS reclaims the entire address
            // space immediately after `DllMain` returns.
            return;
        }
        // SAFETY: every live allocation returned by `raw_alloc` has an aligned
        // `AllocHeader` immediately before `ptr`.
        let header = unsafe { (ptr as *mut AllocHeader).sub(1) };
        let (raw_block, owner) = unsafe { ((*header).raw_block, (*header).meta.shard) };

        if owner == SHARD_DETACH {
            let heap = self.detach_heap.load(Ordering::Acquire);
            if !heap.is_null() {
                // SAFETY: `detach_heap` is serialized (flags = 0).
                unsafe { sys::heap_free(heap, 0, raw_block.cast()) };
            }
            return;
        }
        if owner >= SHARD_COUNT {
            return;
        }

        let my_shard = self.current_shard_index();
        let shard = &self.shards[owner];

        if owner == my_shard {
            let heap = shard.heap.load(Ordering::Acquire);
            if heap.is_null() {
                return;
            }
            let guard = shard.lock(owner);
            // SAFETY: `raw_block` came from `heap`, serialized by `guard`.
            unsafe { sys::heap_free(heap, sys::HEAP_NO_SERIALIZE, raw_block.cast()) };
            shard.drain_locked(&guard, heap, DRAIN_BATCH);
            return;
        }

        // Cross-thread free:
        // - The priority thread (`PRIORITY_SHARD`) never touches any worker
        //   shard's lock.
        // - Worker threads never touch the priority shard's lock.
        // - Between worker shards, try a non-blocking `try_lock_once` so idle
        //   or exited worker shards reclaim memory immediately without waiting.
        if my_shard != PRIORITY_SHARD && owner != PRIORITY_SHARD {
            if let Some(guard) = shard.try_lock_once(owner) {
                let heap = shard.heap.load(Ordering::Acquire);
                if !heap.is_null() {
                    // SAFETY: `raw_block` came from `heap`, serialized by `guard`.
                    unsafe { sys::heap_free(heap, sys::HEAP_NO_SERIALIZE, raw_block.cast()) };
                    shard.drain_locked(&guard, heap, DRAIN_BATCH);
                }
                return;
            }
        }

        shard.push_pending(header);
    }
}

// SAFETY: each shard owns one heap handle serialized by its `busy` guard;
// cross-thread frees route back to the owning shard via lock-free Treiber
// stacks. Layout, alignment, and detach requirements are met above.
unsafe impl GlobalAlloc for PrivateHeap {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        self.raw_alloc(layout, 0)
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        self.raw_alloc(layout, sys::HEAP_ZERO_MEMORY)
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        self.raw_free(ptr, layout)
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if !self.is_detaching() && layout.align() <= HEAP_ALIGN {
            // SAFETY: `ptr` was allocated by `self` with an `AllocHeader` right
            // before it.
            let header = unsafe { (ptr as *mut AllocHeader).sub(1) };
            let (raw_block, owner) = unsafe { ((*header).raw_block, (*header).meta.shard) };
            let my_shard = self.current_shard_index();
            if owner == my_shard && raw_block == header.cast::<u8>() {
                let Some(new_total) = new_size.checked_add(HEADER_SIZE) else {
                    return std::ptr::null_mut();
                };
                let shard = &self.shards[my_shard];
                let heap = shard.heap.load(Ordering::Acquire);
                if heap.is_null() {
                    return std::ptr::null_mut();
                }
                let guard = shard.lock(my_shard);
                shard.drain_locked(&guard, heap, DRAIN_BATCH);
                // SAFETY: `raw_block` came from `heap`, serialized by `guard`.
                let new_raw = unsafe {
                    sys::heap_realloc(heap, sys::HEAP_NO_SERIALIZE, raw_block.cast(), new_total)
                        as *mut u8
                };
                drop(guard);
                if new_raw.is_null() {
                    return std::ptr::null_mut();
                }
                let new_header = new_raw.cast::<AllocHeader>();
                // SAFETY: `new_total >= HEADER_SIZE` and `new_raw` is
                // `HEAP_ALIGN`-aligned.
                unsafe {
                    new_header.write(AllocHeader {
                        raw_block: new_raw,
                        meta: HeaderMeta { shard: my_shard },
                    });
                    return new_raw.add(HEADER_SIZE);
                }
            }
        }
        let Ok(new_layout) = Layout::from_size_align(new_size, layout.align()) else {
            return std::ptr::null_mut();
        };
        let new = self.raw_alloc(new_layout, 0);
        if !new.is_null() {
            // SAFETY: both blocks are valid for the smaller size and distinct.
            unsafe { std::ptr::copy_nonoverlapping(ptr, new, layout.size().min(new_size)) };
            self.raw_free(ptr, layout);
        }
        new
    }
}

/// Progress counters a [`watchdog`] watches: a name and a counter its
/// thread bumps whenever it makes progress (e.g. once per round).
pub type Watched = &'static [(&'static str, &'static AtomicU64)];

/// Starts a thread that notes in `path` (appended) when any shard's allocator
/// guard is held for seconds (by which thread), or a `watched` counter stops
/// moving, and when that ends. It allocates nothing once running and writes
/// straight to the file, so it reports even when every other thread (the logger
/// too) is stuck on the heap. For diagnosing hangs.
pub fn watchdog(path: &std::path::Path, watched: Watched) -> std::io::Result<()> {
    use std::fmt::Write as _;
    use std::io::Write;
    let mut file = std::fs::OpenOptions::new().create(true).append(true).open(path)?;
    std::thread::Builder::new().name("civ3r-watchdog".into()).spawn(move || {
        const STUCK_MS: u64 = 2000;
        let mut reported_hold = [(0u32, 0u64); SHARD_COUNT];
        let mut seen = [(0u64, 0u64, false); 16];
        loop {
            std::thread::sleep(std::time::Duration::from_millis(500));
            let mut line = Line::default();
            let now = sys::tick_count_ms();
            for (shard_id, slot) in WATCH_SLOTS.iter().enumerate() {
                let since = slot.held_since.load(Ordering::Acquire);
                let holder = slot.holder.load(Ordering::Acquire);
                let since_confirm = slot.held_since.load(Ordering::Relaxed);
                let active = holder != 0 && since != 0 && since == since_confirm;
                let held_ms = now.saturating_sub(since);
                let reported = &mut reported_hold[shard_id];
                if active && held_ms >= STUCK_MS && *reported != (holder, since) {
                    *reported = (holder, since);
                    let _ = writeln!(
                        line,
                        "tick {now}: the allocator's guard held by thread {holder:#x} for {held_ms} ms (shard {shard_id})"
                    );
                } else if holder == 0 && reported.0 != 0 {
                    let _ = writeln!(
                        line,
                        "tick {now}: the allocator's guard free again (was thread {:#x}, shard {shard_id})",
                        reported.0
                    );
                    *reported = (0, 0);
                }
            }
            for (i, (name, counter)) in watched.iter().enumerate().take(seen.len()) {
                let value = counter.load(Ordering::Relaxed);
                // (Not started yet.)
                if value == 0 {
                    continue;
                }
                let (last, at, stuck) = &mut seen[i];
                let stalled_ms = now.saturating_sub(*at);
                if value != *last || *at == 0 {
                    if *stuck {
                        let _ = writeln!(line, "tick {now}: {name} moves again after {stalled_ms} ms");
                    }
                    (*last, *at, *stuck) = (value, now, false);
                } else if !*stuck && stalled_ms >= STUCK_MS {
                    *stuck = true;
                    let _ = writeln!(line, "tick {now}: {name} has not moved for {stalled_ms} ms");
                }
            }
            if line.len > 0 {
                let _ = file.write_all(&line.buf[..line.len]);
            }
        }
    })?;
    Ok(())
}

/// A line of text in place (no allocation), cut off when full.
struct Line {
    buf: [u8; 1024],
    len: usize,
}

impl Default for Line {
    fn default() -> Self {
        Line {
            buf: [0; 1024],
            len: 0,
        }
    }
}

impl std::fmt::Write for Line {
    fn write_str(&mut self, s: &str) -> std::fmt::Result {
        let n = s.len().min(self.buf.len() - self.len);
        self.buf[self.len..self.len + n].copy_from_slice(&s.as_bytes()[..n]);
        self.len += n;
        Ok(())
    }
}

#[cfg(windows)]
mod sys {
    use std::ffi::c_void;
    use windows_sys::Win32::System::Memory::{
        HeapAlloc, HeapCreate, HeapDestroy, HeapFree, HeapReAlloc,
    };
    use windows_sys::Win32::System::SystemInformation::GetTickCount64;
    use windows_sys::Win32::System::Threading::{GetCurrentThreadId, Sleep, SwitchToThread};

    pub const HEAP_NO_SERIALIZE: u32 = windows_sys::Win32::System::Memory::HEAP_NO_SERIALIZE;
    pub const HEAP_ZERO_MEMORY: u32 = windows_sys::Win32::System::Memory::HEAP_ZERO_MEMORY;

    #[inline(always)]
    pub unsafe fn heap_create(flags: u32) -> *mut c_void {
        unsafe { HeapCreate(flags, 0, 0) }
    }

    #[inline(always)]
    pub unsafe fn heap_destroy(heap: *mut c_void) -> i32 {
        unsafe { HeapDestroy(heap) }
    }

    #[inline(always)]
    pub unsafe fn heap_alloc(heap: *mut c_void, flags: u32, size: usize) -> *mut c_void {
        unsafe { HeapAlloc(heap, flags, size) }
    }

    #[inline(always)]
    pub unsafe fn heap_realloc(
        heap: *mut c_void,
        flags: u32,
        ptr: *mut c_void,
        size: usize,
    ) -> *mut c_void {
        unsafe { HeapReAlloc(heap, flags, ptr, size) }
    }

    #[inline(always)]
    pub unsafe fn heap_free(heap: *mut c_void, flags: u32, ptr: *mut c_void) -> i32 {
        unsafe { HeapFree(heap, flags, ptr) }
    }

    #[inline(always)]
    pub fn current_thread_id() -> u32 {
        // SAFETY: plain read of this thread's ID from the TEB.
        unsafe { GetCurrentThreadId() }
    }

    #[inline(always)]
    pub fn tick_count_ms() -> u64 {
        // SAFETY: plain read of the monotonic tick counter.
        unsafe { GetTickCount64() }
    }

    #[inline(always)]
    pub fn switch_to_thread() {
        // SAFETY: yields this thread's time slice; no state.
        unsafe { SwitchToThread() };
    }

    #[inline(always)]
    pub fn sleep_ms(ms: u32) {
        // SAFETY: plain timed sleep of this thread.
        unsafe { Sleep(ms) };
    }
}

/// Strict checking heap backend used only by host (non-Windows) unit tests.
///
/// Enforces single-owner concurrency on `HEAP_NO_SERIALIZE` heaps, validates
/// shard ownership on every free and realloc, poisons freed bytes, and tracks
/// live allocation counts so unit tests can prove zero leaks and zero races.
#[cfg(all(not(windows), test))]
mod sys {
    use super::HEAP_ALIGN;
    use std::alloc::{GlobalAlloc, Layout, System};
    use std::collections::HashMap;
    use std::ffi::c_void;
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
    use std::sync::{Mutex, OnceLock};
    use std::time::{Duration, Instant};

    pub const HEAP_NO_SERIALIZE: u32 = 0x0000_0001;
    pub const HEAP_ZERO_MEMORY: u32 = 0x0000_0008;

    struct MockHeap {
        serialized: bool,
        in_use: AtomicBool,
        blocks: Mutex<HashMap<usize, Layout>>,
    }

    struct ConcurrencyGuard<'a>(&'a AtomicBool, bool);

    impl<'a> ConcurrencyGuard<'a> {
        fn enter(heap: &'a MockHeap) -> Self {
            if !heap.serialized {
                assert!(
                    !heap.in_use.swap(true, Ordering::AcqRel),
                    "concurrent unsynchronized access to HEAP_NO_SERIALIZE shard heap"
                );
            }
            Self(&heap.in_use, !heap.serialized)
        }
    }

    impl Drop for ConcurrencyGuard<'_> {
        fn drop(&mut self) {
            if self.1 {
                self.0.store(false, Ordering::Release);
            }
        }
    }

    pub unsafe fn heap_create(flags: u32) -> *mut c_void {
        let heap = Box::new(MockHeap {
            serialized: flags & HEAP_NO_SERIALIZE == 0,
            in_use: AtomicBool::new(false),
            blocks: Mutex::new(HashMap::new()),
        });
        Box::into_raw(heap).cast()
    }

    pub unsafe fn heap_destroy(heap: *mut c_void) -> i32 {
        if heap.is_null() {
            return 0;
        }
        // SAFETY: `heap` was created by `heap_create` and is no longer used.
        let boxed = unsafe { Box::from_raw(heap.cast::<MockHeap>()) };
        let blocks = boxed.blocks.into_inner().unwrap();
        for (addr, layout) in blocks {
            // SAFETY: each entry was allocated from `System` with `layout`.
            unsafe { System.dealloc(addr as *mut u8, layout) };
        }
        1
    }

    pub unsafe fn heap_alloc(heap: *mut c_void, flags: u32, size: usize) -> *mut c_void {
        assert!(!heap.is_null());
        // SAFETY: valid `MockHeap` handle.
        let h = unsafe { &*heap.cast::<MockHeap>() };
        let _guard = ConcurrencyGuard::enter(h);
        let Ok(layout) = Layout::from_size_align(size.max(1), HEAP_ALIGN) else {
            return std::ptr::null_mut();
        };
        let ptr = if flags & HEAP_ZERO_MEMORY != 0 {
            // SAFETY: `layout.size() >= 1`.
            unsafe { System.alloc_zeroed(layout) }
        } else {
            // SAFETY: `layout.size() >= 1`.
            let p = unsafe { System.alloc(layout) };
            if !p.is_null() {
                unsafe { p.write_bytes(0xCD, layout.size()) };
            }
            p
        };
        if ptr.is_null() {
            return std::ptr::null_mut();
        }
        let prev = h.blocks.lock().unwrap().insert(ptr as usize, layout);
        assert!(prev.is_none(), "duplicate pointer returned by System allocator");
        ptr.cast()
    }

    pub unsafe fn heap_realloc(
        heap: *mut c_void,
        _flags: u32,
        ptr: *mut c_void,
        size: usize,
    ) -> *mut c_void {
        assert!(!heap.is_null());
        // SAFETY: valid `MockHeap` handle.
        let h = unsafe { &*heap.cast::<MockHeap>() };
        let _guard = ConcurrencyGuard::enter(h);
        let mut map = h.blocks.lock().unwrap();
        let old_layout = map
            .remove(&(ptr as usize))
            .expect("heap_realloc called on pointer not owned by this shard heap");
        let new_size = size.max(1);
        let Ok(new_layout) = Layout::from_size_align(new_size, HEAP_ALIGN) else {
            map.insert(ptr as usize, old_layout);
            return std::ptr::null_mut();
        };
        // SAFETY: `ptr` was allocated from `System` with `old_layout`.
        let new_ptr = unsafe { System.realloc(ptr.cast(), old_layout, new_size) };
        if new_ptr.is_null() {
            map.insert(ptr as usize, old_layout);
            return std::ptr::null_mut();
        }
        map.insert(new_ptr as usize, new_layout);
        new_ptr.cast()
    }

    pub unsafe fn heap_free(heap: *mut c_void, _flags: u32, ptr: *mut c_void) -> i32 {
        assert!(!heap.is_null());
        // SAFETY: valid `MockHeap` handle.
        let h = unsafe { &*heap.cast::<MockHeap>() };
        let _guard = ConcurrencyGuard::enter(h);
        let layout = h
            .blocks
            .lock()
            .unwrap()
            .remove(&(ptr as usize))
            .expect("heap_free called on unknown or double-freed pointer for this shard heap");
        // SAFETY: `ptr` is exclusively owned and will be freed immediately.
        unsafe {
            ptr.cast::<u8>().write_bytes(0xDD, layout.size());
            System.dealloc(ptr.cast(), layout);
        }
        1
    }

    pub fn live_allocations(heap: *mut c_void) -> usize {
        if heap.is_null() {
            return 0;
        }
        // SAFETY: valid `MockHeap` handle.
        let h = unsafe { &*heap.cast::<MockHeap>() };
        h.blocks.lock().unwrap().len()
    }

    static NEXT_TID: AtomicU32 = AtomicU32::new(4);

    thread_local! {
        static TID: u32 = NEXT_TID.fetch_add(4, Ordering::Relaxed);
    }

    pub fn current_thread_id() -> u32 {
        TID.with(|&id| id)
    }

    static EPOCH: OnceLock<Instant> = OnceLock::new();

    pub fn tick_count_ms() -> u64 {
        EPOCH.get_or_init(Instant::now).elapsed().as_millis() as u64
    }

    pub fn switch_to_thread() {
        std::thread::yield_now();
    }

    pub fn sleep_ms(ms: u32) {
        std::thread::sleep(Duration::from_millis(ms as u64));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Barrier};
    use std::time::{Duration, Instant};

    static HEAP: PrivateHeap = PrivateHeap::new();

    fn destroy_isolated_heap(heap: &PrivateHeap) {
        for shard in &heap.shards {
            let h = shard.heap.swap(std::ptr::null_mut(), Ordering::AcqRel);
            if !h.is_null() {
                // SAFETY: isolated test owns all handles and no more ops run.
                unsafe { assert_ne!(sys::heap_destroy(h), 0) };
            }
        }
        let d = heap.detach_heap.swap(std::ptr::null_mut(), Ordering::AcqRel);
        if !d.is_null() {
            // SAFETY: isolated test owns detach handle.
            unsafe { assert_ne!(sys::heap_destroy(d), 0) };
        }
    }

    #[cfg(not(windows))]
    fn total_live_allocations(heap: &PrivateHeap) -> usize {
        let mut total = 0;
        for shard in &heap.shards {
            total += sys::live_allocations(shard.heap.load(Ordering::Acquire));
        }
        total += sys::live_allocations(heap.detach_heap.load(Ordering::Acquire));
        total
    }

    #[test]
    fn private_heap_honours_alignment_zeroing_and_realloc() {
        // SAFETY: plain allocator calls with valid layouts, freed in kind.
        unsafe {
            let tiny = Layout::from_size_align(1, 1).unwrap();
            let p1 = HEAP.alloc_zeroed(tiny);
            assert!(!p1.is_null());
            assert_eq!(*p1, 0);
            *p1 = 0x7E;
            let p1 = HEAP.realloc(p1, tiny, 17);
            assert!(!p1.is_null());
            assert_eq!(*p1, 0x7E);
            HEAP.dealloc(p1, Layout::from_size_align(17, 1).unwrap());

            let small = Layout::from_size_align(24, 8).unwrap();
            let p = HEAP.alloc_zeroed(small);
            assert!(!p.is_null());
            assert!(std::slice::from_raw_parts(p, 24).iter().all(|&b| b == 0));
            #[cfg(windows)]
            {
                let my_shard = HEAP.current_shard_index();
                assert_ne!(
                    HEAP.shards[my_shard].heap.load(Ordering::Acquire),
                    windows_sys::Win32::System::Memory::GetProcessHeap()
                );
            }
            let p = HEAP.realloc(p, small, 4096);
            assert!(!p.is_null());
            HEAP.dealloc(p, Layout::from_size_align(4096, 8).unwrap());

            for align in [1, 2, 4, 8, 16, 32, 64, 256, 4096] {
                let layout = Layout::from_size_align(100, align).unwrap();
                let p = HEAP.alloc_zeroed(layout);
                assert!(!p.is_null());
                assert_eq!(p as usize % align, 0, "align {align}");
                assert!(std::slice::from_raw_parts(p, 100).iter().all(|&b| b == 0));
                p.write_bytes(0xA5, 100);
                let q = HEAP.realloc(p, layout, 5000);
                assert!(!q.is_null());
                assert_eq!(q as usize % align, 0, "realloc align {align}");
                assert!(std::slice::from_raw_parts(q, 100).iter().all(|&b| b == 0xA5));
                let r = HEAP.realloc(q, Layout::from_size_align(5000, align).unwrap(), 40);
                assert!(!r.is_null());
                assert_eq!(r as usize % align, 0, "shrink align {align}");
                assert!(std::slice::from_raw_parts(r, 40).iter().all(|&b| b == 0xA5));
                HEAP.dealloc(r, Layout::from_size_align(40, align).unwrap());
            }
        }
    }

    /// A guard held for seconds and a counter that stops are both noted,
    /// and so is their end.
    #[test]
    fn the_watchdog_notes_a_held_guard_and_a_stopped_counter() {
        static COUNTER: AtomicU64 = AtomicU64::new(1);
        static WATCHED: [(&str, &AtomicU64); 1] = [("the counter", &COUNTER)];
        let path = std::env::temp_dir().join(format!("inproc-watchdog-{}.log", std::process::id()));
        let _ = std::fs::remove_file(&path);
        watchdog(&path, &WATCHED).unwrap();
        {
            let shard_id = HEAP.current_shard_index();
            let _held = HEAP.shards[shard_id].lock(shard_id);
            std::thread::sleep(Duration::from_millis(2800));
        }
        COUNTER.fetch_add(1, Ordering::Relaxed);
        std::thread::sleep(Duration::from_millis(1200));
        let text = std::fs::read_to_string(&path).unwrap();
        let _ = std::fs::remove_file(&path);
        let me = sys::current_thread_id();
        assert!(
            text.contains(&format!("the allocator's guard held by thread {me:#x}")),
            "{text}"
        );
        assert!(text.contains("the allocator's guard free again"), "{text}");
        assert!(text.contains("the counter has not moved"), "{text}");
        assert!(text.contains("the counter moves again"), "{text}");
    }

    #[test]
    fn concurrent_allocation_and_cross_thread_frees_stay_consistent() {
        let heap = Arc::new(PrivateHeap::new());
        let (tx, rx) = std::sync::mpsc::channel::<(usize, usize, usize, u8)>();
        let workers: Vec<_> = (0..4)
            .map(|seed| {
                let tx = tx.clone();
                let heap = Arc::clone(&heap);
                std::thread::spawn(move || {
                    for i in 0..5_000usize {
                        let size = 1 + (i * 7919 + seed * 104_729) % 3000;
                        let align = match i % 5 {
                            0 => 64,
                            1 => 1,
                            _ => 8,
                        };
                        let layout = Layout::from_size_align(size, align).unwrap();
                        let tag = ((seed * 31 + i) & 0xFF) as u8;
                        // SAFETY: valid layout; filled and either freed locally
                        // or handed to the receiving thread once.
                        unsafe {
                            let p = heap.alloc(layout);
                            assert!(!p.is_null());
                            assert_eq!(p as usize % align, 0);
                            p.write_bytes(tag, size);
                            if i % 3 == 0 {
                                tx.send((p as usize, size, align, tag)).unwrap();
                            } else {
                                assert!(std::slice::from_raw_parts(p, size).iter().all(|&b| b == tag));
                                heap.dealloc(p, layout);
                            }
                        }
                    }
                })
            })
            .collect();
        drop(tx);
        let mut freed = 0;
        while let Ok((p, size, align, tag)) = rx.recv() {
            // SAFETY: allocated above with exactly this layout, sent once.
            unsafe {
                let ptr = p as *mut u8;
                assert!(std::slice::from_raw_parts(ptr, size).iter().all(|&b| b == tag));
                heap.dealloc(ptr, Layout::from_size_align(size, align).unwrap());
            }
            freed += 1;
        }
        for w in workers {
            w.join().unwrap();
        }
        assert_eq!(freed, 4 * 1667);
        heap.drain_pending();
        #[cfg(not(windows))]
        assert_eq!(total_live_allocations(&heap), 0);
        destroy_isolated_heap(&heap);
    }

    #[test]
    fn priority_thread_never_blocks_on_stalled_worker_shard() {
        let heap = Arc::new(PrivateHeap::new());
        let worker_ready = Arc::new(Barrier::new(2));
        let release_worker = Arc::new(AtomicBool::new(false));
        let (worker_to_prio_tx, worker_to_prio_rx) =
            std::sync::mpsc::channel::<(usize, usize, usize, u8)>();

        // Pin this thread exclusively to shard 0.
        heap.pin_current_thread();
        assert_eq!(heap.current_shard_index(), PRIORITY_SHARD);

        let w_heap = Arc::clone(&heap);
        let w_ready = Arc::clone(&worker_ready);
        let w_release = Arc::clone(&release_worker);
        let worker = std::thread::spawn(move || {
            let shard_id = w_heap.current_shard_index();
            assert_ne!(shard_id, PRIORITY_SHARD);
            // Allocate blocks on this worker's shard and hand them to the
            // priority thread for cross-thread dealloc and cross-thread realloc.
            for i in 0..256usize {
                let size = 16 + (i % 7) * 33;
                let align = if i % 4 == 0 { 64 } else { 8 };
                let layout = Layout::from_size_align(size, align).unwrap();
                let tag = (i & 0xFF) as u8;
                // SAFETY: valid layout, transferred once.
                unsafe {
                    let p = w_heap.alloc(layout);
                    assert!(!p.is_null());
                    p.write_bytes(tag, size);
                    worker_to_prio_tx.send((p as usize, size, align, tag)).unwrap();
                }
            }
            drop(worker_to_prio_tx);

            // Simulate a long Wine/FEX heap stall by holding this worker's
            // shard lock until the priority thread completes all its work.
            let _held = w_heap.shards[shard_id].lock(shard_id);
            w_ready.wait();
            while !w_release.load(Ordering::Acquire) {
                std::thread::sleep(Duration::from_millis(5));
            }
        });

        // Wait until the worker is holding its shard lock.
        worker_ready.wait();

        let started = Instant::now();
        // Priority thread allocates, reallocates, frees its own blocks, AND
        // frees/reallocates blocks owned by the currently-stalled worker shard!
        let mut from_worker: Vec<_> = worker_to_prio_rx.iter().collect();
        for (i, (p, size, align, tag)) in from_worker.drain(..).enumerate() {
            let layout = Layout::from_size_align(size, align).unwrap();
            // SAFETY: valid allocation from worker, owned exclusively now.
            unsafe {
                let ptr = p as *mut u8;
                assert!(std::slice::from_raw_parts(ptr, size).iter().all(|&b| b == tag));
                if i % 2 == 0 {
                    // Cross-thread dealloc onto stalled worker's Treiber stack.
                    heap.dealloc(ptr, layout);
                } else {
                    // Cross-thread realloc: allocates on shard 0, copies, pushes
                    // old block lock-free onto stalled worker's Treiber stack.
                    let grown = heap.realloc(ptr, layout, size + 128);
                    assert!(!grown.is_null());
                    assert_eq!(grown as usize % align, 0);
                    assert!(std::slice::from_raw_parts(grown, size).iter().all(|&b| b == tag));
                    heap.dealloc(grown, Layout::from_size_align(size + 128, align).unwrap());
                }
            }
        }
        for i in 0..4_000usize {
            let size = 1 + (i % 512);
            let align = if i % 16 == 0 { 64 } else { 8 };
            let layout = Layout::from_size_align(size, align).unwrap();
            // SAFETY: valid layout, allocated and freed on shard 0.
            unsafe {
                let p = heap.alloc(layout);
                assert!(!p.is_null());
                assert_eq!(p as usize % align, 0);
                p.write_bytes((i & 0xFF) as u8, size);
                let q = heap.realloc(p, layout, size + 64);
                assert!(!q.is_null());
                assert_eq!(q as usize % align, 0);
                assert!(std::slice::from_raw_parts(q, size).iter().all(|&b| b == (i & 0xFF) as u8));
                heap.dealloc(q, Layout::from_size_align(size + 64, align).unwrap());
            }
        }
        let elapsed = started.elapsed();

        release_worker.store(true, Ordering::Release);
        worker.join().unwrap();

        // The priority thread ran while the worker shard lock was held for the
        // entire duration; if it had ever waited on the worker shard, this test
        // would have deadlocked permanently!
        assert!(elapsed < Duration::from_secs(5), "unexpectedly slow: {elapsed:?}");

        heap.drain_pending();
        #[cfg(not(windows))]
        assert_eq!(total_live_allocations(&heap), 0);
        destroy_isolated_heap(&heap);
    }

    #[test]
    fn multithreaded_priority_and_workers_stress_zero_leaks() {
        let heap = Arc::new(PrivateHeap::new());
        let (prio_to_worker_tx, prio_to_worker_rx) =
            std::sync::mpsc::channel::<(usize, usize, usize, u8)>();
        let (worker_to_prio_tx, worker_to_prio_rx) =
            std::sync::mpsc::channel::<(usize, usize, usize, u8)>();
        let start = Arc::new(Barrier::new(5));

        // Priority thread on its own OS thread pinned to shard 0.
        let p_heap = Arc::clone(&heap);
        let p_start = Arc::clone(&start);
        let priority = std::thread::spawn(move || {
            p_heap.pin_current_thread();
            assert_eq!(p_heap.current_shard_index(), PRIORITY_SHARD);
            p_start.wait();

            for i in 0..4_000usize {
                let size = 1 + (i * 37) % 2048;
                let align = match i % 7 {
                    0 => 128,
                    1 => 32,
                    2 => 1,
                    _ => 8,
                };
                let layout = Layout::from_size_align(size, align).unwrap();
                let tag = (0xA0u8).wrapping_add((i & 0x3F) as u8);
                // SAFETY: valid layouts; blocks stay owned until freed or sent.
                unsafe {
                    let p = p_heap.alloc(layout);
                    assert!(!p.is_null());
                    assert_eq!(p as usize % align, 0);
                    p.write_bytes(tag, size);
                    if i % 4 == 0 {
                        prio_to_worker_tx.send((p as usize, size, align, tag)).unwrap();
                    } else if i % 4 == 1 {
                        let grown = p_heap.realloc(p, layout, size + 257);
                        assert!(!grown.is_null());
                        assert_eq!(grown as usize % align, 0);
                        assert!(std::slice::from_raw_parts(grown, size).iter().all(|&b| b == tag));
                        p_heap.dealloc(grown, Layout::from_size_align(size + 257, align).unwrap());
                    } else {
                        p_heap.dealloc(p, layout);
                    }
                }
                while let Ok((wp, wsize, walign, wtag)) = worker_to_prio_rx.try_recv() {
                    let wlayout = Layout::from_size_align(wsize, walign).unwrap();
                    // SAFETY: sent once from a worker thread.
                    unsafe {
                        let ptr = wp as *mut u8;
                        assert!(std::slice::from_raw_parts(ptr, wsize).iter().all(|&b| b == wtag));
                        p_heap.dealloc(ptr, wlayout);
                    }
                }
            }
            drop(prio_to_worker_tx);
            // Drain remaining blocks sent from workers.
            while let Ok((wp, wsize, walign, wtag)) = worker_to_prio_rx.recv() {
                let wlayout = Layout::from_size_align(wsize, walign).unwrap();
                // SAFETY: sent once from a worker thread.
                unsafe {
                    let ptr = wp as *mut u8;
                    assert!(std::slice::from_raw_parts(ptr, wsize).iter().all(|&b| b == wtag));
                    p_heap.dealloc(ptr, wlayout);
                }
            }
        });

        let prio_rx = Arc::new(std::sync::Mutex::new(prio_to_worker_rx));
        let workers: Vec<_> = (0..4)
            .map(|seed| {
                let w_heap = Arc::clone(&heap);
                let w_start = Arc::clone(&start);
                let w_tx = worker_to_prio_tx.clone();
                let w_rx = Arc::clone(&prio_rx);
                std::thread::spawn(move || {
                    w_start.wait();
                    assert_ne!(w_heap.current_shard_index(), PRIORITY_SHARD);
                    for i in 0..3_000usize {
                        let size = 1 + (i * 97 + seed * 1009) % 4096;
                        let align = if i % 6 == 0 { 64 } else { 16 };
                        let layout = Layout::from_size_align(size, align).unwrap();
                        let tag = ((seed * 53 + i) & 0xFF) as u8;
                        // SAFETY: valid layouts; blocks stay owned until freed or sent.
                        unsafe {
                            let p = w_heap.alloc(layout);
                            assert!(!p.is_null());
                            assert_eq!(p as usize % align, 0);
                            p.write_bytes(tag, size);
                            if i % 5 == 0 {
                                w_tx.send((p as usize, size, align, tag)).unwrap();
                            } else {
                                let shrunk = w_heap.realloc(p, layout, (size / 2).max(1));
                                assert!(!shrunk.is_null());
                                assert_eq!(shrunk as usize % align, 0);
                                assert!(
                                    std::slice::from_raw_parts(shrunk, (size / 2).max(1))
                                        .iter()
                                        .all(|&b| b == tag)
                                );
                                w_heap.dealloc(
                                    shrunk,
                                    Layout::from_size_align((size / 2).max(1), align).unwrap(),
                                );
                            }
                        }
                        if i % 3 == 0 {
                            if let Ok((pp, psize, palign, ptag)) = w_rx.lock().unwrap().try_recv() {
                                let playout = Layout::from_size_align(psize, palign).unwrap();
                                // SAFETY: sent once from priority thread.
                                unsafe {
                                    let ptr = pp as *mut u8;
                                    assert!(
                                        std::slice::from_raw_parts(ptr, psize)
                                            .iter()
                                            .all(|&b| b == ptag)
                                    );
                                    if i % 2 == 0 {
                                        w_heap.dealloc(ptr, playout);
                                    } else {
                                        let moved = w_heap.realloc(ptr, playout, psize + 99);
                                        assert!(!moved.is_null());
                                        assert_eq!(moved as usize % palign, 0);
                                        assert!(
                                            std::slice::from_raw_parts(moved, psize)
                                                .iter()
                                                .all(|&b| b == ptag)
                                        );
                                        w_heap.dealloc(
                                            moved,
                                            Layout::from_size_align(psize + 99, palign).unwrap(),
                                        );
                                    }
                                }
                            }
                        }
                    }
                    // Drain any remaining priority blocks after sender closes.
                    loop {
                        let next = w_rx.lock().unwrap().recv();
                        let Ok((pp, psize, palign, ptag)) = next else {
                            break;
                        };
                        let playout = Layout::from_size_align(psize, palign).unwrap();
                        // SAFETY: sent once from priority thread.
                        unsafe {
                            let ptr = pp as *mut u8;
                            assert!(
                                std::slice::from_raw_parts(ptr, psize)
                                    .iter()
                                    .all(|&b| b == ptag)
                            );
                            w_heap.dealloc(ptr, playout);
                        }
                    }
                })
            })
            .collect();
        drop(worker_to_prio_tx);

        priority.join().unwrap();
        for w in workers {
            w.join().unwrap();
        }

        heap.drain_pending();
        #[cfg(not(windows))]
        assert_eq!(
            total_live_allocations(&heap),
            0,
            "every allocated block across all shards must be reclaimed"
        );
        destroy_isolated_heap(&heap);
    }

    #[test]
    fn exited_worker_shards_reclaim_on_cross_thread_free() {
        let heap = Arc::new(PrivateHeap::new());
        let (tx, rx) = std::sync::mpsc::channel::<(usize, usize)>();

        // Short-lived worker thread allocates and exits immediately.
        let h = Arc::clone(&heap);
        std::thread::spawn(move || {
            for i in 0..200usize {
                let size = 32 + i;
                let layout = Layout::from_size_align(size, 8).unwrap();
                // SAFETY: valid layout, handed off once.
                unsafe {
                    let p = h.alloc(layout);
                    assert!(!p.is_null());
                    tx.send((p as usize, size)).unwrap();
                }
            }
        })
        .join()
        .unwrap();

        // Another worker thread frees all blocks; since the exited thread's
        // shard is uncontended, `try_lock_once` frees them without even calling
        // `drain_pending`.
        let h2 = Arc::clone(&heap);
        std::thread::spawn(move || {
            for (p, size) in rx {
                // SAFETY: allocated above with alignment 8.
                unsafe { h2.dealloc(p as *mut u8, Layout::from_size_align(size, 8).unwrap()) };
            }
        })
        .join()
        .unwrap();

        #[cfg(not(windows))]
        assert_eq!(total_live_allocations(&heap), 0);
        destroy_isolated_heap(&heap);
    }

    #[test]
    fn global_priority_thread_api_pins_and_restores() {
        let tid = std::thread::spawn(|| {
            let my_tid = sys::current_thread_id();
            let prev = pin_current_thread();
            assert_eq!(priority_thread_id(), my_tid);
            let heap = PrivateHeap::new();
            assert_eq!(heap.priority_thread_id(), my_tid);
            assert_eq!(heap.current_shard_index(), PRIORITY_SHARD);
            assert_eq!(set_priority_thread(prev), my_tid);
            my_tid
        })
        .join()
        .unwrap();
        assert_ne!(tid, 0);
    }

    /// Measurement, not a check (`--ignored --nocapture` under Wine): how
    /// long a "game" thread's process-heap allocations take while three
    /// "bridge" threads allocate like the publisher, from the process heap
    /// (Rust's default) or from a private one.
    #[cfg(windows)]
    #[test]
    #[ignore]
    fn measure_game_heap_latency_with_bridge_threads_on_either_heap() {
        use windows_sys::Win32::System::Memory::{GetProcessHeap, HeapAlloc, HeapFree};
        static PRIVATE: PrivateHeap = PrivateHeap::new();
        for private in [false, true] {
            let stop = Arc::new(AtomicBool::new(false));
            let bridge: Vec<_> = (0..3)
                .map(|seed| {
                    let stop = stop.clone();
                    std::thread::spawn(move || {
                        let process = unsafe { GetProcessHeap() };
                        let mut i: usize = seed;
                        while !stop.load(Ordering::Relaxed) {
                            let size = 16 + i.wrapping_mul(7919) % 70_000;
                            let layout = Layout::from_size_align(size, 8).unwrap();
                            unsafe {
                                if private {
                                    PRIVATE.dealloc(PRIVATE.alloc(layout), layout);
                                } else {
                                    HeapFree(process, 0, HeapAlloc(process, 0, size));
                                }
                            }
                            i += 1;
                        }
                    })
                })
                .collect();
            let process = unsafe { GetProcessHeap() };
            let mut took = Vec::with_capacity(200_000);
            let end = Instant::now() + Duration::from_secs(3);
            let mut i = 0usize;
            while Instant::now() < end {
                let t = Instant::now();
                unsafe { HeapFree(process, 0, HeapAlloc(process, 0, 32 + i % 2000)) };
                took.push(t.elapsed());
                i += 1;
            }
            stop.store(true, Ordering::Relaxed);
            for b in bridge {
                b.join().unwrap();
            }
            took.sort();
            let at = |q: f64| took[((took.len() - 1) as f64 * q) as usize];
            println!(
                "game-thread process-heap alloc+free with bridge threads on the {} heap: n {}, p50 {:?}, p99 {:?}, p99.9 {:?}, max {:?}",
                if private { "private" } else { "process" },
                took.len(),
                at(0.5),
                at(0.99),
                at(0.999),
                took[took.len() - 1]
            );
        }
    }
}

#[cfg(test)]
mod creation_failure_tests {
    use super::*;

    #[test]
    fn failed_private_heap_creation_returns_null_without_using_a_shared_heap() {
        let heap = PrivateHeap::new();
        let shard_id = heap.current_shard_index();
        for (alignment, flags) in [
            (HEAP_ALIGN, 0),
            (HEAP_ALIGN, sys::HEAP_ZERO_MEMORY),
            (HEAP_ALIGN * 4, 0),
            (HEAP_ALIGN * 4, sys::HEAP_ZERO_MEMORY),
        ] {
            let layout = Layout::from_size_align(37, alignment).unwrap();
            assert!(heap.raw_alloc_with(layout, flags, std::ptr::null_mut).is_null());
            assert!(heap.shards[shard_id].heap.load(Ordering::Acquire).is_null());
            assert!(!heap.shards[shard_id].busy.load(Ordering::Relaxed));
        }
    }

    #[test]
    fn a_failed_creator_uses_only_a_concurrently_published_private_winner() {
        let heap = PrivateHeap::new();
        let winner = PrivateHeap::new();
        let shard_id = heap.current_shard_index();
        let winner_handle = winner.shards[shard_id].heap_or_create(|| unsafe {
            sys::heap_create(sys::HEAP_NO_SERIALIZE)
        });
        assert!(!winner_handle.is_null());
        let found = heap.shards[shard_id].heap_or_create(|| {
            heap.shards[shard_id].heap.store(winner_handle, Ordering::Release);
            std::ptr::null_mut()
        });
        assert_eq!(found, winner_handle);
        // SAFETY: this isolated test owns the empty heap; no later call uses
        // either PrivateHeap instance.
        unsafe { assert_ne!(sys::heap_destroy(winner_handle), 0) };
    }

    #[test]
    fn detaching_with_an_abandoned_guard_allocates_reallocates_and_frees_without_deadlocking() {
        let heap = PrivateHeap::new();
        let small = Layout::from_size_align(32, 8).unwrap();
        let aligned = Layout::from_size_align(64, 64).unwrap();
        let shard_id = heap.current_shard_index();
        // SAFETY: isolated heap test simulating a thread terminated while
        // holding a shard's `busy` guard during ExitProcess -> DLL_PROCESS_DETACH.
        unsafe {
            let before = heap.alloc(small);
            assert!(!before.is_null());
            before.write_bytes(0x5A, 32);

            // Simulate a killed thread abandoning this shard's `busy`.
            heap.shards[shard_id].busy.store(true, Ordering::SeqCst);
            heap.detaching.store(true, Ordering::Release);

            let p = heap.alloc_zeroed(small);
            assert!(!p.is_null());
            assert!(std::slice::from_raw_parts(p, 32).iter().all(|&b| b == 0));

            let q = heap.alloc(aligned);
            assert!(!q.is_null());
            assert_eq!(q as usize % 64, 0);

            let grown = heap.realloc(before, small, 128);
            assert!(!grown.is_null());
            assert!(std::slice::from_raw_parts(grown, 32).iter().all(|&b| b == 0x5A));

            // Must not deadlock or corrupt the abandoned shard heap.
            heap.dealloc(p, small);
            heap.dealloc(q, aligned);
            heap.dealloc(grown, Layout::from_size_align(128, 8).unwrap());

            let primary = heap.shards[shard_id].heap.load(Ordering::Acquire);
            let detach = heap.detach_heap.load(Ordering::Acquire);
            assert!(!detach.is_null());
            assert_ne!(primary, detach);
            assert_ne!(sys::heap_destroy(detach), 0);
            assert_ne!(sys::heap_destroy(primary), 0);
        }
    }

    #[test]
    fn detaching_priority_shard_with_abandoned_guard_falls_back_cleanly() {
        let heap = PrivateHeap::new();
        heap.pin_current_thread();
        assert_eq!(heap.current_shard_index(), PRIORITY_SHARD);
        let layout = Layout::from_size_align(48, 32).unwrap();
        // SAFETY: isolated heap test simulating process detach with shard 0
        // abandoned.
        unsafe {
            let before = heap.alloc(layout);
            assert!(!before.is_null());
            before.write_bytes(0x3C, 48);

            heap.shards[PRIORITY_SHARD].busy.store(true, Ordering::SeqCst);
            heap.detaching.store(true, Ordering::Release);

            let grown = heap.realloc(before, layout, 192);
            assert!(!grown.is_null());
            assert_eq!(grown as usize % 32, 0);
            assert!(std::slice::from_raw_parts(grown, 48).iter().all(|&b| b == 0x3C));
            heap.dealloc(grown, Layout::from_size_align(192, 32).unwrap());

            let primary = heap.shards[PRIORITY_SHARD].heap.load(Ordering::Acquire);
            let detach = heap.detach_heap.load(Ordering::Acquire);
            assert!(!detach.is_null());
            assert_ne!(primary, detach);
            assert_ne!(sys::heap_destroy(detach), 0);
            assert_ne!(sys::heap_destroy(primary), 0);
        }
    }
}
