//! Copying plain-old-data out of foreign memory, including coalesced bulk-span
//! readers that minimize `ReadProcessMemory` syscalls on hot paths.

use std::borrow::Cow;
use std::fmt;
use std::marker::PhantomData;

use bytemuck::{Pod, Zeroable};

/// Virtual memory page granularity on Windows x86 and x86_64 (4 KiB).
pub const PAGE_SIZE: usize = 4096;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum MemError {
    #[error("null pointer")]
    Null,
    #[error("cannot read {len} bytes at {addr:#x}")]
    Unreadable { addr: u64, len: usize },
    #[error("address arithmetic overflow")]
    Overflow,
    #[error("cannot write {len} bytes at {addr:#x}")]
    Unwritable { addr: u64, len: usize },
}

/// A pointer into a 32-bit foreign program's memory, typed as `T`.
///
/// It is a plain `u32`, so it can be embedded in `#[repr(C)]` mirrors of the
/// foreign program's structs and those keep the program's layout whatever
/// this crate is compiled for. It can only be read by copying
/// ([`read`](Ptr32::read)); any bit pattern must be a valid `T`
/// (`Pod`), since foreign memory can contain anything.
#[repr(transparent)]
pub struct Ptr32<T> {
    addr: u32,
    _t: PhantomData<fn() -> T>,
}

impl<T> Clone for Ptr32<T> {
    fn clone(&self) -> Self {
        *self
    }
}
impl<T> Copy for Ptr32<T> {}
impl<T> PartialEq for Ptr32<T> {
    fn eq(&self, other: &Self) -> bool {
        self.addr == other.addr
    }
}
impl<T> Eq for Ptr32<T> {}
impl<T> std::hash::Hash for Ptr32<T> {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        self.addr.hash(state)
    }
}
impl<T> fmt::Debug for Ptr32<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:#010x}", self.addr)
    }
}

// SAFETY: `repr(transparent)` over a `u32`; the PhantomData is zero-sized and
// carries no data, so every bit pattern is valid and there is no padding.
unsafe impl<T: 'static> Zeroable for Ptr32<T> {}
unsafe impl<T: 'static> Pod for Ptr32<T> {}

impl<T> Ptr32<T> {
    pub const NULL: Self = Self::new(0);

    pub const fn new(addr: u32) -> Self {
        Self { addr, _t: PhantomData }
    }

    pub const fn raw(self) -> u32 {
        self.addr
    }

    pub const fn is_null(self) -> bool {
        self.addr == 0
    }

    /// The same address seen as another type.
    pub const fn cast<U>(self) -> Ptr32<U> {
        Ptr32::new(self.addr)
    }

    /// `byte_offset` bytes further, as type `U` (e.g. a field).
    pub fn offset<U>(self, byte_offset: u32) -> Result<Ptr32<U>, MemError> {
        self.addr.checked_add(byte_offset).map(Ptr32::new).ok_or(MemError::Overflow)
    }

    /// Element `i` of an array of `T` starting here (`T`'s size is taken to
    /// be the foreign one, i.e. `T` must be a faithful mirror).
    pub fn index(self, i: u32) -> Result<Ptr32<T>, MemError> {
        (size_of::<T>() as u32)
            .checked_mul(i)
            .and_then(|o| self.addr.checked_add(o))
            .map(Ptr32::new)
            .ok_or(MemError::Overflow)
    }

    /// Copies up to `buf.len()` bytes starting at this address into `buf`,
    /// splitting cleanly at 4 KiB page boundaries if a trailing page is
    /// unmapped.
    pub fn read_bytes_into(self, buf: &mut [u8]) -> Result<usize, MemError> {
        read_bytes_into(self.addr, buf)
    }

    /// Copies up to `len` bytes starting at this address into an owned
    /// [`MemSpan`], splitting cleanly at 4 KiB page boundaries on error.
    pub fn read_span(self, len: usize) -> Result<MemSpan, MemError> {
        read_span(self.addr, len)
    }
}

impl<T: Pod> Ptr32<T> {
    /// Copies the value out.
    pub fn read(self) -> Result<T, MemError> {
        let mut value = T::zeroed();
        read_bytes(self.addr as u64, bytemuck::bytes_of_mut(&mut value))?;
        Ok(value)
    }

    /// Copies `value` in (e.g. into a buffer a foreign caller handed over).
    pub fn write(self, value: &T) -> Result<(), MemError> {
        write_bytes(self.addr as u64, bytemuck::bytes_of(value))
    }

    /// Copies `n` consecutive values out.
    pub fn read_array(self, n: usize) -> Result<Vec<T>, MemError> {
        let mut values = vec![T::zeroed(); n];
        read_bytes(self.addr as u64, bytemuck::cast_slice_mut(&mut values))?;
        Ok(values)
    }

    /// Copies many scattered `Ptr32<T>` values out in original order,
    /// coalescing adjacent addresses into bulk reads via [`BulkReader`].
    pub fn read_many(ptrs: &[Ptr32<T>]) -> Result<Vec<T>, MemError> {
        let mut bulk = BulkReader::new();
        let mut out = Vec::with_capacity(ptrs.len());
        bulk.read_pods(ptrs, &mut out)?;
        Ok(out)
    }
}

/// How many guarded reads and writes of foreign memory the current thread
/// made ([`read_bytes`], [`read_bytes_into`], [`BulkReader`], [`write_bytes`]).
/// Each increment corresponds to one OS virtual-memory syscall (Wine's
/// `NtReadVirtualMemory` / `NtWriteVirtualMemory`): cheap natively, costly
/// where the program runs emulated (FEX on Apple silicon). For per-frame
/// accounting.
pub fn thread_accesses() -> (u64, u64) {
    ACCESSES.try_with(|a| (a[0].get(), a[1].get())).unwrap_or((0, 0))
}

thread_local! {
    static ACCESSES: [std::cell::Cell<u64>; 2] = const { [std::cell::Cell::new(0), std::cell::Cell::new(0)] };
}

#[inline]
fn record_read() {
    let _ = ACCESSES.try_with(|a| a[0].set(a[0].get() + 1));
}

#[inline]
fn record_write() {
    let _ = ACCESSES.try_with(|a| a[1].set(a[1].get() + 1));
}

#[inline]
fn raw_read_exact(addr: u64, out: &mut [u8]) -> Result<(), MemError> {
    record_read();
    imp::read(addr, out)
}

#[inline]
fn raw_read_partial(addr: u64, out: &mut [u8]) -> Result<usize, usize> {
    record_read();
    imp::read_partial(addr, out)
}

#[inline]
fn validate_u32_range(addr: u32, len: usize) -> Result<u64, MemError> {
    if addr == 0 {
        return Err(MemError::Null);
    }
    let start = addr as u64;
    let end = start.checked_add(len as u64).ok_or(MemError::Overflow)?;
    if end > (u32::MAX as u64) + 1 {
        return Err(MemError::Overflow);
    }
    Ok(start)
}

/// Copies `out.len()` bytes from address `addr` of this process.
pub fn read_bytes(addr: u64, out: &mut [u8]) -> Result<(), MemError> {
    if out.is_empty() {
        return Ok(());
    }
    if addr == 0 {
        return Err(MemError::Null);
    }
    addr.checked_add(out.len() as u64).ok_or(MemError::Overflow)?;
    raw_read_exact(addr, out)
}

/// Copies exactly `buf.len()` bytes from 32-bit address `addr` into `buf`
/// using one guarded read syscall.
pub fn read_bytes_exact(addr: u32, buf: &mut [u8]) -> Result<(), MemError> {
    if buf.is_empty() {
        return Ok(());
    }
    let start = validate_u32_range(addr, buf.len())?;
    raw_read_exact(start, buf)
}

/// Copies up to `buf.len()` bytes from 32-bit address `addr` into `buf`.
///
/// On the happy path this executes a single `ReadProcessMemory` syscall and
/// returns `Ok(buf.len())`. If the span crosses a 4 KiB page boundary and a
/// trailing page is unreadable, it splits at 4 KiB page boundaries and returns
/// `Ok(n)` for the readable leading prefix (`n > 0`) instead of failing the
/// entire span. Returns `Err(MemError::Unreadable)` only when the starting
/// page itself cannot be read.
pub fn read_bytes_into(addr: u32, buf: &mut [u8]) -> Result<usize, MemError> {
    if buf.is_empty() {
        return Ok(0);
    }
    let start = validate_u32_range(addr, buf.len())?;
    read_bytes_prefix_checked(start, buf)
}

fn read_bytes_prefix_checked(start: u64, buf: &mut [u8]) -> Result<usize, MemError> {
    let end = start + buf.len() as u64;
    let partial = match raw_read_partial(start, buf) {
        Ok(n) => return Ok(n),
        Err(done) => done.min(buf.len()),
    };

    let first_page = start / PAGE_SIZE as u64;
    let last_page = (end - 1) / PAGE_SIZE as u64;
    if first_page == last_page {
        return if partial > 0 {
            Ok(partial)
        } else {
            Err(MemError::Unreadable { addr: start, len: buf.len() })
        };
    }

    // Span crosses at least one 4 KiB page boundary: advance page-by-page from
    // `partial` so a trailing unmapped page preserves the readable prefix.
    let mut offset = partial;
    while offset < buf.len() {
        let cur = start + offset as u64;
        let page_rem = PAGE_SIZE - ((cur as usize) & (PAGE_SIZE - 1));
        let chunk = page_rem.min(buf.len() - offset);
        match raw_read_partial(cur, &mut buf[offset..offset + chunk]) {
            Ok(n) => offset += n,
            Err(n) => {
                offset += n.min(chunk);
                break;
            }
        }
    }

    if offset > 0 {
        Ok(offset)
    } else {
        Err(MemError::Unreadable { addr: start, len: buf.len() })
    }
}

/// Reads up to `len` bytes at `addr` into an owned [`MemSpan`], handling
/// trailing unmapped pages via 4 KiB page-boundary splitting.
pub fn read_span(addr: u32, len: usize) -> Result<MemSpan, MemError> {
    if len == 0 {
        return Ok(MemSpan { base: addr, bytes: Vec::new() });
    }
    validate_u32_range(addr, len)?;
    let mut bytes = vec![0u8; len];
    let n = read_bytes_prefix_checked(addr as u64, &mut bytes)?;
    bytes.truncate(n);
    Ok(MemSpan { base: addr, bytes })
}

/// Reads exactly `len` bytes at `addr` into an owned [`MemSpan`].
pub fn read_span_exact(addr: u32, len: usize) -> Result<MemSpan, MemError> {
    if len == 0 {
        return Ok(MemSpan { base: addr, bytes: Vec::new() });
    }
    let start = validate_u32_range(addr, len)?;
    let mut bytes = vec![0u8; len];
    raw_read_exact(start, &mut bytes)?;
    Ok(MemSpan { base: addr, bytes })
}

/// Copies `bytes` to address `addr` of this process (writable memory only:
/// no protection is changed).
pub fn write_bytes(addr: u64, bytes: &[u8]) -> Result<(), MemError> {
    if bytes.is_empty() {
        return Ok(());
    }
    if addr == 0 {
        return Err(MemError::Null);
    }
    addr.checked_add(bytes.len() as u64).ok_or(MemError::Overflow)?;
    record_write();
    imp::write(addr, bytes)
}

/// Zero-allocation view over bytes copied out of foreign memory at `base`.
///
/// Every typed accessor is bounds-checked, works at arbitrary unaligned byte
/// offsets, and performs zero heap allocations and zero system calls.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct MemSlice<'a> {
    base: u32,
    bytes: &'a [u8],
}

impl<'a> MemSlice<'a> {
    pub const fn new(base: u32, bytes: &'a [u8]) -> Self {
        Self { base, bytes }
    }

    pub const fn base(self) -> u32 {
        self.base
    }

    pub const fn len(self) -> usize {
        self.bytes.len()
    }

    pub const fn is_empty(self) -> bool {
        self.bytes.is_empty()
    }

    pub const fn as_bytes(self) -> &'a [u8] {
        self.bytes
    }

    /// Borrows `len` bytes starting at `offset` within this view.
    pub fn bytes_at(self, offset: usize, len: usize) -> Result<&'a [u8], MemError> {
        let end = offset.checked_add(len).ok_or(MemError::Overflow)?;
        self.bytes.get(offset..end).ok_or_else(|| MemError::Unreadable {
            addr: (self.base as u64).saturating_add(offset as u64),
            len,
        })
    }

    /// Returns a narrower [`MemSlice`] starting at `offset` with `len` bytes.
    pub fn subslice(self, offset: usize, len: usize) -> Result<MemSlice<'a>, MemError> {
        let slice = self.bytes_at(offset, len)?;
        let off32 = u32::try_from(offset).map_err(|_| MemError::Overflow)?;
        let base = self.base.checked_add(off32).ok_or(MemError::Overflow)?;
        Ok(MemSlice { base, bytes: slice })
    }

    /// Returns a subslice addressed by an absolute 32-bit foreign address
    /// contained within this view.
    pub fn at_addr(self, addr: u32, len: usize) -> Result<MemSlice<'a>, MemError> {
        let Some(rel) = addr.checked_sub(self.base) else {
            return Err(MemError::Unreadable { addr: addr as u64, len });
        };
        let slice = self.bytes_at(rel as usize, len)?;
        Ok(MemSlice { base: addr, bytes: slice })
    }

    /// Copies a `Pod` value out of `offset` (safe for any byte alignment).
    pub fn read_at<T: Pod>(self, offset: usize) -> Result<T, MemError> {
        let slice = self.bytes_at(offset, size_of::<T>())?;
        let mut value = T::zeroed();
        bytemuck::bytes_of_mut(&mut value).copy_from_slice(slice);
        Ok(value)
    }

    pub fn read_u8(self, offset: usize) -> Result<u8, MemError> {
        Ok(self.bytes_at(offset, 1)?[0])
    }

    pub fn read_i8(self, offset: usize) -> Result<i8, MemError> {
        Ok(self.bytes_at(offset, 1)?[0] as i8)
    }

    pub fn read_u16(self, offset: usize) -> Result<u16, MemError> {
        Ok(u16::from_le_bytes(self.bytes_at(offset, 2)?.try_into().unwrap()))
    }

    pub fn read_i16(self, offset: usize) -> Result<i16, MemError> {
        Ok(i16::from_le_bytes(self.bytes_at(offset, 2)?.try_into().unwrap()))
    }

    pub fn read_u32(self, offset: usize) -> Result<u32, MemError> {
        Ok(u32::from_le_bytes(self.bytes_at(offset, 4)?.try_into().unwrap()))
    }

    pub fn read_i32(self, offset: usize) -> Result<i32, MemError> {
        Ok(i32::from_le_bytes(self.bytes_at(offset, 4)?.try_into().unwrap()))
    }

    pub fn read_u64(self, offset: usize) -> Result<u64, MemError> {
        Ok(u64::from_le_bytes(self.bytes_at(offset, 8)?.try_into().unwrap()))
    }

    pub fn read_i64(self, offset: usize) -> Result<i64, MemError> {
        Ok(i64::from_le_bytes(self.bytes_at(offset, 8)?.try_into().unwrap()))
    }

    pub fn read_f32(self, offset: usize) -> Result<f32, MemError> {
        Ok(f32::from_le_bytes(self.bytes_at(offset, 4)?.try_into().unwrap()))
    }

    pub fn read_f64(self, offset: usize) -> Result<f64, MemError> {
        Ok(f64::from_le_bytes(self.bytes_at(offset, 8)?.try_into().unwrap()))
    }

    pub fn read_ptr<T>(self, offset: usize) -> Result<Ptr32<T>, MemError> {
        Ok(Ptr32::new(self.read_u32(offset)?))
    }

    /// Reads a NUL-terminated byte slice starting at `offset`, stopping at the
    /// first `0` byte or the end of this view.
    pub fn read_cstr(self, offset: usize) -> Result<&'a [u8], MemError> {
        if offset >= self.bytes.len() {
            return Err(MemError::Unreadable {
                addr: (self.base as u64).saturating_add(offset as u64),
                len: 1,
            });
        }
        let tail = &self.bytes[offset..];
        let len = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
        Ok(&tail[..len])
    }

    /// Reads a NUL-terminated byte slice starting at `offset`, scanning at most
    /// `max_len` bytes.
    pub fn read_cstr_bounded(self, offset: usize, max_len: usize) -> Result<&'a [u8], MemError> {
        if max_len == 0 {
            if offset <= self.bytes.len() {
                return Ok(&[]);
            }
            return Err(MemError::Unreadable {
                addr: (self.base as u64).saturating_add(offset as u64),
                len: 0,
            });
        }
        if offset >= self.bytes.len() {
            return Err(MemError::Unreadable {
                addr: (self.base as u64).saturating_add(offset as u64),
                len: 1,
            });
        }
        let end = self.bytes.len().min(offset.saturating_add(max_len));
        let tail = &self.bytes[offset..end];
        let len = tail.iter().position(|&b| b == 0).unwrap_or(tail.len());
        Ok(&tail[..len])
    }

    /// Reads a bounded C string as UTF-8, borrowing without allocating when
    /// valid UTF-8.
    pub fn read_cstr_lossy(
        self,
        offset: usize,
        max_len: usize,
    ) -> Result<Cow<'a, str>, MemError> {
        Ok(String::from_utf8_lossy(self.read_cstr_bounded(offset, max_len)?))
    }
}

/// Owned contiguous span copied out of foreign memory.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemSpan {
    base: u32,
    bytes: Vec<u8>,
}

impl MemSpan {
    pub fn base(&self) -> u32 {
        self.base
    }

    pub fn len(&self) -> usize {
        self.bytes.len()
    }

    pub fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }

    pub fn view(&self) -> MemSlice<'_> {
        MemSlice::new(self.base, &self.bytes)
    }

    pub fn subslice(&self, offset: usize, len: usize) -> Result<MemSlice<'_>, MemError> {
        self.view().subslice(offset, len)
    }

    pub fn at_addr(&self, addr: u32, len: usize) -> Result<MemSlice<'_>, MemError> {
        self.view().at_addr(addr, len)
    }

    pub fn read_at<T: Pod>(&self, offset: usize) -> Result<T, MemError> {
        self.view().read_at(offset)
    }

    pub fn read_u8(&self, offset: usize) -> Result<u8, MemError> {
        self.view().read_u8(offset)
    }

    pub fn read_i8(&self, offset: usize) -> Result<i8, MemError> {
        self.view().read_i8(offset)
    }

    pub fn read_u16(&self, offset: usize) -> Result<u16, MemError> {
        self.view().read_u16(offset)
    }

    pub fn read_i16(&self, offset: usize) -> Result<i16, MemError> {
        self.view().read_i16(offset)
    }

    pub fn read_u32(&self, offset: usize) -> Result<u32, MemError> {
        self.view().read_u32(offset)
    }

    pub fn read_i32(&self, offset: usize) -> Result<i32, MemError> {
        self.view().read_i32(offset)
    }

    pub fn read_u64(&self, offset: usize) -> Result<u64, MemError> {
        self.view().read_u64(offset)
    }

    pub fn read_i64(&self, offset: usize) -> Result<i64, MemError> {
        self.view().read_i64(offset)
    }

    pub fn read_f32(&self, offset: usize) -> Result<f32, MemError> {
        self.view().read_f32(offset)
    }

    pub fn read_f64(&self, offset: usize) -> Result<f64, MemError> {
        self.view().read_f64(offset)
    }

    pub fn read_ptr<T>(&self, offset: usize) -> Result<Ptr32<T>, MemError> {
        self.view().read_ptr(offset)
    }

    pub fn read_cstr(&self, offset: usize) -> Result<&[u8], MemError> {
        self.view().read_cstr(offset)
    }

    pub fn read_cstr_bounded(&self, offset: usize, max_len: usize) -> Result<&[u8], MemError> {
        self.view().read_cstr_bounded(offset, max_len)
    }
}

/// Reusable scratch buffer for zero-allocation single-span guarded reads inside
/// hot loops (such as `unit_views` and `controls`).
#[derive(Default, Debug)]
pub struct MemReader {
    buf: Vec<u8>,
}

impl MemReader {
    pub fn new() -> Self {
        Self { buf: Vec::new() }
    }

    pub fn with_capacity(capacity: usize) -> Self {
        Self { buf: Vec::with_capacity(capacity) }
    }

    pub fn capacity(&self) -> usize {
        self.buf.capacity()
    }

    /// Reads up to `len` bytes starting at `addr` into the reusable scratch
    /// buffer, splitting at 4 KiB page boundaries if a trailing page is
    /// unreadable. Performs zero heap allocations once capacity >= `len`.
    pub fn read_span(&mut self, addr: u32, len: usize) -> Result<MemSlice<'_>, MemError> {
        if len == 0 {
            return Ok(MemSlice::new(addr, &[]));
        }
        let start = validate_u32_range(addr, len)?;
        self.buf.resize(len, 0);
        let n = read_bytes_prefix_checked(start, &mut self.buf[..len])?;
        Ok(MemSlice::new(addr, &self.buf[..n]))
    }

    /// Reads exactly `len` bytes starting at `addr` into the reusable scratch
    /// buffer in one guarded read syscall.
    pub fn read_exact(&mut self, addr: u32, len: usize) -> Result<MemSlice<'_>, MemError> {
        if len == 0 {
            return Ok(MemSlice::new(addr, &[]));
        }
        let start = validate_u32_range(addr, len)?;
        self.buf.resize(len, 0);
        raw_read_exact(start, &mut self.buf[..len])?;
        Ok(MemSlice::new(addr, &self.buf[..len]))
    }

    /// Reads a NUL-terminated C string of at most `max_len` bytes at `addr`
    /// using one guarded read (with page-boundary fallback if the string ends
    /// before an unmapped page).
    pub fn read_cstr(&mut self, addr: u32, max_len: usize) -> Result<&[u8], MemError> {
        if max_len == 0 {
            return Ok(&[]);
        }
        let slice = self.read_span(addr, max_len)?;
        slice.read_cstr(0)
    }
}

#[derive(Copy, Clone, Debug)]
struct SpanReq {
    addr: u32,
    len: usize,
}

#[derive(Copy, Clone, Debug)]
enum SpanOutcome {
    Empty,
    Null,
    Overflow,
    Unreadable,
    Ok { buf_offset: usize, len: usize },
}

/// Coalesced multi-span guarded memory reader with reusable scratch storage.
///
/// Groups nearby `(addr, len)` spans (sorted by address) into contiguous chunks
/// up to `max_chunk` bytes, bridging gaps up to `max_gap` bytes. Each chunk is
/// read in one `ReadProcessMemory` syscall; if a merged chunk touches an
/// unreadable page, only pages covered by requests are retried individually so
/// valid spans still succeed.
#[derive(Debug)]
pub struct BulkReader {
    max_gap: usize,
    max_chunk: usize,
    requests: Vec<SpanReq>,
    order: Vec<usize>,
    outcomes: Vec<SpanOutcome>,
    buf: Vec<u8>,
    page_state: Vec<u8>,
    chunk_count: usize,
}

impl Default for BulkReader {
    fn default() -> Self {
        Self::new()
    }
}

impl BulkReader {
    /// Default maximum gap bridged between adjacent spans (256 bytes).
    pub const DEFAULT_MAX_GAP: usize = 256;
    /// Default maximum coalesced chunk size (64 KiB).
    pub const DEFAULT_MAX_CHUNK: usize = 64 * 1024;

    pub fn new() -> Self {
        Self::with_limits(Self::DEFAULT_MAX_GAP, Self::DEFAULT_MAX_CHUNK)
    }

    pub fn with_limits(max_gap: usize, max_chunk: usize) -> Self {
        Self {
            max_gap,
            max_chunk: max_chunk.max(1),
            requests: Vec::new(),
            order: Vec::new(),
            outcomes: Vec::new(),
            buf: Vec::new(),
            page_state: Vec::new(),
            chunk_count: 0,
        }
    }

    pub fn set_limits(&mut self, max_gap: usize, max_chunk: usize) {
        self.max_gap = max_gap;
        self.max_chunk = max_chunk.max(1);
    }

    /// Clears queued requests and outcomes while retaining all buffer capacity
    /// for zero-allocation reuse across frames.
    pub fn clear(&mut self) {
        self.requests.clear();
        self.order.clear();
        self.outcomes.clear();
        self.buf.clear();
        self.chunk_count = 0;
    }

    /// Queues a `(addr, len)` span read and returns its request index.
    pub fn push(&mut self, addr: u32, len: usize) -> usize {
        let idx = self.requests.len();
        self.requests.push(SpanReq { addr, len });
        idx
    }

    pub fn len(&self) -> usize {
        self.requests.len()
    }

    pub fn is_empty(&self) -> bool {
        self.requests.is_empty()
    }

    /// Number of coalesced chunks executed by the most recent batch call.
    pub fn chunk_count(&self) -> usize {
        self.chunk_count
    }

    /// Coalesces and reads all pushed spans, storing results for random access
    /// via [`get`](BulkReader::get) and [`results`](BulkReader::results).
    pub fn execute(&mut self) {
        self.order.clear();
        self.outcomes.clear();
        self.outcomes.resize(self.requests.len(), SpanOutcome::Unreadable);
        self.buf.clear();
        self.chunk_count = 0;

        for (i, req) in self.requests.iter().enumerate() {
            if req.len == 0 {
                self.outcomes[i] = SpanOutcome::Empty;
            } else if req.addr == 0 {
                self.outcomes[i] = SpanOutcome::Null;
            } else if validate_u32_range(req.addr, req.len).is_err() {
                self.outcomes[i] = SpanOutcome::Overflow;
            } else {
                self.order.push(i);
            }
        }

        if self.order.is_empty() {
            return;
        }

        let reqs = &self.requests;
        self.order.sort_unstable_by_key(|&i| (reqs[i].addr, reqs[i].len));

        let max_gap = self.max_gap as u64;
        let max_chunk = self.max_chunk as u64;
        let n = self.order.len();
        let mut lo = 0usize;

        while lo < n {
            let first = self.requests[self.order[lo]];
            let chunk_start = first.addr as u64;
            let mut chunk_end = chunk_start + first.len as u64;
            let mut hi = lo + 1;
            while hi < n {
                let next = self.requests[self.order[hi]];
                let next_start = next.addr as u64;
                let next_end = next_start + next.len as u64;
                let contained = next_end <= chunk_end;
                let fits = next_start <= chunk_end.saturating_add(max_gap)
                    && next_end.saturating_sub(chunk_start) <= max_chunk;
                if contained || fits {
                    chunk_end = chunk_end.max(next_end);
                    hi += 1;
                } else {
                    break;
                }
            }

            let chunk_len = (chunk_end - chunk_start) as usize;
            let Some(new_total) = self.buf.len().checked_add(chunk_len) else {
                for &idx in &self.order[lo..hi] {
                    self.outcomes[idx] = SpanOutcome::Overflow;
                }
                lo = hi;
                continue;
            };
            let buf_offset = self.buf.len();
            self.buf.resize(new_total, 0);
            self.chunk_count += 1;

            if raw_read_exact(chunk_start, &mut self.buf[buf_offset..new_total]).is_ok() {
                for &idx in &self.order[lo..hi] {
                    let req = self.requests[idx];
                    let rel = (req.addr as u64 - chunk_start) as usize;
                    self.outcomes[idx] = SpanOutcome::Ok {
                        buf_offset: buf_offset + rel,
                        len: req.len,
                    };
                }
            } else {
                // Chunk crossed an unreadable page: probe each touched 4 KiB
                // page at most once so all readable spans in the chunk succeed.
                let first_page = chunk_start / PAGE_SIZE as u64;
                let last_page = (chunk_end - 1) / PAGE_SIZE as u64;
                let page_count = (last_page - first_page + 1) as usize;
                self.page_state.clear();
                self.page_state.resize(page_count, 0);

                for &idx in &self.order[lo..hi] {
                    let req = self.requests[idx];
                    let r_start = req.addr as u64;
                    let r_end = r_start + req.len as u64;
                    let rp_first = r_start / PAGE_SIZE as u64;
                    let rp_last = (r_end - 1) / PAGE_SIZE as u64;
                    let mut ok = true;
                    for p in rp_first..=rp_last {
                        let pi = (p - first_page) as usize;
                        if self.page_state[pi] == 0 {
                            let seg_start = (p * PAGE_SIZE as u64).max(chunk_start);
                            let seg_end = ((p + 1) * PAGE_SIZE as u64).min(chunk_end);
                            let seg_off = buf_offset + (seg_start - chunk_start) as usize;
                            let seg_len = (seg_end - seg_start) as usize;
                            self.page_state[pi] =
                                if raw_read_exact(seg_start, &mut self.buf[seg_off..seg_off + seg_len])
                                    .is_ok()
                                {
                                    1
                                } else {
                                    2
                                };
                        }
                        if self.page_state[pi] != 1 {
                            ok = false;
                            break;
                        }
                    }
                    if ok {
                        let rel = (r_start - chunk_start) as usize;
                        self.outcomes[idx] = SpanOutcome::Ok {
                            buf_offset: buf_offset + rel,
                            len: req.len,
                        };
                    } else {
                        self.outcomes[idx] = SpanOutcome::Unreadable;
                    }
                }
            }

            lo = hi;
        }
    }

    /// Replaces the queue with `spans` and executes all reads immediately.
    pub fn read_spans(&mut self, spans: &[(u32, usize)]) {
        self.clear();
        self.requests.reserve(spans.len());
        for &(addr, len) in spans {
            self.requests.push(SpanReq { addr, len });
        }
        self.execute();
    }

    /// Replaces the queue with `(addr, elem_len)` for every address in `addrs`
    /// and executes all reads immediately.
    pub fn read_uniform(&mut self, addrs: &[u32], elem_len: usize) {
        self.clear();
        self.requests.reserve(addrs.len());
        for &addr in addrs {
            self.requests.push(SpanReq { addr, len: elem_len });
        }
        self.execute();
    }

    /// Returns the result for request `index` from the most recent [`execute`].
    pub fn get(&self, index: usize) -> Result<MemSlice<'_>, MemError> {
        let req = self.requests[index];
        match self.outcomes[index] {
            SpanOutcome::Empty => Ok(MemSlice::new(req.addr, &[])),
            SpanOutcome::Null => Err(MemError::Null),
            SpanOutcome::Overflow => Err(MemError::Overflow),
            SpanOutcome::Unreadable => Err(MemError::Unreadable {
                addr: req.addr as u64,
                len: req.len,
            }),
            SpanOutcome::Ok { buf_offset, len } => {
                Ok(MemSlice::new(req.addr, &self.buf[buf_offset..buf_offset + len]))
            }
        }
    }

    /// Iterates over every request's outcome in original push order.
    pub fn results(&self) -> impl ExactSizeIterator<Item = Result<MemSlice<'_>, MemError>> + '_ {
        (0..self.requests.len()).map(|i| self.get(i))
    }

    /// Streaming coalesced execution that reuses a single chunk buffer
    /// (typically <= `max_chunk`, 64 KiB peak scratch RAM) and invokes `visit`
    /// once per queued request with its original index and outcome.
    pub fn execute_each(&mut self, mut visit: impl FnMut(usize, Result<MemSlice<'_>, MemError>)) {
        self.order.clear();
        self.chunk_count = 0;

        for (i, req) in self.requests.iter().enumerate() {
            if req.len == 0 {
                visit(i, Ok(MemSlice::new(req.addr, &[])));
            } else if req.addr == 0 {
                visit(i, Err(MemError::Null));
            } else if validate_u32_range(req.addr, req.len).is_err() {
                visit(i, Err(MemError::Overflow));
            } else {
                self.order.push(i);
            }
        }

        if self.order.is_empty() {
            return;
        }

        let reqs = &self.requests;
        self.order.sort_unstable_by_key(|&i| (reqs[i].addr, reqs[i].len));

        let max_gap = self.max_gap as u64;
        let max_chunk = self.max_chunk as u64;
        let n = self.order.len();
        let mut lo = 0usize;

        while lo < n {
            let first = self.requests[self.order[lo]];
            let chunk_start = first.addr as u64;
            let mut chunk_end = chunk_start + first.len as u64;
            let mut hi = lo + 1;
            while hi < n {
                let next = self.requests[self.order[hi]];
                let next_start = next.addr as u64;
                let next_end = next_start + next.len as u64;
                let contained = next_end <= chunk_end;
                let fits = next_start <= chunk_end.saturating_add(max_gap)
                    && next_end.saturating_sub(chunk_start) <= max_chunk;
                if contained || fits {
                    chunk_end = chunk_end.max(next_end);
                    hi += 1;
                } else {
                    break;
                }
            }

            let chunk_len = (chunk_end - chunk_start) as usize;
            self.buf.resize(chunk_len, 0);
            self.chunk_count += 1;

            if raw_read_exact(chunk_start, &mut self.buf[..chunk_len]).is_ok() {
                for &idx in &self.order[lo..hi] {
                    let req = self.requests[idx];
                    let rel = (req.addr as u64 - chunk_start) as usize;
                    visit(idx, Ok(MemSlice::new(req.addr, &self.buf[rel..rel + req.len])));
                }
            } else {
                let first_page = chunk_start / PAGE_SIZE as u64;
                let last_page = (chunk_end - 1) / PAGE_SIZE as u64;
                let page_count = (last_page - first_page + 1) as usize;
                self.page_state.clear();
                self.page_state.resize(page_count, 0);

                for &idx in &self.order[lo..hi] {
                    let req = self.requests[idx];
                    let r_start = req.addr as u64;
                    let r_end = r_start + req.len as u64;
                    let rp_first = r_start / PAGE_SIZE as u64;
                    let rp_last = (r_end - 1) / PAGE_SIZE as u64;
                    let mut ok = true;
                    for p in rp_first..=rp_last {
                        let pi = (p - first_page) as usize;
                        if self.page_state[pi] == 0 {
                            let seg_start = (p * PAGE_SIZE as u64).max(chunk_start);
                            let seg_end = ((p + 1) * PAGE_SIZE as u64).min(chunk_end);
                            let seg_off = (seg_start - chunk_start) as usize;
                            let seg_len = (seg_end - seg_start) as usize;
                            self.page_state[pi] =
                                if raw_read_exact(seg_start, &mut self.buf[seg_off..seg_off + seg_len])
                                    .is_ok()
                                {
                                    1
                                } else {
                                    2
                                };
                        }
                        if self.page_state[pi] != 1 {
                            ok = false;
                            break;
                        }
                    }
                    if ok {
                        let rel = (r_start - chunk_start) as usize;
                        visit(idx, Ok(MemSlice::new(req.addr, &self.buf[rel..rel + req.len])));
                    } else {
                        visit(
                            idx,
                            Err(MemError::Unreadable {
                                addr: req.addr as u64,
                                len: req.len,
                            }),
                        );
                    }
                }
            }

            lo = hi;
        }
    }

    /// Reads many `Ptr32<T>` values in original order into `out` using bounded
    /// single-chunk scratch memory (~64 KiB peak). Reuses `out`'s allocation.
    pub fn read_pods<T: Pod>(
        &mut self,
        ptrs: &[Ptr32<T>],
        out: &mut Vec<T>,
    ) -> Result<(), MemError> {
        out.clear();
        out.resize(ptrs.len(), T::zeroed());
        let elem_len = size_of::<T>();
        if ptrs.is_empty() || elem_len == 0 {
            self.chunk_count = 0;
            return Ok(());
        }
        self.clear();
        self.requests.reserve(ptrs.len());
        for &p in ptrs {
            self.requests.push(SpanReq { addr: p.raw(), len: elem_len });
        }
        let mut first_err: Option<(usize, MemError)> = None;
        self.execute_each(|idx, res| match res {
            Ok(slice) => {
                bytemuck::bytes_of_mut(&mut out[idx]).copy_from_slice(slice.as_bytes());
            }
            Err(e) => {
                if first_err.as_ref().is_none_or(|(prev, _)| idx < *prev) {
                    first_err = Some((idx, e));
                }
            }
        });
        if let Some((_, err)) = first_err {
            return Err(err);
        }
        Ok(())
    }
}

#[cfg(windows)]
mod imp {
    use super::MemError;
    use windows_sys::Win32::System::Diagnostics::Debug::{ReadProcessMemory, WriteProcessMemory};
    use windows_sys::Win32::System::Memory::{
        MEM_COMMIT, MEMORY_BASIC_INFORMATION, PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY,
        PAGE_GUARD, PAGE_READWRITE, PAGE_WRITECOPY, VirtualQuery,
    };
    use windows_sys::Win32::System::Threading::GetCurrentProcess;

    pub fn read_partial(addr: u64, out: &mut [u8]) -> Result<usize, usize> {
        let Ok(src) = usize::try_from(addr) else {
            return Err(0);
        };
        let mut done = 0usize;
        // SAFETY: `out` is a valid, exclusively borrowed buffer of
        // `out.len()` bytes. The source is never dereferenced by us: the
        // kernel validates and copies it, failing on unmapped or protected
        // pages instead of faulting.
        let ok = unsafe {
            ReadProcessMemory(
                GetCurrentProcess(),
                src as *const _,
                out.as_mut_ptr().cast(),
                out.len(),
                &mut done,
            )
        };
        let done = done.min(out.len());
        if ok != 0 && done == out.len() {
            Ok(done)
        } else {
            Err(done)
        }
    }

    pub fn read(addr: u64, out: &mut [u8]) -> Result<(), MemError> {
        match read_partial(addr, out) {
            Ok(_) => Ok(()),
            Err(_) => Err(MemError::Unreadable { addr, len: out.len() }),
        }
    }

    pub fn write(addr: u64, bytes: &[u8]) -> Result<(), MemError> {
        let dst = usize::try_from(addr).map_err(|_| MemError::Unwritable { addr, len: bytes.len() })?;
        let denied = || MemError::Unwritable { addr, len: bytes.len() };
        let end = dst.checked_add(bytes.len()).ok_or_else(denied)?;
        let mut cursor = dst;
        // WriteProcessMemory is a debugger API: Windows and Wine can make
        // executable pages writable temporarily. Check the whole range first
        // so ordinary data writes cannot silently become code patches.
        while cursor < end {
            let mut region: MEMORY_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
            // SAFETY: VirtualQuery validates the foreign address and writes
            // only this correctly sized local information structure.
            let queried = unsafe {
                VirtualQuery(cursor as *const _, &mut region, size_of::<MEMORY_BASIC_INFORMATION>())
            };
            if queried == 0
                || region.State != MEM_COMMIT
                || region.Protect & PAGE_GUARD != 0
                || !matches!(
                    region.Protect & 0xFF,
                    PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY
                )
            {
                return Err(denied());
            }
            let next =
                (region.BaseAddress as usize).checked_add(region.RegionSize).ok_or_else(denied)?;
            if next <= cursor {
                return Err(denied());
            }
            cursor = next.min(end);
        }
        let mut done = 0usize;
        // SAFETY: `bytes` is a valid input buffer. The destination is never
        // dereferenced by us, and the OS still validates the actual copy.
        let ok = unsafe {
            WriteProcessMemory(
                GetCurrentProcess(),
                dst as *const _,
                bytes.as_ptr().cast(),
                bytes.len(),
                &mut done,
            )
        };
        if ok == 0 || done != bytes.len() {
            return Err(MemError::Unwritable { addr, len: bytes.len() });
        }
        Ok(())
    }
}

#[cfg(all(not(windows), not(test)))]
mod imp {
    use super::MemError;

    /// Off Windows the crate only exists so that dependents type-check and
    /// test their pure logic; there is no foreign memory to read.
    pub fn read_partial(_addr: u64, _out: &mut [u8]) -> Result<usize, usize> {
        Err(0)
    }

    pub fn read(addr: u64, out: &mut [u8]) -> Result<(), MemError> {
        Err(MemError::Unreadable { addr, len: out.len() })
    }

    pub fn write(addr: u64, bytes: &[u8]) -> Result<(), MemError> {
        Err(MemError::Unwritable { addr, len: bytes.len() })
    }
}

/// Thread-local page-mapped mock memory used solely by host (non-Windows) unit
/// tests so bulk reads, page-boundary splitting, and syscall counts can be
/// exercised deterministically on Linux.
#[cfg(all(not(windows), test))]
mod imp {
    use super::{MemError, PAGE_SIZE};
    use std::cell::RefCell;
    use std::collections::BTreeMap;

    #[derive(Default)]
    pub struct MockSpace {
        pub pages: BTreeMap<u64, Vec<u8>>,
        /// When true, simulates Wine returning `done = 0` on cross-page faults;
        /// when false, simulates native Windows returning the leading byte count.
        pub zero_on_partial_fault: bool,
    }

    impl MockSpace {
        pub fn map_page(&mut self, page_base: u32, fill: u8) {
            assert_eq!(page_base as usize % PAGE_SIZE, 0);
            self.pages.insert(page_base as u64, vec![fill; PAGE_SIZE]);
        }

        pub fn write_slice(&mut self, addr: u32, data: &[u8]) {
            for (i, &b) in data.iter().enumerate() {
                let a = addr as u64 + i as u64;
                let base = a & !(PAGE_SIZE as u64 - 1);
                let off = (a - base) as usize;
                let page = self.pages.get_mut(&base).expect("address must be on a mapped page");
                page[off] = b;
            }
        }
    }

    thread_local! {
        static MOCK: RefCell<Option<MockSpace>> = const { RefCell::new(None) };
    }

    pub struct MockGuard;

    impl MockGuard {
        pub fn install(space: MockSpace) -> Self {
            MOCK.with(|cell| {
                *cell.borrow_mut() = Some(space);
            });
            Self
        }
    }

    impl Drop for MockGuard {
        fn drop(&mut self) {
            MOCK.with(|cell| {
                *cell.borrow_mut() = None;
            });
        }
    }

    pub fn read_partial(addr: u64, out: &mut [u8]) -> Result<usize, usize> {
        MOCK.with(|cell| {
            let borrow = cell.borrow();
            let Some(space) = borrow.as_ref() else {
                return Err(0);
            };
            let mut copied = 0usize;
            while copied < out.len() {
                let cur = addr + copied as u64;
                let page_base = cur & !(PAGE_SIZE as u64 - 1);
                let page_off = (cur - page_base) as usize;
                let chunk = (PAGE_SIZE - page_off).min(out.len() - copied);
                let Some(page) = space.pages.get(&page_base) else {
                    if space.zero_on_partial_fault {
                        return Err(0);
                    }
                    return Err(copied);
                };
                out[copied..copied + chunk].copy_from_slice(&page[page_off..page_off + chunk]);
                copied += chunk;
            }
            Ok(copied)
        })
    }

    pub fn read(addr: u64, out: &mut [u8]) -> Result<(), MemError> {
        match read_partial(addr, out) {
            Ok(_) => Ok(()),
            Err(_) => Err(MemError::Unreadable { addr, len: out.len() }),
        }
    }

    pub fn write(addr: u64, bytes: &[u8]) -> Result<(), MemError> {
        Err(MemError::Unwritable { addr, len: bytes.len() })
    }
}

#[cfg(all(test, not(windows)))]
mod bulk_host_tests {
    use super::*;
    use imp::{MockGuard, MockSpace};

    #[repr(C)]
    #[derive(Copy, Clone, Debug, PartialEq, Eq, Zeroable, Pod)]
    struct FakeTile {
        x: i32,
        y: i32,
        terrain: u16,
        flags: u16,
        owner: i32,
        padding: [u8; 216],
    }

    const _: () = assert!(size_of::<FakeTile>() == 232);

    #[test]
    fn mem_slice_reads_misaligned_typed_fields_and_cstrings() {
        let mut raw = vec![0u8; 64];
        // Put fields at deliberately odd (misaligned) offsets.
        raw[1] = 0xFE;
        raw[2] = (-5i8) as u8;
        raw[3..5].copy_from_slice(&0x1234u16.to_le_bytes());
        raw[5..7].copy_from_slice(&(-1234i16).to_le_bytes());
        raw[7..11].copy_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
        raw[11..15].copy_from_slice(&(-42i32).to_le_bytes());
        raw[15..23].copy_from_slice(&0x0102_0304_0506_0708u64.to_le_bytes());
        raw[23..31].copy_from_slice(&(-999_999_999i64).to_le_bytes());
        raw[31..35].copy_from_slice(&1.5f32.to_le_bytes());
        raw[35..43].copy_from_slice(&(-3.25f64).to_le_bytes());
        raw[43..47].copy_from_slice(&0x0040_1234u32.to_le_bytes());
        raw[47..53].copy_from_slice(b"Civ3\0X");

        let view = MemSlice::new(0x1000_0000, &raw);
        assert_eq!(view.base(), 0x1000_0000);
        assert_eq!(view.len(), 64);
        assert_eq!(view.read_u8(1).unwrap(), 0xFE);
        assert_eq!(view.read_i8(2).unwrap(), -5);
        assert_eq!(view.read_u16(3).unwrap(), 0x1234);
        assert_eq!(view.read_i16(5).unwrap(), -1234);
        assert_eq!(view.read_u32(7).unwrap(), 0xDEAD_BEEF);
        assert_eq!(view.read_i32(11).unwrap(), -42);
        assert_eq!(view.read_u64(15).unwrap(), 0x0102_0304_0506_0708);
        assert_eq!(view.read_i64(23).unwrap(), -999_999_999);
        assert_eq!(view.read_f32(31).unwrap(), 1.5);
        assert_eq!(view.read_f64(35).unwrap(), -3.25);
        assert_eq!(view.read_ptr::<u8>(43).unwrap(), Ptr32::new(0x0040_1234));
        assert_eq!(view.read_at::<[u32; 1]>(7).unwrap(), [0xDEAD_BEEF]);
        assert_eq!(view.read_cstr(47).unwrap(), b"Civ3");
        assert_eq!(view.read_cstr_bounded(47, 3).unwrap(), b"Civ");
        assert_eq!(view.read_cstr_lossy(47, 16).unwrap(), "Civ3");
        assert_eq!(view.read_cstr_bounded(64, 0).unwrap(), b"");

        let sub = view.at_addr(0x1000_0007, 8).unwrap();
        assert_eq!(sub.base(), 0x1000_0007);
        assert_eq!(sub.read_u32(0).unwrap(), 0xDEAD_BEEF);
        assert_eq!(sub.read_i32(4).unwrap(), -42);

        // Bounds and overflow checks.
        assert!(matches!(view.read_u32(62), Err(MemError::Unreadable { addr: 0x1000_003E, len: 4 })));
        assert!(matches!(view.bytes_at(usize::MAX, 1), Err(MemError::Overflow)));
        assert!(matches!(view.at_addr(0x0FFF_FFFF, 1), Err(MemError::Unreadable { .. })));
        assert!(matches!(view.read_cstr(64), Err(MemError::Unreadable { .. })));
    }

    #[test]
    fn empty_null_and_overflow_guards_issue_zero_syscalls() {
        let mut space = MockSpace::default();
        space.map_page(0x1000_0000, 0xAB);
        let _guard = MockGuard::install(space);

        let before = thread_accesses().0;
        assert_eq!(read_bytes_into(0, &mut []).unwrap(), 0);
        assert_eq!(read_bytes_exact(0, &mut []), Ok(()));
        assert_eq!(read_span(0, 0).unwrap().len(), 0);
        assert_eq!(read_span_exact(0, 0).unwrap().len(), 0);
        assert_eq!(read_bytes_into(0, &mut [0u8; 4]), Err(MemError::Null));
        assert_eq!(read_bytes_exact(0, &mut [0u8; 4]), Err(MemError::Null));
        assert_eq!(read_span(0, 4), Err(MemError::Null));
        assert_eq!(read_bytes_into(u32::MAX - 2, &mut [0u8; 4]), Err(MemError::Overflow));
        assert_eq!(read_bytes_exact(u32::MAX - 2, &mut [0u8; 4]), Err(MemError::Overflow));
        assert_eq!(read_span(u32::MAX - 2, 4), Err(MemError::Overflow));
        assert_eq!(read_span(0x1000_0000, usize::MAX), Err(MemError::Overflow));
        assert_eq!(thread_accesses().0, before, "invalid/empty requests must make 0 syscalls");
    }

    #[test]
    fn cross_page_read_splits_cleanly_under_both_windows_and_wine_partial_modes() {
        for zero_on_partial_fault in [false, true] {
            let mut space = MockSpace {
                zero_on_partial_fault,
                ..Default::default()
            };
            // Map pages 0x2000_0000 and 0x2000_1000, leave 0x2000_2000 unmapped.
            space.map_page(0x2000_0000, 0x11);
            space.map_page(0x2000_1000, 0x22);
            space.write_slice(0x2000_0FF8, b"BOUNDARY_STRING\0");
            space.write_slice(0x2000_1FF6, b"AT_END\0XXX");
            let _guard = MockGuard::install(space);

            // Contiguous cross-page read where both pages are mapped: 1 syscall.
            let mut buf = [0u8; 256];
            let r0 = thread_accesses().0;
            let n = read_bytes_into(0x2000_0FF8, &mut buf).unwrap();
            assert_eq!(n, 256);
            assert_eq!(thread_accesses().0 - r0, 1);
            assert_eq!(MemSlice::new(0x2000_0FF8, &buf[..n]).read_cstr(0).unwrap(), b"BOUNDARY_STRING");

            // Span crossing into unmapped page 0x2000_2000: preserves full valid prefix.
            let mut tail_buf = [0u8; 260];
            let n = read_bytes_into(0x2000_1FF6, &mut tail_buf).unwrap();
            assert_eq!(n, 10, "exact bytes remaining before unmapped page (mode={zero_on_partial_fault})");
            assert_eq!(MemSlice::new(0x2000_1FF6, &tail_buf[..n]).read_cstr(0).unwrap(), b"AT_END");

            // Span starting two pages before unmapped page: reads both mapped pages.
            let span = read_span(0x2000_0F00, 0x2000).unwrap();
            assert_eq!(span.len(), 0x1100);
            assert!(span.as_bytes()[..0xF8].iter().all(|&b| b == 0x11));
            assert_eq!(span.read_cstr(0xF8).unwrap(), b"BOUNDARY_STRING");

            // Starting on unmapped page fails cleanly.
            assert!(matches!(
                read_bytes_into(0x2000_2000, &mut tail_buf),
                Err(MemError::Unreadable { addr: 0x2000_2000, len: 260 })
            ));

            // Exact read across unmapped page must still fail.
            assert!(matches!(
                read_span_exact(0x2000_1FF6, 260),
                Err(MemError::Unreadable { addr: 0x2000_1FF6, len: 260 })
            ));
        }
    }

    #[test]
    fn mem_reader_reuses_scratch_buffer_with_zero_reallocation() {
        let mut space = MockSpace {
            zero_on_partial_fault: true,
            ..Default::default()
        };
        space.map_page(0x3000_0000, 0x00);
        space.write_slice(0x3000_0100, &42i32.to_le_bytes());
        space.write_slice(0x3000_0FF8, b"edge_ok\0");
        let _guard = MockGuard::install(space);

        let mut reader = MemReader::with_capacity(512);
        let initial_cap = reader.capacity();
        let r0 = thread_accesses().0;
        for _ in 0..50 {
            let s = reader.read_exact(0x3000_0100, 64).unwrap();
            assert_eq!(s.read_i32(0).unwrap(), 42);
        }
        assert_eq!(thread_accesses().0 - r0, 50);
        assert_eq!(reader.capacity(), initial_cap);

        // C-string right before unmapped page 0x3000_1000 succeeds cleanly.
        assert_eq!(reader.read_cstr(0x3000_0FF8, 260).unwrap(), b"edge_ok");
        assert_eq!(reader.capacity(), initial_cap);
    }

    #[test]
    fn bulk_reader_coalesces_tiles_and_isolates_bad_pages() {
        let mut space = MockSpace {
            zero_on_partial_fault: true,
            ..Default::default()
        };
        // Arena A: 16 contiguous pages (64 KiB) holding 256 FakeTiles (232B + 16B heap gap = 248B stride).
        for p in 0..16u32 {
            space.map_page(0x4000_0000 + p * PAGE_SIZE as u32, 0);
        }
        // Arena B: 8 contiguous pages (32 KiB) holding another 128 tiles.
        for p in 0..8u32 {
            space.map_page(0x5000_0000 + p * PAGE_SIZE as u32, 0);
        }
        // Arena C: page 0 mapped, page 1 UNMAPPED, page 2 mapped.
        space.map_page(0x6000_0000, 0);
        space.map_page(0x6000_2000, 0);

        let mut expected = Vec::new();
        let mut ptrs = Vec::new();

        for i in 0..256u32 {
            let addr = 0x4000_0000 + i * 248;
            let tile = FakeTile {
                x: i as i32,
                y: (i * 2) as i32,
                terrain: (i % 13) as u16,
                flags: 0x55,
                owner: (i % 8) as i32,
                padding: [(i & 0xFF) as u8; 216],
            };
            space.write_slice(addr, bytemuck::bytes_of(&tile));
            ptrs.push(Ptr32::<FakeTile>::new(addr));
            expected.push(tile);
        }
        for i in 0..128u32 {
            let addr = 0x5000_0000 + i * 248;
            let tile = FakeTile {
                x: 1000 + i as i32,
                y: i as i32,
                terrain: 7,
                flags: 0xAA,
                owner: -1,
                padding: [0x33; 216],
            };
            space.write_slice(addr, bytemuck::bytes_of(&tile));
            ptrs.push(Ptr32::<FakeTile>::new(addr));
            expected.push(tile);
        }
        // Reverse order to prove sorting & original-order reconstruction.
        ptrs.reverse();
        expected.reverse();

        // Write valid tiles on Arena C's mapped pages 0 and 2.
        space.write_slice(0x6000_0F00, &0x1111_2222u32.to_le_bytes());
        space.write_slice(0x6000_2010, &0x3333_4444u32.to_le_bytes());

        let _guard = MockGuard::install(space);

        // 1. Coalesced streaming `read_pods` for 384 scattered tiles: ~2 syscalls instead of 384!
        let mut bulk = BulkReader::new();
        let mut out = Vec::new();
        let r0 = thread_accesses().0;
        bulk.read_pods(&ptrs, &mut out).unwrap();
        let syscalls = thread_accesses().0 - r0;
        assert_eq!(out, expected);
        assert!(
            syscalls <= 4,
            "384 tiles across 2 arenas should coalesce into <= 4 syscalls, got {syscalls}"
        );
        assert_eq!(bulk.chunk_count() as u64, syscalls);

        // Second round reuses buffers cleanly with identical syscall reduction.
        let r1 = thread_accesses().0;
        bulk.read_pods(&ptrs, &mut out).unwrap();
        assert_eq!(thread_accesses().0 - r1, syscalls);
        assert_eq!(out, expected);

        // 2. Per-page fault isolation inside a merged chunk (large gap bridging
        // mapped page 0x6000_0000, unmapped page 0x6000_1000, and mapped page 0x6000_2000).
        let mut fault_bulk = BulkReader::with_limits(8192, 64 * 1024);
        fault_bulk.read_spans(&[
            (0x6000_0F00, 16),     // valid (page 0)
            (0x6000_1010, 16),     // invalid (unmapped page 1)
            (0x6000_0FF8, 16),     // invalid (crosses page 0 -> unmapped page 1)
            (0x6000_2010, 16),     // valid (page 2)
            (0, 8),                // Null
            (u32::MAX - 2, 8),     // Overflow
            (0x6000_0F00, 0),      // Empty
        ]);
        assert_eq!(fault_bulk.len(), 7);
        assert_eq!(fault_bulk.get(0).unwrap().read_u32(0).unwrap(), 0x1111_2222);
        assert!(matches!(fault_bulk.get(1), Err(MemError::Unreadable { addr: 0x6000_1010, len: 16 })));
        assert!(matches!(fault_bulk.get(2), Err(MemError::Unreadable { addr: 0x6000_0FF8, len: 16 })));
        assert_eq!(fault_bulk.get(3).unwrap().read_u32(0).unwrap(), 0x3333_4444);
        assert_eq!(fault_bulk.get(4), Err(MemError::Null));
        assert_eq!(fault_bulk.get(5), Err(MemError::Overflow));
        assert_eq!(fault_bulk.get(6).unwrap().len(), 0);
    }

    #[test]
    fn ptr32_read_many_reads_coalesced_array_and_propagates_errors() {
        let mut space = MockSpace::default();
        space.map_page(0x7000_0000, 0);
        for i in 0..32u32 {
            space.write_slice(0x7000_0000 + i * 16, &(i * 10).to_le_bytes());
        }
        let _guard = MockGuard::install(space);

        let ptrs: Vec<_> = (0..32u32).map(|i| Ptr32::<u32>::new(0x7000_0000 + i * 16)).collect();
        let r0 = thread_accesses().0;
        let vals = Ptr32::read_many(&ptrs).unwrap();
        assert_eq!(thread_accesses().0 - r0, 1);
        assert_eq!(vals, (0..32u32).map(|i| i * 10).collect::<Vec<_>>());

        let mut bad = ptrs;
        bad[5] = Ptr32::NULL;
        assert_eq!(Ptr32::read_many(&bad), Err(MemError::Null));
    }
}

#[cfg(all(test, windows, target_pointer_width = "32"))]
mod tests {
    use super::*;

    #[test]
    fn reads_own_memory_and_rejects_garbage() {
        let data: [u32; 3] = [7, 8, 9];
        let p = Ptr32::<u32>::new(data.as_ptr() as u32);
        assert_eq!(p.read().unwrap(), 7);
        assert_eq!(p.index(2).unwrap().read().unwrap(), 9);
        assert_eq!(p.read_array(3).unwrap(), vec![7, 8, 9]);
        assert_eq!(Ptr32::<u32>::NULL.read(), Err(MemError::Null));
        assert!(matches!(Ptr32::<u32>::new(16).read(), Err(MemError::Unreadable { .. })));
    }

    #[test]
    fn bulk_span_reads_and_cross_page_fallback_on_windows() {
        use windows_sys::Win32::System::Memory::{
            MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_NOACCESS, PAGE_READWRITE, VirtualAlloc,
            VirtualFree, VirtualProtect,
        };
        // Allocate two adjacent 4 KiB pages and mark the second page unreadable.
        let alloc =
            unsafe { VirtualAlloc(std::ptr::null(), 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE) };
        assert!(!alloc.is_null());
        struct Pages(*mut std::ffi::c_void);
        impl Drop for Pages {
            fn drop(&mut self) {
                unsafe {
                    VirtualFree(self.0, 0, MEM_RELEASE);
                }
            }
        }
        let _pages = Pages(alloc);
        let base = alloc as u32;
        unsafe {
            std::ptr::copy_nonoverlapping(b"hello\0".as_ptr(), (base + 4088) as *mut u8, 6);
            let mut old = 0u32;
            assert_ne!(VirtualProtect(alloc.add(4096), 4096, PAGE_NOACCESS, &mut old), 0);
        }

        let mut buf = [0u8; 64];
        let n = read_bytes_into(base + 4088, &mut buf).unwrap();
        assert_eq!(n, 8);
        assert_eq!(MemSlice::new(base + 4088, &buf[..n]).read_cstr(0).unwrap(), b"hello");

        let mut bulk = BulkReader::new();
        bulk.read_spans(&[(base + 4088, 8), (base + 4096, 8)]);
        assert_eq!(bulk.get(0).unwrap().read_cstr(0).unwrap(), b"hello");
        assert!(matches!(bulk.get(1), Err(MemError::Unreadable { .. })));
    }

    /// What one guarded read costs (`--ignored --nocapture`, under Wine).
    #[test]
    #[ignore]
    fn read_cost() {
        let data: [u32; 3] = [7, 8, 9];
        let p = Ptr32::<u32>::new(data.as_ptr() as u32);
        let n = 200_000;
        let t = std::time::Instant::now();
        for _ in 0..n {
            std::hint::black_box(p.read().unwrap());
        }
        let e = t.elapsed();
        let t = std::time::Instant::now();
        for _ in 0..n {
            std::hint::black_box(std::time::Instant::now());
        }
        eprintln!("{n} reads: {e:?} ({:?} each); Instant::now {:?} each", e / n, t.elapsed() / n);
    }

    #[test]
    fn writes_own_memory_and_rejects_garbage() {
        let mut data: [i32; 2] = [0, 0];
        let p = Ptr32::<[i32; 2]>::new(data.as_mut_ptr() as u32);
        p.write(&[5, -6]).unwrap();
        assert_eq!(std::hint::black_box(&data), &[5, -6]);
        assert_eq!(Ptr32::<u32>::NULL.write(&1), Err(MemError::Null));
        assert!(matches!(Ptr32::<u32>::new(16).write(&1), Err(MemError::Unwritable { .. })));
        // Code is not writable.
        let code = Ptr32::<u8>::new(writes_own_memory_and_rejects_garbage as *const () as usize as u32);
        assert!(matches!(code.write(&0xCC), Err(MemError::Unwritable { .. })));
    }

    #[test]
    fn writes_reject_a_read_only_tail_before_changing_the_writable_prefix() {
        use windows_sys::Win32::System::Memory::{
            MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READONLY, PAGE_READWRITE, VirtualAlloc,
            VirtualFree, VirtualProtect,
        };
        // Windows allocation pages are at least 4 KiB. This test creates
        // two pages with independently controlled protection.
        let allocation =
            unsafe { VirtualAlloc(std::ptr::null(), 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE) };
        assert!(!allocation.is_null());
        struct Pages(*mut std::ffi::c_void);
        impl Drop for Pages {
            fn drop(&mut self) {
                unsafe {
                    VirtualFree(self.0, 0, MEM_RELEASE);
                }
            }
        }
        let _pages = Pages(allocation);
        let start = allocation as u32;
        let boundary = Ptr32::<[u8; 2]>::new(start + 4095);
        boundary.write(&[7, 8]).unwrap();
        let mut old = 0;
        assert_ne!(unsafe { VirtualProtect(allocation.add(4096), 4096, PAGE_READONLY, &mut old) }, 0);
        assert!(matches!(boundary.write(&[9, 10]), Err(MemError::Unwritable { .. })));
        assert_eq!(boundary.read().unwrap(), [7, 8]);
        assert!(matches!(Ptr32::<u8>::new(start + 4096).write(&11), Err(MemError::Unwritable { .. })));
        assert_eq!(Ptr32::<u8>::new(start + 4096).read().unwrap(), 8);
    }
}
