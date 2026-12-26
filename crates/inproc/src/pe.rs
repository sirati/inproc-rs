//! Reading loaded modules' PE headers (through guarded reads).

#[cfg(windows)]
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleA;

use crate::mem::{MemError, Ptr32};

const DOS_MAGIC: u16 = 0x5A4D; // "MZ"
const PE_SIGNATURE: u32 = 0x0000_4550; // "PE\0\0"
const PE32_MAGIC: u16 = 0x010B;
const MIN_OPTIONAL_HEADER_SIZE: u16 = 0x70; // Covers through DataDirectory[1] (imports).

/// Base address of a loaded module, by file name ("jgl.dll").
#[cfg(windows)]
pub fn module_base(name: &str) -> Option<u32> {
    let c = std::ffi::CString::new(name).ok()?;
    // SAFETY: NUL-terminated name; returns NULL if not loaded.
    let h = unsafe { GetModuleHandleA(c.as_ptr() as *const u8) };
    (!h.is_null()).then_some(h as usize as u32)
}

/// Base address of the process's executable.
#[cfg(windows)]
pub fn main_module() -> u32 {
    // SAFETY: NULL asks for the executable's handle, which always exists.
    unsafe { GetModuleHandleA(std::ptr::null()) as usize as u32 }
}

fn read_u16(read: &impl Fn(u32, &mut [u8]) -> Result<(), MemError>, rva: u32) -> Result<u16, MemError> {
    let mut buf = [0u8; 2];
    read(rva, &mut buf)?;
    Ok(u16::from_le_bytes(buf))
}

fn read_u32(read: &impl Fn(u32, &mut [u8]) -> Result<(), MemError>, rva: u32) -> Result<u32, MemError> {
    let mut buf = [0u8; 4];
    read(rva, &mut buf)?;
    Ok(u32::from_le_bytes(buf))
}

/// The NUL-terminated name at `rva` (at most 256 bytes), read a byte at a
/// time: a name may end right at the end of its module's mapped memory.
fn c_string(read: &impl Fn(u32, &mut [u8]) -> Result<(), MemError>, rva: u32) -> Result<String, MemError> {
    let mut bytes = Vec::new();
    for i in 0..256u32 {
        let mut b = [0u8; 1];
        let at = rva.checked_add(i).ok_or(MemError::Overflow)?;
        read(at, &mut b)?;
        if b[0] == 0 {
            break;
        }
        bytes.push(b[0]);
    }
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

/// Parses a PE32 module's import directory using guarded RVA reads and returns
/// the RVA of the IAT slot for `dll!function` (case-insensitive DLL name).
fn import_slot_rva(
    read: &impl Fn(u32, &mut [u8]) -> Result<(), MemError>,
    dll: &str,
    function: &str,
) -> Result<Option<u32>, MemError> {
    if read_u16(read, 0)? != DOS_MAGIC {
        return Ok(None);
    }
    let pe = read_u32(read, 0x3C)?;
    if read_u32(read, pe)? != PE_SIGNATURE {
        return Ok(None);
    }
    let opt_size = read_u16(read, pe.checked_add(0x14).ok_or(MemError::Overflow)?)?;
    if opt_size < MIN_OPTIONAL_HEADER_SIZE {
        return Ok(None);
    }
    let magic = read_u16(read, pe.checked_add(0x18).ok_or(MemError::Overflow)?)?;
    if magic != PE32_MAGIC {
        return Ok(None);
    }
    let num_dirs = read_u32(read, pe.checked_add(0x74).ok_or(MemError::Overflow)?)?;
    if num_dirs < 2 {
        return Ok(None);
    }
    // Optional header data directory 1 (imports): PE + 0x80 for PE32.
    let imports = read_u32(read, pe.checked_add(0x80).ok_or(MemError::Overflow)?)?;
    if imports == 0 {
        return Ok(None);
    }
    for i in 0u32.. {
        let desc_off = i.checked_mul(20).and_then(|o| imports.checked_add(o)).ok_or(MemError::Overflow)?;
        let mut raw = [0u8; 20];
        read(desc_off, &mut raw)?;
        let lookup = u32::from_le_bytes(raw[0..4].try_into().unwrap());
        let name = u32::from_le_bytes(raw[12..16].try_into().unwrap());
        let iat = u32::from_le_bytes(raw[16..20].try_into().unwrap());
        if name == 0 {
            break;
        }
        if iat == 0 || !c_string(read, name)?.eq_ignore_ascii_case(dll) {
            continue;
        }
        let names = if lookup != 0 { lookup } else { iat };
        for j in 0u32.. {
            let entry_rva = j.checked_mul(4).and_then(|o| names.checked_add(o)).ok_or(MemError::Overflow)?;
            let entry = read_u32(read, entry_rva)?;
            if entry == 0 {
                break;
            }
            // Not by ordinal: RVA of (hint, name).
            if entry & 0x8000_0000 == 0 {
                let name_rva = entry.checked_add(2).ok_or(MemError::Overflow)?;
                if c_string(read, name_rva)? == function {
                    let slot_rva = j.checked_mul(4).and_then(|o| iat.checked_add(o)).ok_or(MemError::Overflow)?;
                    return Ok(Some(slot_rva));
                }
            }
        }
    }
    Ok(None)
}

/// The import address table slot through which `module` calls
/// `dll!function` (by name; case-insensitive DLL name).
#[cfg(windows)]
pub fn import_slot(module: u32, dll: &str, function: &str) -> Result<Option<Ptr32<u32>>, MemError> {
    let base = Ptr32::<u8>::new(module);
    if base.is_null() {
        return Err(MemError::Null);
    }
    let read = |rva: u32, out: &mut [u8]| {
        let ptr = base.offset::<u8>(rva)?;
        crate::mem::read_bytes(ptr.raw() as u64, out)
    };
    let Some(rva) = import_slot_rva(&read, dll, function)? else {
        return Ok(None);
    };
    Ok(Some(base.offset::<u32>(rva)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn slice_reader(img: &[u8]) -> impl Fn(u32, &mut [u8]) -> Result<(), MemError> + '_ {
        move |rva, out| {
            let start = rva as usize;
            let end = start.checked_add(out.len()).ok_or(MemError::Overflow)?;
            let src = img.get(start..end).ok_or(MemError::Unreadable { addr: rva as u64, len: out.len() })?;
            out.copy_from_slice(src);
            Ok(())
        }
    }

    fn write_u16(buf: &mut [u8], off: usize, v: u16) {
        buf[off..off + 2].copy_from_slice(&v.to_le_bytes());
    }

    fn write_u32(buf: &mut [u8], off: usize, v: u32) {
        buf[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }

    fn synthetic_pe32() -> Vec<u8> {
        let mut img = vec![0u8; 0x400];
        // DOS header
        write_u16(&mut img, 0x00, DOS_MAGIC);
        write_u32(&mut img, 0x3C, 0x80);
        // PE header at 0x80
        write_u32(&mut img, 0x80, PE_SIGNATURE);
        write_u16(&mut img, 0x80 + 0x14, 0xE0); // SizeOfOptionalHeader
        write_u16(&mut img, 0x80 + 0x18, PE32_MAGIC);
        write_u32(&mut img, 0x80 + 0x74, 16); // NumberOfRvaAndSizes
        write_u32(&mut img, 0x80 + 0x80, 0x200); // Import directory RVA
        // Import descriptor 0 at 0x200
        write_u32(&mut img, 0x200, 0x240); // OriginalFirstThunk (ILT)
        write_u32(&mut img, 0x200 + 12, 0x280); // Name RVA
        write_u32(&mut img, 0x200 + 16, 0x260); // FirstThunk (IAT)
        // DLL name at 0x280
        img[0x280..0x280 + 11].copy_from_slice(b"user32.dll\0");
        // ILT entries at 0x240: [0] ordinal, [1] GetAsyncKeyState
        write_u32(&mut img, 0x240, 0x8000_0001);
        write_u32(&mut img, 0x244, 0x2A0);
        // Hint/Name at 0x2A0
        img[0x2A2..0x2A2 + 17].copy_from_slice(b"GetAsyncKeyState\0");
        img
    }

    #[test]
    fn finds_valid_pe32_import_slot_case_insensitively() {
        let img = synthetic_pe32();
        let rva = import_slot_rva(&slice_reader(&img), "USER32.dll", "GetAsyncKeyState").unwrap();
        assert_eq!(rva, Some(0x264));
        assert_eq!(import_slot_rva(&slice_reader(&img), "USER32.dll", "Missing").unwrap(), None);
    }

    #[test]
    fn rejects_non_pe32_and_corrupt_headers() {
        let mut bad_dos = synthetic_pe32();
        write_u16(&mut bad_dos, 0, 0x0000);
        assert_eq!(import_slot_rva(&slice_reader(&bad_dos), "USER32.dll", "GetAsyncKeyState"), Ok(None));

        let mut bad_sig = synthetic_pe32();
        write_u32(&mut bad_sig, 0x80, 0xDEAD_BEEF);
        assert_eq!(import_slot_rva(&slice_reader(&bad_sig), "USER32.dll", "GetAsyncKeyState"), Ok(None));

        let mut pe32_plus = synthetic_pe32();
        write_u16(&mut pe32_plus, 0x80 + 0x18, 0x020B);
        assert_eq!(import_slot_rva(&slice_reader(&pe32_plus), "USER32.dll", "GetAsyncKeyState"), Ok(None));

        let mut small_opt = synthetic_pe32();
        write_u16(&mut small_opt, 0x80 + 0x14, 0x40);
        assert_eq!(import_slot_rva(&slice_reader(&small_opt), "USER32.dll", "GetAsyncKeyState"), Ok(None));

        let mut too_few_dirs = synthetic_pe32();
        write_u32(&mut too_few_dirs, 0x80 + 0x74, 1);
        assert_eq!(import_slot_rva(&slice_reader(&too_few_dirs), "USER32.dll", "GetAsyncKeyState"), Ok(None));
    }

    #[test]
    fn rejects_pe32_rva_arithmetic_overflow() {
        let mut overflow_pe = synthetic_pe32();
        write_u32(&mut overflow_pe, 0x3C, u32::MAX - 0x10);
        // Header read at `pe` succeeds only if in bounds; force overflow at pe + 0x14:
        let reader = |rva: u32, out: &mut [u8]| {
            if rva == 0 {
                out.copy_from_slice(&DOS_MAGIC.to_le_bytes());
                return Ok(());
            }
            if rva == 0x3C {
                out.copy_from_slice(&(u32::MAX - 0x10).to_le_bytes());
                return Ok(());
            }
            if rva == u32::MAX - 0x10 {
                out.copy_from_slice(&PE_SIGNATURE.to_le_bytes());
                return Ok(());
            }
            Err(MemError::Unreadable { addr: rva as u64, len: out.len() })
        };
        assert_eq!(import_slot_rva(&reader, "USER32.dll", "GetAsyncKeyState"), Err(MemError::Overflow));

        let mut overflow_hint = synthetic_pe32();
        write_u32(&mut overflow_hint, 0x244, 0x7FFF_FFFF);
        // Not overflowing u32 yet; test entry = u32::MAX - 1 (bit 31 clear? No, bit 31 is set for >= 0x8000_0000).
        // Test iat overflow when matching function:
        let mut overflow_iat = synthetic_pe32();
        write_u32(&mut overflow_iat, 0x200 + 16, u32::MAX - 2);
        assert_eq!(
            import_slot_rva(&slice_reader(&overflow_iat), "USER32.dll", "GetAsyncKeyState"),
            Err(MemError::Overflow)
        );
    }
}
