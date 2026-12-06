use crate::error::{Result, UnlockError};
use object::read::macho::{FatArch, MachOFatFile32, MachOFatFile64};
use object::{Architecture, BinaryFormat, Endianness, File, Object, ObjectSection, SectionKind};
use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum ExecFormat {
    Pe,
    MachO,
    Elf,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum CpuArch {
    X86_64,
    Aarch64,
}

#[derive(Debug, Clone, Serialize)]
pub struct SectionInfo {
    pub name: String,
    pub va: u64,
    pub vsize: u64,
    /// Offset relative to the slice start (add `slice_offset` for whole-file offset).
    pub file_offset: u64,
    pub file_size: u64,
    pub executable: bool,
    pub readonly: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct BinarySlice {
    pub format: ExecFormat,
    pub arch: CpuArch,
    pub little_endian: bool,
    /// Byte offset inside the outer file (0 for thin binaries, >0 for Mach-O universal fat slices).
    pub slice_offset: u64,
    pub slice_size: u64,
    pub sections: Vec<SectionInfo>,
    pub has_code_signature: bool,
}

impl BinarySlice {
    /// Convert virtual address to absolute file offset inside the outer binary file.
    pub fn va_to_file_offset(&self, va: u64) -> Option<u64> {
        for sec in &self.sections {
            if sec.file_size == 0 {
                continue;
            }
            if va >= sec.va && va < sec.va.saturating_add(sec.file_size) {
                let delta = va - sec.va;
                return Some(self.slice_offset + sec.file_offset + delta);
            }
        }
        None
    }

    /// Convert virtual address to slice-relative file offset.
    pub fn va_to_slice_offset(&self, va: u64) -> Option<usize> {
        let abs = self.va_to_file_offset(va)?;
        usize::try_from(abs.checked_sub(self.slice_offset)?).ok()
    }

    /// Convert slice-relative file offset to virtual address.
    pub fn slice_offset_to_va(&self, off: u64) -> Option<u64> {
        for sec in &self.sections {
            if sec.file_size == 0 {
                continue;
            }
            if off >= sec.file_offset && off < sec.file_offset.saturating_add(sec.file_size) {
                return Some(sec.va + (off - sec.file_offset));
            }
        }
        None
    }

    /// Find primary executable text section VA.
    pub fn text_section(&self) -> Option<&SectionInfo> {
        self.sections
            .iter()
            .find(|s| s.name == ".text" || s.name == "__text")
            .or_else(|| self.sections.iter().find(|s| s.executable))
    }

    /// Find explicit Go pclntab section if named (`.gopclntab` on ELF/PE or `__gopclntab` on Mach-O).
    pub fn gopclntab_section(&self) -> Option<&SectionInfo> {
        self.sections
            .iter()
            .find(|s| s.name == ".gopclntab" || s.name == "__gopclntab")
    }

    /// Return raw bytes belonging to this slice.
    pub fn bytes<'a>(&self, whole_file: &'a [u8]) -> Result<&'a [u8]> {
        let start = usize::try_from(self.slice_offset)
            .map_err(|_| UnlockError::BinaryFormat("slice offset overflow".into()))?;
        let size = usize::try_from(self.slice_size)
            .map_err(|_| UnlockError::BinaryFormat("slice size overflow".into()))?;
        whole_file
            .get(start..start.saturating_add(size))
            .ok_or_else(|| UnlockError::BinaryFormat("slice out of bounds".into()))
    }

    /// Read exact bytes at a virtual address if mapped in file.
    pub fn read_va<'a>(&self, whole_file: &'a [u8], va: u64, len: usize) -> Option<&'a [u8]> {
        let off = usize::try_from(self.va_to_file_offset(va)?).ok()?;
        let slice_end = usize::try_from(self.slice_offset.checked_add(self.slice_size)?).ok()?;
        if off.checked_add(len)? > slice_end {
            return None;
        }
        whole_file.get(off..off + len)
    }

    pub fn is_readonly_va(&self, va: u64) -> bool {
        self.sections
            .iter()
            .any(|s| s.readonly && va >= s.va && va < s.va.saturating_add(s.file_size))
    }
}

/// Parse a thin PE/Mach-O/ELF executable or a multi-arch Mach-O universal fat binary.
pub fn parse_executable(data: &[u8]) -> Result<Vec<BinarySlice>> {
    if data.len() < 4 {
        return Err(UnlockError::BinaryFormat("file too small".into()));
    }
    let magic = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
    match magic {
        0xCAFE_BABE | 0xBEBA_FECA => {
            let fat = MachOFatFile32::parse(data)
                .map_err(|e| UnlockError::BinaryFormat(format!("invalid fat32 Mach-O: {e}")))?;
            let mut out = Vec::new();
            for arch in fat.arches() {
                let off = u64::from(arch.offset());
                let size = u64::from(arch.size());
                let slice_data = arch
                    .data(data)
                    .map_err(|e| UnlockError::BinaryFormat(format!("fat32 slice: {e}")))?;
                if let Ok(slice) = parse_thin(slice_data, off, size) {
                    out.push(slice);
                }
            }
            if out.is_empty() {
                return Err(UnlockError::BinaryFormat(
                    "no supported x86_64/arm64 slices inside fat Mach-O".into(),
                ));
            }
            Ok(out)
        }
        0xCAFE_BABF | 0xBFBA_FECA => {
            let fat = MachOFatFile64::parse(data)
                .map_err(|e| UnlockError::BinaryFormat(format!("invalid fat64 Mach-O: {e}")))?;
            let mut out = Vec::new();
            for arch in fat.arches() {
                let off = arch.offset();
                let size = arch.size();
                let slice_data = arch
                    .data(data)
                    .map_err(|e| UnlockError::BinaryFormat(format!("fat64 slice: {e}")))?;
                if let Ok(slice) = parse_thin(slice_data, off, size) {
                    out.push(slice);
                }
            }
            if out.is_empty() {
                return Err(UnlockError::BinaryFormat(
                    "no supported x86_64/arm64 slices inside fat64 Mach-O".into(),
                ));
            }
            Ok(out)
        }
        _ => Ok(vec![parse_thin(data, 0, data.len() as u64)?]),
    }
}

fn parse_thin(slice_data: &[u8], slice_offset: u64, slice_size: u64) -> Result<BinarySlice> {
    let file = File::parse(slice_data)
        .map_err(|e| UnlockError::BinaryFormat(format!("object parse error: {e}")))?;

    let format = match file.format() {
        BinaryFormat::Pe => ExecFormat::Pe,
        BinaryFormat::MachO => ExecFormat::MachO,
        BinaryFormat::Elf => ExecFormat::Elf,
        other => {
            return Err(UnlockError::BinaryFormat(format!(
                "unsupported format: {other:?}"
            )))
        }
    };

    let arch = match file.architecture() {
        Architecture::X86_64 => CpuArch::X86_64,
        Architecture::Aarch64 => CpuArch::Aarch64,
        other => {
            return Err(UnlockError::BinaryFormat(format!(
                "unsupported architecture: {other:?}"
            )))
        }
    };

    let little_endian = file.endianness() == Endianness::Little;
    let mut sections = Vec::new();
    for sec in file.sections() {
        let name = sec.name().unwrap_or("").to_string();
        let (file_offset, file_size) = sec.file_range().unwrap_or((0, 0));
        let kind = sec.kind();
        let executable = kind == SectionKind::Text || name == ".text" || name == "__text";
        let readonly = matches!(
            kind,
            SectionKind::ReadOnlyData
                | SectionKind::ReadOnlyString
                | SectionKind::ReadOnlyDataWithRel
        ) || matches!(name.as_str(), ".rdata" | ".rodata" | "__rodata" | "__const");
        sections.push(SectionInfo {
            name,
            va: sec.address(),
            vsize: sec.size(),
            file_offset,
            file_size,
            executable,
            readonly,
        });
    }

    let has_code_signature = match format {
        ExecFormat::Pe => detect_pe_authenticode(slice_data),
        ExecFormat::MachO => detect_macho_codesig(slice_data),
        ExecFormat::Elf => false,
    };

    Ok(BinarySlice {
        format,
        arch,
        little_endian,
        slice_offset,
        slice_size,
        sections,
        has_code_signature,
    })
}

fn detect_pe_authenticode(data: &[u8]) -> bool {
    if data.len() < 0x40 || &data[0..2] != b"MZ" {
        return false;
    }
    let e_lfanew = u32::from_le_bytes([data[0x3c], data[0x3d], data[0x3e], data[0x3f]]) as usize;
    if e_lfanew + 24 + 2 > data.len() || &data[e_lfanew..e_lfanew + 4] != b"PE\0\0" {
        return false;
    }
    let opt = e_lfanew + 24;
    let opt_magic = u16::from_le_bytes([data[opt], data[opt + 1]]);
    // Security directory (entry index 4) offset from optional header start:
    // PE32 (0x10b): 96 + 4*8 = 128; PE32+ (0x20b): 112 + 4*8 = 144.
    let sec_dir_off = match opt_magic {
        0x10b => opt + 128,
        0x20b => opt + 144,
        _ => return false,
    };
    if sec_dir_off + 8 > data.len() {
        return false;
    }
    let cert_off = u32::from_le_bytes([
        data[sec_dir_off],
        data[sec_dir_off + 1],
        data[sec_dir_off + 2],
        data[sec_dir_off + 3],
    ]);
    let cert_sz = u32::from_le_bytes([
        data[sec_dir_off + 4],
        data[sec_dir_off + 5],
        data[sec_dir_off + 6],
        data[sec_dir_off + 7],
    ]);
    cert_off > 0 && cert_sz > 0 && (cert_off as usize).saturating_add(cert_sz as usize) <= data.len()
}

fn detect_macho_codesig(data: &[u8]) -> bool {
    if data.len() < 32 {
        return false;
    }
    let magic = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
    if magic != 0xFEED_FACF {
        return false;
    }
    let ncmds = u32::from_le_bytes([data[16], data[17], data[18], data[19]]) as usize;
    let mut off = 32usize;
    for _ in 0..ncmds {
        if off + 8 > data.len() {
            break;
        }
        let cmd = u32::from_le_bytes([data[off], data[off + 1], data[off + 2], data[off + 3]]);
        let cmdsize =
            u32::from_le_bytes([data[off + 4], data[off + 5], data[off + 6], data[off + 7]])
                as usize;
        if cmd == 0x1D {
            // LC_CODE_SIGNATURE
            return true;
        }
        if cmdsize < 8 {
            break;
        }
        off = off.saturating_add(cmdsize);
    }
    false
}
