use crate::binary::BinarySlice;
use crate::error::{Result, UnlockError};
use serde::Serialize;

const MAGIC_GO118: u32 = 0xFFFF_FFF0;
const MAGIC_GO120: u32 = 0xFFFF_FFF1;
const MAGIC_GO116: u32 = 0xFFFF_FFFA;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum PclntabVersion {
    Go116,
    Go118,
    Go120Plus,
}

#[derive(Debug, Clone, Serialize)]
pub struct GoFunc {
    pub name: String,
    pub va: u64,
    pub size: u64,
    pub file_offset: u64,
}

#[derive(Debug, Clone)]
pub struct GoSymTable {
    pub version: PclntabVersion,
    pub table_offset: u64,
    pub text_start: u64,
    pub nfunc: usize,
    pub funcs: Vec<GoFunc>,
}

impl GoSymTable {
    /// Parse the Go `gopclntab` symbol table from a `BinarySlice`.
    pub fn parse(slice: &BinarySlice, whole_file: &[u8]) -> Result<Self> {
        let data = slice.bytes(whole_file)?;
        if !slice.little_endian {
            return Err(UnlockError::Pclntab(
                "big-endian Go binaries are not supported".into(),
            ));
        }

        // Fast path: dedicated .gopclntab / __gopclntab section (ELF / Mach-O).
        if let Some(sec) = slice.gopclntab_section() {
            let start = sec.file_offset as usize;
            let end = start.saturating_add(sec.file_size as usize).min(data.len());
            if start + 64 <= end {
                if let Some(hdr) = parse_header_at(data, start, end - start) {
                    return build_table(slice, data, hdr);
                }
            }
        }

        // General path: scan read-only / data sections for the largest valid pcHeader.
        let mut best: Option<PcHeader> = None;
        for sec in &slice.sections {
            if sec.executable || sec.file_size < 72 {
                continue;
            }
            let start = sec.file_offset as usize;
            let end = start.saturating_add(sec.file_size as usize).min(data.len());
            if start >= end {
                continue;
            }
            scan_range_for_header(data, start, end, &mut best);
        }

        // Fallback: full slice scan (useful for synthetic fixtures or packed section flags).
        if best.is_none() {
            scan_range_for_header(data, 0, data.len(), &mut best);
        }

        let hdr = best.ok_or_else(|| {
            UnlockError::Pclntab("no valid Go 1.16/1.18/1.20+ pcHeader magic found".into())
        })?;
        build_table(slice, data, hdr)
    }

    /// Resolve a virtual address (e.g., CALL/BL target) to its exact Go function name.
    pub fn lookup_exact(&self, va: u64) -> Option<&GoFunc> {
        let idx = self.funcs.binary_search_by_key(&va, |f| f.va).ok()?;
        self.funcs.get(idx)
    }

    /// Find all functions whose name ends with `suffix` (exact package-independent match).
    pub fn find_by_suffix(&self, suffix: &str) -> Vec<&GoFunc> {
        self.funcs
            .iter()
            .filter(|f| f.name.ends_with(suffix))
            .collect()
    }

    /// Find all functions matching a case-insensitive substring filter.
    pub fn search_contains_ci(&self, needle: &str) -> Vec<&GoFunc> {
        let lower = needle.to_ascii_lowercase();
        self.funcs
            .iter()
            .filter(|f| f.name.to_ascii_lowercase().contains(&lower))
            .collect()
    }

    /// Best-effort Go version string probe from `runtime/debug` buildinfo header (`\xff Go buildinf:`).
    pub fn detect_go_version(slice: &BinarySlice, whole_file: &[u8]) -> Option<String> {
        let data = slice.bytes(whole_file).ok()?;
        let marker = b"\xff Go buildinf:";
        let pos = find_bytes(data, marker)?;
        if pos + 32 > data.len() {
            return None;
        }
        let flags = data[pos + 15];
        if (flags & 0x2) != 0 {
            // Go 1.18+ inline varint-prefixed version string at pos + 32.
            let (len, consumed) = read_uvarint(&data[pos + 32..])?;
            let start = pos + 32 + consumed;
            let end = start.checked_add(len as usize)?;
            let s = std::str::from_utf8(data.get(start..end)?).ok()?;
            return Some(s.to_string());
        }
        None
    }
}

#[derive(Debug, Clone, Copy)]
struct PcHeader {
    version: PclntabVersion,
    base: usize,
    ptr_size: usize,
    nfunc: usize,
    text_start: u64,
    funcname_off: usize,
    pcln_off: usize,
}

fn scan_range_for_header(data: &[u8], start: usize, end: usize, best: &mut Option<PcHeader>) {
    let mut i = start;
    let limit = end.saturating_sub(64);
    while i <= limit {
        // Fast scan on 0xFF bytes: Go 1.16/1.18/1.20+ magics in LE end with ff ff ff 00 00.
        if data[i + 1] == 0xFF
            && data[i + 2] == 0xFF
            && data[i + 3] == 0xFF
            && data[i + 4] == 0x00
            && data[i + 5] == 0x00
        {
            if let Some(hdr) = parse_header_at(data, i, data.len() - i) {
                let replace = match best {
                    None => true,
                    Some(prev) => hdr.nfunc > prev.nfunc,
                };
                if replace {
                    *best = Some(hdr);
                }
            }
        }
        i += 1;
    }
}

fn parse_header_at(data: &[u8], base: usize, avail: usize) -> Option<PcHeader> {
    if avail < 72 || base + 72 > data.len() {
        return None;
    }
    let magic = read_u32_le(data, base)?;
    let version = match magic {
        MAGIC_GO120 => PclntabVersion::Go120Plus,
        MAGIC_GO118 => PclntabVersion::Go118,
        MAGIC_GO116 => PclntabVersion::Go116,
        _ => return None,
    };
    if data[base + 4] != 0 || data[base + 5] != 0 {
        return None;
    }
    let min_lc = data[base + 6];
    let ptr_size = data[base + 7] as usize;
    if !matches!(min_lc, 1 | 2 | 4) || ptr_size != 8 {
        return None;
    }

    let (nfunc, text_start, funcname_off, pcln_off) = match version {
        PclntabVersion::Go118 | PclntabVersion::Go120Plus => {
            let nfunc = read_u64_le(data, base + 8)?;
            let _nfiles = read_u64_le(data, base + 16)?;
            let text_start = read_u64_le(data, base + 24)?;
            let funcname_off = read_u64_le(data, base + 32)?;
            let _cu_off = read_u64_le(data, base + 40)?;
            let _filetab_off = read_u64_le(data, base + 48)?;
            let _pctab_off = read_u64_le(data, base + 56)?;
            let pcln_off = read_u64_le(data, base + 64)?;
            (nfunc, text_start, funcname_off, pcln_off)
        }
        PclntabVersion::Go116 => {
            let nfunc = read_u64_le(data, base + 8)?;
            let _nfiles = read_u64_le(data, base + 16)?;
            let funcname_off = read_u64_le(data, base + 24)?;
            let _cu_off = read_u64_le(data, base + 32)?;
            let _filetab_off = read_u64_le(data, base + 40)?;
            let _pctab_off = read_u64_le(data, base + 48)?;
            let pcln_off = read_u64_le(data, base + 56)?;
            (nfunc, 0, funcname_off, pcln_off)
        }
    };

    if nfunc == 0 || nfunc > 3_000_000 {
        return None;
    }
    let nfunc_usize = usize::try_from(nfunc).ok()?;
    let funcname_off = usize::try_from(funcname_off).ok()?;
    let pcln_off = usize::try_from(pcln_off).ok()?;
    if funcname_off < 64 || pcln_off <= funcname_off || pcln_off >= avail {
        return None;
    }

    let entry_stride = match version {
        PclntabVersion::Go116 => 16,
        PclntabVersion::Go118 | PclntabVersion::Go120Plus => 8,
    };
    let ftab_bytes = nfunc_usize.checked_add(1)?.checked_mul(entry_stride)?;
    if pcln_off.checked_add(ftab_bytes)? > avail {
        return None;
    }

    // Validate first entry points to a printable ASCII/UTF-8 symbol name.
    let ftab_base = base + pcln_off;
    let first_foff = match version {
        PclntabVersion::Go116 => usize::try_from(read_u64_le(data, ftab_base + 8)?).ok()?,
        PclntabVersion::Go118 | PclntabVersion::Go120Plus => {
            read_u32_le(data, ftab_base + 4)? as usize
        }
    };
    let name_field_off = match version {
        PclntabVersion::Go116 => 8,
        PclntabVersion::Go118 | PclntabVersion::Go120Plus => 4,
    };
    let name_off = read_i32_le(data, ftab_base.checked_add(first_foff)?.checked_add(name_field_off)?)?;
    if name_off < 0 {
        return None;
    }
    let name_start = base.checked_add(funcname_off)?.checked_add(name_off as usize)?;
    let first_byte = *data.get(name_start)?;
    if !(0x21..=0x7E).contains(&first_byte) {
        return None;
    }

    Some(PcHeader {
        version,
        base,
        ptr_size,
        nfunc: nfunc_usize,
        text_start,
        funcname_off,
        pcln_off,
    })
}

fn resolve_text_start(slice: &BinarySlice, data: &[u8], hdr: PcHeader) -> u64 {
    if hdr.version == PclntabVersion::Go116 {
        return 0;
    }
    if hdr.text_start != 0 {
        return hdr.text_start;
    }

    let text_sec = match slice.text_section() {
        Some(s) => s,
        None => return 0,
    };

    // Recover runtime.moduledata.text by locating a pointer to pcHeader VA in data sections.
    if let Some(pcln_va) = slice.slice_offset_to_va(hdr.base as u64) {
        let needle = pcln_va.to_le_bytes();
        for sec in &slice.sections {
            if sec.executable || sec.file_size < 0x140 {
                continue;
            }
            let start = sec.file_offset as usize;
            let end = start.saturating_add(sec.file_size as usize).min(data.len());
            if start >= end {
                continue;
            }
            let chunk = &data[start..end];
            let mut pos = 0;
            while pos + 0x160 <= chunk.len() {
                if let Some(rel) = find_bytes(&chunk[pos..], &needle) {
                    let hit = pos + rel;
                    if hit % 8 == 0 && hit + 0x160 <= chunk.len() {
                        for k in 1..40 {
                            let v = read_u64_le(chunk, hit + k * 8).unwrap_or(0);
                            let v2 = read_u64_le(chunk, hit + (k + 1) * 8).unwrap_or(0);
                            let text_end_hi = text_sec.va.saturating_add(text_sec.vsize.max(text_sec.file_size)).saturating_add(0x10000);
                            if v >= text_sec.va
                                && v < text_sec.va.saturating_add(0x20000)
                                && v2 > v
                                && v2 <= text_end_hi
                                && (v2 - v) > 0x1000
                            {
                                return v;
                            }
                        }
                    }
                    pos = hit + 8;
                } else {
                    break;
                }
            }
        }
    }

    text_sec.va
}

fn build_table(slice: &BinarySlice, data: &[u8], hdr: PcHeader) -> Result<GoSymTable> {
    let _ = hdr.ptr_size;
    let text_start = resolve_text_start(slice, data, hdr);
    let ftab_base = hdr.base + hdr.pcln_off;
    let names_base = hdr.base + hdr.funcname_off;
    let mut funcs = Vec::with_capacity(hdr.nfunc);

    for i in 0..hdr.nfunc {
        let (va, next_va, func_off, name_field_off) = match hdr.version {
            PclntabVersion::Go118 | PclntabVersion::Go120Plus => {
                let eoff = read_u32_le(data, ftab_base + i * 8).unwrap_or(0) as u64;
                let foff = read_u32_le(data, ftab_base + i * 8 + 4).unwrap_or(0) as usize;
                let neoff = read_u32_le(data, ftab_base + (i + 1) * 8).unwrap_or(0) as u64;
                (text_start + eoff, text_start + neoff, foff, 4usize)
            }
            PclntabVersion::Go116 => {
                let entry = read_u64_le(data, ftab_base + i * 16).unwrap_or(0);
                let foff = read_u64_le(data, ftab_base + i * 16 + 8).unwrap_or(0) as usize;
                let nentry = read_u64_le(data, ftab_base + (i + 1) * 16).unwrap_or(entry);
                (entry, nentry, foff, 8usize)
            }
        };

        let Some(finfo) = ftab_base.checked_add(func_off) else {
            continue;
        };
        let Some(name_off_raw) = read_i32_le(data, finfo.saturating_add(name_field_off)) else {
            continue;
        };
        if name_off_raw < 0 {
            continue;
        }
        let Some(nstart) = names_base.checked_add(name_off_raw as usize) else {
            continue;
        };
        if nstart >= data.len() {
            continue;
        }
        let max_end = nstart.saturating_add(8192).min(data.len());
        let rel_nul = data[nstart..max_end].iter().position(|&b| b == 0);
        let nend = match rel_nul {
            Some(r) => nstart + r,
            None => continue,
        };
        let name = String::from_utf8_lossy(&data[nstart..nend]).into_owned();
        let size = next_va.saturating_sub(va);
        let file_offset = slice.va_to_file_offset(va).unwrap_or(0);
        funcs.push(GoFunc {
            name,
            va,
            size,
            file_offset,
        });
    }

    funcs.sort_unstable_by_key(|f| f.va);

    Ok(GoSymTable {
        version: hdr.version,
        table_offset: slice.slice_offset + hdr.base as u64,
        text_start,
        nfunc: hdr.nfunc,
        funcs,
    })
}

fn read_u32_le(data: &[u8], off: usize) -> Option<u32> {
    let b = data.get(off..off + 4)?;
    Some(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn read_i32_le(data: &[u8], off: usize) -> Option<i32> {
    let b = data.get(off..off + 4)?;
    Some(i32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

fn read_u64_le(data: &[u8], off: usize) -> Option<u64> {
    let b = data.get(off..off + 8)?;
    Some(u64::from_le_bytes([
        b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
    ]))
}

fn read_uvarint(buf: &[u8]) -> Option<(u64, usize)> {
    let mut x = 0u64;
    let mut s = 0u32;
    for (i, &b) in buf.iter().take(10).enumerate() {
        if b < 0x80 {
            return Some((x | (u64::from(b) << s), i + 1));
        }
        x |= u64::from(b & 0x7f) << s;
        s += 7;
    }
    None
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || needle.len() > haystack.len() {
        return None;
    }
    let first = needle[0];
    let mut i = 0;
    let end = haystack.len() - needle.len();
    while i <= end {
        if haystack[i] == first && &haystack[i..i + needle.len()] == needle {
            return Some(i);
        }
        i += 1;
    }
    None
}
