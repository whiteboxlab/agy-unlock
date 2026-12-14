use crate::error::{Result, UnlockError};
use crate::gopclntab::{GoFunc, GoSymTable};

pub const ARM64_NOP: u32 = 0xD503_201F;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Arm64ConstKind {
    MovzSingle {
        is_64: bool,
        rd: u8,
        shift_hw: u8,
    },
    MovzMovkPair {
        is_64: bool,
        rd: u8,
        first_is_low: bool,
        second_offset: u64,
    },
    CmpImm12 {
        is_64: bool,
        rn: u8,
        shift12: bool,
    },
}

#[derive(Debug, Clone)]
pub struct Arm64ConstHit {
    pub file_offset: u64,
    pub va: u64,
    pub word_index: usize,
    pub value: u64,
    pub kind: Arm64ConstKind,
    pub orig_words: Vec<u32>,
    pub text: String,
}

#[derive(Debug, Clone)]
pub struct Arm64BranchHit {
    pub file_offset: u64,
    pub va: u64,
    pub word_index: usize,
    pub orig_word: u32,
    pub target_va: u64,
    pub kind: Arm64BranchKind,
    pub text: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Arm64BranchKind {
    Cbnz,
    Cbz,
    Tbnz,
    Tbz,
    Bne,
    Beq,
    Ble,
}

#[derive(Debug, Clone)]
pub struct Arm64CallEvent {
    pub word_index: usize,
    pub va: u64,
    pub is_indirect: bool,
    pub target_name: Option<String>,
}

#[derive(Debug, Clone)]
pub struct DecodedFuncArm64 {
    pub constants: Vec<Arm64ConstHit>,
    pub branches: Vec<Arm64BranchHit>,
    pub calls: Vec<Arm64CallEvent>,
}

#[derive(Debug, Clone)]
pub struct Arm64EncodedHunk {
    pub file_offset: u64,
    pub va: u64,
    pub orig_bytes: Vec<u8>,
    pub new_bytes: Vec<u8>,
    pub patched_text: String,
}

/// Analyze a Go ARM64 function's fixed-width 32-bit instruction stream.
pub fn analyze_function(code: &[u8], func: &GoFunc, syms: &GoSymTable) -> DecodedFuncArm64 {
    let count = code.len() / 4;
    let words: Vec<u32> = (0..count)
        .map(|i| u32::from_le_bytes(code[i * 4..i * 4 + 4].try_into().unwrap()))
        .collect();

    let mut constants = Vec::new();
    let mut branches = Vec::new();
    let mut calls = Vec::new();
    let mut skip_const_next = false;

    for i in 0..words.len() {
        let w = words[i];
        let va = func.va + (i as u64) * 4;
        let foff = func.file_offset + (i as u64) * 4;

        // Direct BL (100101 imm26)
        if let Some(target_va) = decode_bl(w, va) {
            calls.push(Arm64CallEvent {
                word_index: i,
                va,
                is_indirect: false,
                target_name: syms.lookup_exact(target_va).map(|f| f.name.clone()),
            });
        } else if decode_blr(w).is_some() {
            calls.push(Arm64CallEvent {
                word_index: i,
                va,
                is_indirect: true,
                target_name: None,
            });
        }

        // Conditional branches used after Go boolean returns (CBNZ/CBZ/TBNZ/B.NE)
        if let Some((kind, target_va, text)) = decode_cond_branch(w, va) {
            branches.push(Arm64BranchHit {
                file_offset: foff,
                va,
                word_index: i,
                orig_word: w,
                target_va,
                kind,
                text,
            });
        }

        if skip_const_next {
            skip_const_next = false;
            continue;
        }

        if let Some((is_64, hw, imm16, rd)) = decode_movz(w) {
            if i + 1 < words.len() {
                if let Some((is_64_2, hw2, imm16_2, rd2)) = decode_movk(words[i + 1]) {
                    if rd2 == rd
                        && is_64_2 == is_64
                        && ((hw == 0 && hw2 == 1) || (hw == 1 && hw2 == 0))
                    {
                        let (lo, hi, first_is_low) = if hw == 0 {
                            (u64::from(imm16), u64::from(imm16_2), true)
                        } else {
                            (u64::from(imm16_2), u64::from(imm16), false)
                        };
                        let val = lo | (hi << 16);
                        let reg = reg_name(is_64, rd);
                        constants.push(Arm64ConstHit {
                            file_offset: foff,
                            va,
                            word_index: i,
                            value: val,
                            kind: Arm64ConstKind::MovzMovkPair {
                                is_64,
                                rd,
                                first_is_low,
                                second_offset: foff + 4,
                            },
                            orig_words: vec![w, words[i + 1]],
                            text: format!("movz+movk {reg}, #{val:#x}"),
                        });
                        skip_const_next = true;
                        continue;
                    }
                }
            }
            let val = u64::from(imm16) << (hw * 16);
            let reg = reg_name(is_64, rd);
            constants.push(Arm64ConstHit {
                file_offset: foff,
                va,
                word_index: i,
                value: val,
                kind: Arm64ConstKind::MovzSingle {
                    is_64,
                    rd,
                    shift_hw: hw,
                },
                orig_words: vec![w],
                text: format!("movz {reg}, #{imm16:#x}, lsl #{}", hw * 16),
            });
            continue;
        }

        if let Some((is_64, sh, imm12, rn)) = decode_cmp_imm(w) {
            let val = if sh {
                u64::from(imm12) << 12
            } else {
                u64::from(imm12)
            };
            let reg = reg_name(is_64, rn);
            constants.push(Arm64ConstHit {
                file_offset: foff,
                va,
                word_index: i,
                value: val,
                kind: Arm64ConstKind::CmpImm12 {
                    is_64,
                    rn,
                    shift12: sh,
                },
                orig_words: vec![w],
                text: format!("cmp {reg}, #{val:#x}"),
            });
        }
    }

    DecodedFuncArm64 {
        constants,
        branches,
        calls,
    }
}

pub fn encode_patched_constant(hit: &Arm64ConstHit, new_value: u64) -> Result<Vec<Arm64EncodedHunk>> {
    match hit.kind {
        Arm64ConstKind::MovzMovkPair {
            is_64,
            rd,
            first_is_low,
            second_offset,
        } => {
            let v = u32::try_from(new_value).map_err(|_| {
                UnlockError::Instruction(format!(
                    "ARM64 movz+movk pair supports u32 values, got {new_value}"
                ))
            })?;
            let lo = (v & 0xFFFF) as u16;
            let hi = ((v >> 16) & 0xFFFF) as u16;
            let (w0, w1) = if first_is_low {
                (encode_movz(is_64, 0, lo, rd), encode_movk(is_64, 1, hi, rd))
            } else {
                (encode_movz(is_64, 1, hi, rd), encode_movk(is_64, 0, lo, rd))
            };
            let dec0 = decode_movz(w0)
                .ok_or_else(|| UnlockError::Instruction("round-trip movz failed".into()))?;
            let dec1 = decode_movk(w1)
                .ok_or_else(|| UnlockError::Instruction("round-trip movk failed".into()))?;
            let reconstructed =
                (u64::from(dec0.2) << (dec0.1 * 16)) | (u64::from(dec1.2) << (dec1.1 * 16));
            if reconstructed != new_value {
                return Err(UnlockError::Instruction(format!(
                    "ARM64 round-trip mismatch: expected {new_value}, got {reconstructed}"
                )));
            }
            let reg = reg_name(is_64, rd);
            let mut hunks = Vec::new();
            hunks.push(Arm64EncodedHunk {
                file_offset: hit.file_offset,
                va: hit.va,
                orig_bytes: hit.orig_words[0].to_le_bytes().to_vec(),
                new_bytes: w0.to_le_bytes().to_vec(),
                patched_text: format!("movz {reg}, #{:#x}, lsl #{}", dec0.2, dec0.1 * 16),
            });
            hunks.push(Arm64EncodedHunk {
                file_offset: second_offset,
                va: hit.va + 4,
                orig_bytes: hit.orig_words[1].to_le_bytes().to_vec(),
                new_bytes: w1.to_le_bytes().to_vec(),
                patched_text: format!("movk {reg}, #{:#x}, lsl #{}", dec1.2, dec1.1 * 16),
            });
            Ok(hunks)
        }
        Arm64ConstKind::MovzSingle { is_64, rd, .. } => {
            let max_hw = if is_64 { 4 } else { 2 };
            for hw in 0..max_hw {
                let shift = hw * 16;
                let mask = 0xFFFFu64 << shift;
                if (new_value & !mask) == 0 {
                    let imm16 = ((new_value >> shift) & 0xFFFF) as u16;
                    let w = encode_movz(is_64, hw, imm16, rd);
                    let dec = decode_movz(w)
                        .ok_or_else(|| UnlockError::Instruction("round-trip movz failed".into()))?;
                    if (u64::from(dec.2) << (dec.1 * 16)) != new_value {
                        return Err(UnlockError::Instruction("ARM64 movz round-trip mismatch".into()));
                    }
                    let reg = reg_name(is_64, rd);
                    return Ok(vec![Arm64EncodedHunk {
                        file_offset: hit.file_offset,
                        va: hit.va,
                        orig_bytes: hit.orig_words[0].to_le_bytes().to_vec(),
                        new_bytes: w.to_le_bytes().to_vec(),
                        patched_text: format!("movz {reg}, #{imm16:#x}, lsl #{}", hw * 16),
                    }]);
                }
            }
            Err(UnlockError::Instruction(format!(
                "value {new_value} ({new_value:#x}) does not fit in a single ARM64 MOVZ instruction; pick a multiple of 65536 (e.g. {})",
                round_to_64k(new_value)
            )))
        }
        Arm64ConstKind::CmpImm12 { is_64, rn, .. } => {
            let (sh, imm12) = if new_value <= 0xFFF {
                (false, new_value as u16)
            } else if (new_value & 0xFFF) == 0 && (new_value >> 12) <= 0xFFF {
                (true, (new_value >> 12) as u16)
            } else {
                return Err(UnlockError::Instruction(format!(
                    "value {new_value} does not fit in ARM64 CMP imm12{{, LSL #12}}; pick a multiple of 4096 up to 16,773,120"
                )));
            };
            let w = encode_cmp_imm(is_64, sh, imm12, rn);
            let reg = reg_name(is_64, rn);
            Ok(vec![Arm64EncodedHunk {
                file_offset: hit.file_offset,
                va: hit.va,
                orig_bytes: hit.orig_words[0].to_le_bytes().to_vec(),
                new_bytes: w.to_le_bytes().to_vec(),
                patched_text: format!("cmp {reg}, #{new_value:#x}"),
            }])
        }
    }
}

pub fn encode_nop_branch(hit: &Arm64BranchHit) -> Arm64EncodedHunk {
    Arm64EncodedHunk {
        file_offset: hit.file_offset,
        va: hit.va,
        orig_bytes: hit.orig_word.to_le_bytes().to_vec(),
        new_bytes: ARM64_NOP.to_le_bytes().to_vec(),
        patched_text: "nop".to_string(),
    }
}

/// Convert a conditional ARM64 branch (e.g. `b.le target`) into an unconditional `b target`
/// pointing to the exact same VA, verified via round-trip decoding.
pub fn encode_cond_to_b(hit: &Arm64BranchHit) -> Result<Arm64EncodedHunk> {
    let delta_bytes = hit.target_va.wrapping_sub(hit.va) as i64;
    if delta_bytes % 4 != 0 {
        return Err(UnlockError::Instruction(format!(
            "unaligned ARM64 branch target {:#x} from {:#x}",
            hit.target_va, hit.va
        )));
    }
    let delta_words = delta_bytes / 4;
    if !(-(1 << 25)..(1 << 25)).contains(&delta_words) {
        return Err(UnlockError::Instruction(format!(
            "ARM64 branch delta {delta_words} words out of B imm26 range"
        )));
    }
    let w = encode_b(delta_words as i32);
    let decoded_target = decode_b(w, hit.va)
        .ok_or_else(|| UnlockError::Instruction("round-trip ARM64 B decode failed".into()))?;
    if decoded_target != hit.target_va {
        return Err(UnlockError::Instruction(format!(
            "round-trip ARM64 B mismatch: expected {:#x}, got {:#x}",
            hit.target_va, decoded_target
        )));
    }
    Ok(Arm64EncodedHunk {
        file_offset: hit.file_offset,
        va: hit.va,
        orig_bytes: hit.orig_word.to_le_bytes().to_vec(),
        new_bytes: w.to_le_bytes().to_vec(),
        patched_text: format!("b {:#x}", hit.target_va),
    })
}

pub fn format_annotated_disasm(
    whole_file: &[u8],
    syms: &GoSymTable,
    func: &GoFunc,
    max_insns: usize,
) -> Vec<String> {
    let start = func.file_offset as usize;
    let end = start.saturating_add(func.size as usize).min(whole_file.len());
    let code = match whole_file.get(start..end) {
        Some(c) => c,
        None => return vec!["<out of bounds>".into()],
    };
    let count = (code.len() / 4).min(max_insns);
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let w = u32::from_le_bytes(code[i * 4..i * 4 + 4].try_into().unwrap());
        let va = func.va + (i as u64) * 4;
        let foff = func.file_offset + (i as u64) * 4;
        let text = if w == ARM64_NOP {
            "nop".to_string()
        } else if let Some(t) = decode_bl(w, va) {
            let sym = syms
                .lookup_exact(t)
                .map(|f| format!("  ; -> {}", f.name.rsplit('/').next().unwrap_or(&f.name)))
                .unwrap_or_default();
            format!("bl {t:#x}{sym}")
        } else if let Some(rn) = decode_blr(w) {
            format!("blr x{rn}")
        } else if let Some((is_64, hw, imm16, rd)) = decode_movz(w) {
            let v = u64::from(imm16) << (hw * 16);
            format!("movz {}, #{imm16:#x}, lsl #{}  ; imm={v}", reg_name(is_64, rd), hw * 16)
        } else if let Some((is_64, hw, imm16, rd)) = decode_movk(w) {
            format!("movk {}, #{imm16:#x}, lsl #{}", reg_name(is_64, rd), hw * 16)
        } else if let Some((is_64, sh, imm12, rn)) = decode_cmp_imm(w) {
            let v = if sh { u64::from(imm12) << 12 } else { u64::from(imm12) };
            format!("cmp {}, #{v:#x}  ; imm={v}", reg_name(is_64, rn))
        } else if let Some((_, _, desc)) = decode_cond_branch(w, va) {
            desc
        } else {
            format!(".word {w:#010x}")
        };
        out.push(format!("  {va:#012x} (+{:#05x} @ {foff:#x})  {text}", i * 4));
    }
    out
}

fn reg_name(is_64: bool, r: u8) -> String {
    if is_64 {
        format!("x{r}")
    } else {
        format!("w{r}")
    }
}

fn round_to_64k(v: u64) -> u64 {
    ((v + 32768) / 65536).max(1) * 65536
}

fn sign_extend(val: u32, bits: u32) -> i64 {
    let shift = 64 - bits;
    ((u64::from(val) << shift) as i64) >> shift
}

pub fn decode_bl(w: u32, va: u64) -> Option<u64> {
    if (w & 0xFC00_0000) != 0x9400_0000 {
        return None;
    }
    let off = sign_extend(w & 0x03FF_FFFF, 26) * 4;
    Some(va.wrapping_add(off as u64))
}

pub fn decode_blr(w: u32) -> Option<u8> {
    if (w & 0xFFFF_FC1F) != 0xD63F_0000 {
        return None;
    }
    Some(((w >> 5) & 0x1F) as u8)
}

pub fn decode_cond_branch(w: u32, va: u64) -> Option<(Arm64BranchKind, u64, String)> {
    // CBNZ / CBZ: sf[31] 011010 op[24] imm19[23:5] Rt[4:0]
    if (w & 0x7E00_0000) == 0x3400_0000 {
        let is_64 = (w >> 31) != 0;
        let is_nz = ((w >> 24) & 1) != 0;
        let imm19 = (w >> 5) & 0x7FFFF;
        let rt = (w & 0x1F) as u8;
        let target = va.wrapping_add((sign_extend(imm19, 19) * 4) as u64);
        let kind = if is_nz {
            Arm64BranchKind::Cbnz
        } else {
            Arm64BranchKind::Cbz
        };
        let mn = if is_nz { "cbnz" } else { "cbz" };
        return Some((kind, target, format!("{mn} {}, {target:#x}", reg_name(is_64, rt))));
    }
    // TBNZ / TBZ: b5[31] 011011 op[24] b40[23:19] imm14[18:5] Rt[4:0]
    if (w & 0x7E00_0000) == 0x3600_0000 {
        let is_nz = ((w >> 24) & 1) != 0;
        let imm14 = (w >> 5) & 0x3FFF;
        let rt = (w & 0x1F) as u8;
        let bit = (((w >> 31) & 1) << 5) | ((w >> 19) & 0x1F);
        let target = va.wrapping_add((sign_extend(imm14, 14) * 4) as u64);
        let (kind, mn) = if is_nz {
            (Arm64BranchKind::Tbnz, "tbnz")
        } else {
            (Arm64BranchKind::Tbz, "tbz")
        };
        return Some((kind, target, format!("{mn} x{rt}, #{bit}, {target:#x}")));
    }
    // B.EQ: 0101010 0 imm19[23:5] 0 0000
    if (w & 0xFF00_001F) == 0x5400_0000 {
        let imm19 = (w >> 5) & 0x7FFFF;
        let target = va.wrapping_add((sign_extend(imm19, 19) * 4) as u64);
        return Some((Arm64BranchKind::Beq, target, format!("b.eq {target:#x}")));
    }
    // B.NE: 0101010 0 imm19[23:5] 0 0001
    if (w & 0xFF00_001F) == 0x5400_0001 {
        let imm19 = (w >> 5) & 0x7FFFF;
        let target = va.wrapping_add((sign_extend(imm19, 19) * 4) as u64);
        return Some((Arm64BranchKind::Bne, target, format!("b.ne {target:#x}")));
    }
    // B.LE: 0101010 0 imm19[23:5] 0 1101
    if (w & 0xFF00_001F) == 0x5400_000D {
        let imm19 = (w >> 5) & 0x7FFFF;
        let target = va.wrapping_add((sign_extend(imm19, 19) * 4) as u64);
        return Some((Arm64BranchKind::Ble, target, format!("b.le {target:#x}")));
    }
    None
}

pub fn decode_b(w: u32, va: u64) -> Option<u64> {
    if (w & 0xFC00_0000) != 0x1400_0000 {
        return None;
    }
    let off = sign_extend(w & 0x03FF_FFFF, 26) * 4;
    Some(va.wrapping_add(off as u64))
}

pub fn decode_movz(w: u32) -> Option<(bool, u8, u16, u8)> {
    if (w & 0x7F80_0000) != 0x5280_0000 {
        return None;
    }
    let is_64 = (w >> 31) != 0;
    let hw = ((w >> 21) & 0x3) as u8;
    if !is_64 && hw >= 2 {
        return None;
    }
    let imm16 = ((w >> 5) & 0xFFFF) as u16;
    let rd = (w & 0x1F) as u8;
    Some((is_64, hw, imm16, rd))
}

pub fn decode_movk(w: u32) -> Option<(bool, u8, u16, u8)> {
    if (w & 0x7F80_0000) != 0x7280_0000 {
        return None;
    }
    let is_64 = (w >> 31) != 0;
    let hw = ((w >> 21) & 0x3) as u8;
    if !is_64 && hw >= 2 {
        return None;
    }
    let imm16 = ((w >> 5) & 0xFFFF) as u16;
    let rd = (w & 0x1F) as u8;
    Some((is_64, hw, imm16, rd))
}

pub fn decode_cmp_imm(w: u32) -> Option<(bool, bool, u16, u8)> {
    if (w & 0x7F80_001F) != 0x7100_001F {
        return None;
    }
    let is_64 = (w >> 31) != 0;
    let sh = ((w >> 22) & 0x1) != 0;
    let imm12 = ((w >> 10) & 0xFFF) as u16;
    let rn = ((w >> 5) & 0x1F) as u8;
    Some((is_64, sh, imm12, rn))
}

pub fn encode_movz(is_64: bool, hw: u8, imm16: u16, rd: u8) -> u32 {
    ((is_64 as u32) << 31)
        | 0x5280_0000
        | (u32::from(hw & 0x3) << 21)
        | (u32::from(imm16) << 5)
        | u32::from(rd & 0x1F)
}

pub fn encode_movk(is_64: bool, hw: u8, imm16: u16, rd: u8) -> u32 {
    ((is_64 as u32) << 31)
        | 0x7280_0000
        | (u32::from(hw & 0x3) << 21)
        | (u32::from(imm16) << 5)
        | u32::from(rd & 0x1F)
}

pub fn encode_cmp_imm(is_64: bool, sh: bool, imm12: u16, rn: u8) -> u32 {
    ((is_64 as u32) << 31)
        | 0x7100_001F
        | ((sh as u32) << 22)
        | (u32::from(imm12 & 0xFFF) << 10)
        | u32::from(rn & 0x1F)
}

pub fn encode_cbnz(is_64: bool, imm19_words: i32, rt: u8) -> u32 {
    ((is_64 as u32) << 31)
        | 0x3500_0000
        | (((imm19_words as u32) & 0x7FFFF) << 5)
        | u32::from(rt & 0x1F)
}

pub fn encode_cbz(is_64: bool, imm19_words: i32, rt: u8) -> u32 {
    ((is_64 as u32) << 31)
        | 0x3400_0000
        | (((imm19_words as u32) & 0x7FFFF) << 5)
        | u32::from(rt & 0x1F)
}

pub fn encode_bl(imm26_words: i32) -> u32 {
    0x9400_0000 | ((imm26_words as u32) & 0x03FF_FFFF)
}

pub fn encode_b(imm26_words: i32) -> u32 {
    0x1400_0000 | ((imm26_words as u32) & 0x03FF_FFFF)
}

pub fn encode_ble(imm19_words: i32) -> u32 {
    0x5400_000D | (((imm19_words as u32) & 0x7FFFF) << 5)
}
