use crate::binary::BinarySlice;
use crate::error::{Result, UnlockError};
use crate::gopclntab::{GoFunc, GoSymTable};
use iced_x86::{
    Decoder, DecoderOptions, FlowControl, Formatter, Instruction, IntelFormatter, Mnemonic, OpKind,
    Register,
};

#[derive(Debug, Clone)]
pub struct ImmediateHit {
    /// Absolute file offset of the instruction start.
    pub instr_file_offset: u64,
    pub instr_va: u64,
    pub instr_len: usize,
    /// Instruction index inside the decoded function stream.
    pub instr_index: usize,
    /// Exact absolute file offset of the immediate operand bytes inside the instruction.
    pub imm_file_offset: u64,
    /// Width of the immediate operand in bytes (4 or 8).
    pub imm_size: usize,
    pub value: u64,
    pub signed_value: i64,
    pub mnemonic: Mnemonic,
    pub text: String,
    pub orig_instr_bytes: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct BranchHit {
    pub instr_file_offset: u64,
    pub instr_va: u64,
    pub instr_len: usize,
    pub instr_index: usize,
    pub mnemonic: Mnemonic,
    pub target_va: u64,
    pub text: String,
    pub orig_instr_bytes: Vec<u8>,
}

#[derive(Debug, Clone)]
pub struct CallEvent {
    pub instr_index: usize,
    pub instr_va: u64,
    pub is_indirect: bool,
    pub target_name: Option<String>,
}

#[derive(Debug, Clone)]
pub struct DecodedFuncX86 {
    pub immediates: Vec<ImmediateHit>,
    pub branches: Vec<BranchHit>,
    pub calls: Vec<CallEvent>,
    /// Indices of `test al, al` (or `cmp al, 0`) instructions used before Go boolean branches.
    pub bool_tests: Vec<usize>,
}

/// Decode all instructions in `func` once using `iced-x86`, collecting exact constant offsets,
/// conditional branches, direct/indirect calls, and boolean flag tests.
pub fn analyze_function(code: &[u8], func: &GoFunc, syms: &GoSymTable) -> DecodedFuncX86 {
    let mut decoder = Decoder::with_ip(64, code, func.va, DecoderOptions::NONE);
    let mut formatter = IntelFormatter::new();
    let mut instr = Instruction::default();

    let mut immediates = Vec::new();
    let mut branches = Vec::new();
    let mut calls = Vec::new();
    let mut bool_tests = Vec::new();
    let mut idx = 0usize;

    while decoder.can_decode() {
        decoder.decode_out(&mut instr);
        if instr.is_invalid() {
            idx += 1;
            continue;
        }
        let rel_ip = (instr.ip() - func.va) as usize;
        let len = instr.len();
        if rel_ip + len > code.len() {
            break;
        }

        // Calls
        if instr.mnemonic() == Mnemonic::Call {
            if matches!(
                instr.op0_kind(),
                OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
            ) {
                let target = instr.near_branch_target();
                let name = syms.lookup_exact(target).map(|f| f.name.clone());
                calls.push(CallEvent {
                    instr_index: idx,
                    instr_va: instr.ip(),
                    is_indirect: false,
                    target_name: name,
                });
            } else {
                calls.push(CallEvent {
                    instr_index: idx,
                    instr_va: instr.ip(),
                    is_indirect: true,
                    target_name: None,
                });
            }
        }

        // `test al, al` or `cmp al, 0`
        if (instr.mnemonic() == Mnemonic::Test
            && instr.op0_kind() == OpKind::Register
            && instr.op1_kind() == OpKind::Register
            && instr.op0_register() == Register::AL
            && instr.op1_register() == Register::AL)
            || (instr.mnemonic() == Mnemonic::Cmp
                && instr.op0_kind() == OpKind::Register
                && instr.op0_register() == Register::AL
                && matches!(read_imm_value(&instr), Some((0, _))))
        {
            bool_tests.push(idx);
        }

        // Conditional branches
        if instr.flow_control() == FlowControl::ConditionalBranch
            && matches!(
                instr.op0_kind(),
                OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
            )
        {
            let mut text = String::new();
            formatter.format(&instr, &mut text);
            branches.push(BranchHit {
                instr_file_offset: func.file_offset + rel_ip as u64,
                instr_va: instr.ip(),
                instr_len: len,
                instr_index: idx,
                mnemonic: instr.mnemonic(),
                target_va: instr.near_branch_target(),
                text,
                orig_instr_bytes: code[rel_ip..rel_ip + len].to_vec(),
            });
        }

        // Immediates with exact decoder-reported constant offsets
        let offsets = decoder.get_constant_offsets(&instr);
        if offsets.has_immediate() {
            let imm_off = offsets.immediate_offset();
            let imm_size = offsets.immediate_size();
            if imm_size > 0 && rel_ip + imm_off + imm_size <= code.len() {
                if let Some((val, sval)) = read_imm_value(&instr) {
                    let mut text = String::new();
                    formatter.format(&instr, &mut text);
                    immediates.push(ImmediateHit {
                        instr_file_offset: func.file_offset + rel_ip as u64,
                        instr_va: instr.ip(),
                        instr_len: len,
                        instr_index: idx,
                        imm_file_offset: func.file_offset + (rel_ip + imm_off) as u64,
                        imm_size,
                        value: val,
                        signed_value: sval,
                        mnemonic: instr.mnemonic(),
                        text,
                        orig_instr_bytes: code[rel_ip..rel_ip + len].to_vec(),
                    });
                }
            }
        }

        idx += 1;
    }

    DecodedFuncX86 {
        immediates,
        branches,
        calls,
        bool_tests,
    }
}

/// Produce verified patched immediate bytes and round-trip re-decode the full mutated instruction
/// to confirm identical mnemonic, operand structure, instruction length, and exact new value.
pub fn encode_patched_immediate(hit: &ImmediateHit, new_value: u64) -> Result<Vec<u8>> {
    let patched_imm = match hit.imm_size {
        4 => {
            let orig_op = first_imm_op_kind(&hit.orig_instr_bytes, hit.instr_va);
            if matches!(orig_op, Some(OpKind::Immediate32to64)) {
                let s = i32::try_from(new_value).map_err(|_| {
                    UnlockError::Instruction(format!(
                        "value {new_value} exceeds signed i32 range for `{}`",
                        hit.text
                    ))
                })?;
                s.to_le_bytes().to_vec()
            } else {
                let u = u32::try_from(new_value).map_err(|_| {
                    UnlockError::Instruction(format!(
                        "value {new_value} exceeds u32 range for `{}`",
                        hit.text
                    ))
                })?;
                u.to_le_bytes().to_vec()
            }
        }
        8 => new_value.to_le_bytes().to_vec(),
        other => {
            return Err(UnlockError::Instruction(format!(
                "refusing to patch {other}-byte narrow immediate in `{}`",
                hit.text
            )))
        }
    };

    let mut mutated = hit.orig_instr_bytes.clone();
    let local_imm_off = (hit.imm_file_offset - hit.instr_file_offset) as usize;
    mutated[local_imm_off..local_imm_off + hit.imm_size].copy_from_slice(&patched_imm);

    let mut dec = Decoder::with_ip(64, &mutated, hit.instr_va, DecoderOptions::NONE);
    let check = dec.decode();
    if check.is_invalid() || check.len() != hit.instr_len || check.mnemonic() != hit.mnemonic {
        return Err(UnlockError::Instruction(format!(
            "round-trip decode mismatch after patching `{}`",
            hit.text
        )));
    }
    let (decoded_val, _) = read_imm_value(&check).ok_or_else(|| {
        UnlockError::Instruction(format!(
            "round-trip instruction lost immediate operand for `{}`",
            hit.text
        ))
    })?;
    if decoded_val != new_value {
        return Err(UnlockError::Instruction(format!(
            "round-trip value mismatch: expected {new_value}, decoded {decoded_val} in `{}`",
            hit.text
        )));
    }

    Ok(patched_imm)
}

/// Produce verified single-byte NOP sled (`0x90`) replacing a conditional branch of exact width.
pub fn encode_nop_branch(hit: &BranchHit) -> Result<Vec<u8>> {
    if hit.instr_len < 2 || hit.instr_len > 6 {
        return Err(UnlockError::Instruction(format!(
            "unexpected conditional branch width {} bytes in `{}`",
            hit.instr_len, hit.text
        )));
    }
    let nops = vec![0x90u8; hit.instr_len];
    let mut dec = Decoder::with_ip(64, &nops, hit.instr_va, DecoderOptions::NONE);
    let mut decoded_bytes = 0usize;
    while dec.can_decode() {
        let i = dec.decode();
        if i.mnemonic() != Mnemonic::Nop {
            return Err(UnlockError::Instruction("NOP round-trip failed".into()));
        }
        decoded_bytes += i.len();
    }
    if decoded_bytes != hit.instr_len {
        return Err(UnlockError::Instruction("NOP byte-count mismatch".into()));
    }
    Ok(nops)
}

/// Convert a conditional jump (`jcc rel8` or `0F 8x rel32`) into an unconditional `jmp` targeting
/// the exact same destination VA, verified via round-trip `iced-x86` decoding.
pub fn encode_cond_to_jmp(hit: &BranchHit) -> Result<Vec<u8>> {
    let mutated = if hit.instr_len == 2 && (hit.orig_instr_bytes[0] & 0xF0) == 0x70 {
        vec![0xEB, hit.orig_instr_bytes[1]]
    } else if hit.instr_len == 6
        && hit.orig_instr_bytes[0] == 0x0F
        && (hit.orig_instr_bytes[1] & 0xF0) == 0x80
    {
        let rel32 = i32::from_le_bytes(hit.orig_instr_bytes[2..6].try_into().unwrap());
        let new_rel = rel32.checked_add(1).ok_or_else(|| {
            UnlockError::Instruction(format!("rel32 overflow converting `{}` to jmp", hit.text))
        })?;
        let b = new_rel.to_le_bytes();
        vec![0xE9, b[0], b[1], b[2], b[3], 0x90]
    } else {
        return Err(UnlockError::Instruction(format!(
            "unsupported conditional branch encoding ({} bytes) in `{}`",
            hit.instr_len, hit.text
        )));
    };

    let mut dec = Decoder::with_ip(64, &mutated, hit.instr_va, DecoderOptions::NONE);
    let first = dec.decode();
    if first.is_invalid()
        || first.mnemonic() != Mnemonic::Jmp
        || first.near_branch_target() != hit.target_va
    {
        return Err(UnlockError::Instruction(format!(
            "round-trip jmp target mismatch for `{}` (expected {:#x}, got {:#x})",
            hit.text,
            hit.target_va,
            first.near_branch_target()
        )));
    }
    let mut total = first.len();
    while dec.can_decode() {
        let pad = dec.decode();
        if pad.mnemonic() != Mnemonic::Nop {
            return Err(UnlockError::Instruction(
                "unexpected trailing byte after unconditional jmp".into(),
            ));
        }
        total += pad.len();
    }
    if total != hit.instr_len {
        return Err(UnlockError::Instruction(
            "round-trip jmp byte-length mismatch".into(),
        ));
    }
    Ok(mutated)
}

/// Format an Intel disassembly line for a raw instruction byte slice.
pub fn format_single_insn(bytes: &[u8], va: u64) -> String {
    let mut dec = Decoder::with_ip(64, bytes, va, DecoderOptions::NONE);
    let mut fmt = IntelFormatter::new();
    let mut parts = Vec::new();
    while dec.can_decode() {
        let i = dec.decode();
        let mut s = String::new();
        fmt.format(&i, &mut s);
        parts.push(s);
    }
    parts.join("; ")
}

/// Produce human-readable annotated Intel disassembly for `inspect --disasm`.
pub fn format_annotated_disasm(
    slice: &BinarySlice,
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
    let mut decoder = Decoder::with_ip(64, code, func.va, DecoderOptions::NONE);
    let mut formatter = IntelFormatter::new();
    let mut instr = Instruction::default();
    let mut out = Vec::new();

    while decoder.can_decode() && out.len() < max_insns {
        decoder.decode_out(&mut instr);
        let rel = (instr.ip() - func.va) as usize;
        let foff = func.file_offset + rel as u64;
        let mut text = String::new();
        formatter.format(&instr, &mut text);

        let mut note = String::new();
        if matches!(instr.mnemonic(), Mnemonic::Call | Mnemonic::Jmp)
            && matches!(
                instr.op0_kind(),
                OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
            )
        {
            let target = instr.near_branch_target();
            if let Some(callee) = syms.lookup_exact(target) {
                note.push_str(&format!("  ; -> {}", shorten_sym(&callee.name)));
            }
        }
        if instr.is_ip_rel_memory_operand() {
            let target = instr.ip_rel_memory_address();
            if slice.is_readonly_va(target) {
                if let Some(raw) = slice.read_va(whole_file, target, 32) {
                    if instr.mnemonic() == Mnemonic::Lea {
                        if let Some(s) = preview_ascii(raw) {
                            note.push_str(&format!("  ; rodata@{target:#x} \"{s}\""));
                        } else {
                            let q = u64::from_le_bytes(raw[0..8].try_into().unwrap());
                            note.push_str(&format!("  ; rodata@{target:#x} u64={q} ({q:#x})"));
                        }
                    } else if raw.len() >= 8 {
                        let q = u64::from_le_bytes(raw[0..8].try_into().unwrap());
                        let f = f64::from_bits(q);
                        if f.is_finite() && f.abs() > 1e-6 && f.abs() < 1e12 {
                            note.push_str(&format!("  ; [{target:#x}] f64={f:.6} u64={q}"));
                        } else {
                            let d = u32::from_le_bytes(raw[0..4].try_into().unwrap());
                            note.push_str(&format!("  ; [{target:#x}] u32={d} u64={q:#x}"));
                        }
                    }
                }
            } else {
                note.push_str(&format!("  ; mem@{target:#x}"));
            }
        }
        if let Some((v, _)) = read_imm_value(&instr) {
            if (1000..=0x1000_0000).contains(&v) {
                note.push_str(&format!("  ; imm={v}"));
            }
        }

        out.push(format!(
            "  {:#012x} (+{:#05x} @ {:#x})  {text}{note}",
            instr.ip(),
            rel,
            foff
        ));
    }
    out
}

fn first_imm_op_kind(bytes: &[u8], va: u64) -> Option<OpKind> {
    let mut dec = Decoder::with_ip(64, bytes, va, DecoderOptions::NONE);
    let instr = dec.decode();
    for i in 0..instr.op_count() {
        let k = instr.op_kind(i);
        if matches!(
            k,
            OpKind::Immediate8
                | OpKind::Immediate8to16
                | OpKind::Immediate8to32
                | OpKind::Immediate8to64
                | OpKind::Immediate16
                | OpKind::Immediate32
                | OpKind::Immediate32to64
                | OpKind::Immediate64
        ) {
            return Some(k);
        }
    }
    None
}

fn read_imm_value(instr: &Instruction) -> Option<(u64, i64)> {
    for i in 0..instr.op_count() {
        match instr.op_kind(i) {
            OpKind::Immediate8 => {
                let v = instr.immediate8();
                return Some((u64::from(v), i64::from(v)));
            }
            OpKind::Immediate8to16 => {
                let v = instr.immediate8to16();
                return Some((v as u16 as u64, i64::from(v)));
            }
            OpKind::Immediate8to32 => {
                let v = instr.immediate8to32();
                return Some((v as u32 as u64, i64::from(v)));
            }
            OpKind::Immediate8to64 => {
                let v = instr.immediate8to64();
                return Some((v as u64, v));
            }
            OpKind::Immediate16 => {
                let v = instr.immediate16();
                return Some((u64::from(v), i64::from(v)));
            }
            OpKind::Immediate32 => {
                let v = instr.immediate32();
                return Some((u64::from(v), i64::from(v as i32)));
            }
            OpKind::Immediate32to64 => {
                let v = instr.immediate32to64();
                return Some((v as u64, v));
            }
            OpKind::Immediate64 => {
                let v = instr.immediate64();
                return Some((v, v as i64));
            }
            _ => {}
        }
    }
    None
}

fn shorten_sym(name: &str) -> &str {
    name.rsplit('/').next().unwrap_or(name)
}

fn preview_ascii(raw: &[u8]) -> Option<String> {
    let mut s = String::new();
    for &b in raw.iter().take(40) {
        if (0x20..=0x7E).contains(&b) {
            s.push(b as char);
        } else {
            break;
        }
    }
    if s.len() >= 4 {
        Some(s)
    } else {
        None
    }
}
