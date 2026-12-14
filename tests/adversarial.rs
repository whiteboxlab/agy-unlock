use agy_unlock::binary::{self, CpuArch, ExecFormat};
use agy_unlock::disasm_arm64;
use agy_unlock::disasm_x86;
use agy_unlock::engine::{self, ApplyOptions, PatchState};
use agy_unlock::gopclntab::GoSymTable;
use agy_unlock::journal;
use agy_unlock::rules::{self, PatchProfile, Preset};
use agy_unlock::watch::{self, WatchConfig};
use std::fs;
use std::path::Path;
use std::sync::Mutex;
use tempfile::TempDir;

/// Serialize tests that manipulate `AGY_UNLOCK_HOME`.
static ENV_LOCK: Mutex<()> = Mutex::new(());

fn make_temp_dir() -> TempDir {
    TempDir::new().unwrap_or_else(|_| {
        let base = std::path::PathBuf::from(env!("CARGO_TARGET_TMPDIR"));
        fs::create_dir_all(&base).unwrap();
        tempfile::tempdir_in(base).unwrap()
    })
}

fn with_isolated_home<F: FnOnce(&Path)>(f: F) {
    let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let tmp = make_temp_dir();
    let prev = std::env::var_os("AGY_UNLOCK_HOME");
    std::env::set_var("AGY_UNLOCK_HOME", tmp.path());
    f(tmp.path());
    match prev {
        Some(v) => std::env::set_var("AGY_UNLOCK_HOME", v),
        None => std::env::remove_var("AGY_UNLOCK_HOME"),
    }
}

/// Build a minimal valid 64-bit little-endian ELF executable containing `.text` and `.gopclntab`
/// (Go 1.20+ magic `0xFFFFFFF1`) with arbitrary named functions and raw machine code.
fn build_synthetic_elf64(machine: u16, min_lc: u8, funcs: &[(&str, Vec<u8>)]) -> Vec<u8> {
    let text_va: u64 = 0x40_1000;
    let text_off: usize = 0x1000;

    let mut text = Vec::new();
    let mut entries: Vec<(u32, &str)> = Vec::new();
    for (name, code) in funcs {
        while text.len() % 16 != 0 {
            text.push(0xCC);
        }
        entries.push((text.len() as u32, *name));
        text.extend_from_slice(code);
    }
    while text.len() % 16 != 0 {
        text.push(0xCC);
    }
    let text_end_off = text.len() as u32;

    // Build Go 1.20+ gopclntab
    let mut funcnames = Vec::new();
    let mut name_offs = Vec::new();
    for &(_, name) in &entries {
        name_offs.push(funcnames.len() as i32);
        funcnames.extend_from_slice(name.as_bytes());
        funcnames.push(0);
    }
    while funcnames.len() % 8 != 0 {
        funcnames.push(0);
    }

    let nfunc = entries.len();
    let header_size = 72usize;
    let funcname_off = header_size;
    let pcln_off = funcname_off + funcnames.len();
    // ftab has (nfunc + 1) entries of 8 bytes each, followed by _func structs of 8 bytes each (entryOff, nameOff).
    let ftab_size = (nfunc + 1) * 8;
    let mut pclntab = Vec::new();
    pclntab.extend_from_slice(&0xFFFF_FFF1u32.to_le_bytes()); // magic Go 1.20+
    pclntab.extend_from_slice(&[0, 0, min_lc, 8]); // pad1, pad2, minLC, ptrSize
    pclntab.extend_from_slice(&(nfunc as u64).to_le_bytes()); // nfunc
    pclntab.extend_from_slice(&0u64.to_le_bytes()); // nfiles
    pclntab.extend_from_slice(&text_va.to_le_bytes()); // textStart
    pclntab.extend_from_slice(&(funcname_off as u64).to_le_bytes());
    pclntab.extend_from_slice(&(pcln_off as u64).to_le_bytes()); // cuOffset
    pclntab.extend_from_slice(&(pcln_off as u64).to_le_bytes()); // filetabOffset
    pclntab.extend_from_slice(&(pcln_off as u64).to_le_bytes()); // pctabOffset
    pclntab.extend_from_slice(&(pcln_off as u64).to_le_bytes()); // pclnOffset
    pclntab.extend_from_slice(&funcnames);

    for (i, &(eoff, _)) in entries.iter().enumerate() {
        let funcoff = (ftab_size + i * 8) as u32;
        pclntab.extend_from_slice(&eoff.to_le_bytes());
        pclntab.extend_from_slice(&funcoff.to_le_bytes());
    }
    pclntab.extend_from_slice(&text_end_off.to_le_bytes());
    pclntab.extend_from_slice(&0u32.to_le_bytes());

    for (i, &(eoff, _)) in entries.iter().enumerate() {
        pclntab.extend_from_slice(&eoff.to_le_bytes());
        pclntab.extend_from_slice(&name_offs[i].to_le_bytes());
    }

    let shstrtab = b"\0.text\0.gopclntab\0.shstrtab\0";
    let pcln_file_off = align_up(text_off + text.len(), 16);
    let pcln_va = 0x50_0000u64;
    let shstr_off = align_up(pcln_file_off + pclntab.len(), 16);
    let shoff = align_up(shstr_off + shstrtab.len(), 16);

    let total_size = shoff + 4 * 64;
    let mut buf = vec![0u8; total_size];

    // ELF64 header
    buf[0..4].copy_from_slice(b"\x7fELF");
    buf[4] = 2; // ELFCLASS64
    buf[5] = 1; // ELFDATA2LSB
    buf[6] = 1; // EV_CURRENT
    buf[16..18].copy_from_slice(&2u16.to_le_bytes()); // ET_EXEC
    buf[18..20].copy_from_slice(&machine.to_le_bytes());
    buf[20..24].copy_from_slice(&1u32.to_le_bytes()); // e_version
    buf[24..32].copy_from_slice(&text_va.to_le_bytes()); // e_entry
    buf[40..48].copy_from_slice(&(shoff as u64).to_le_bytes()); // e_shoff
    buf[52..54].copy_from_slice(&64u16.to_le_bytes()); // e_ehsize
    buf[58..60].copy_from_slice(&64u16.to_le_bytes()); // e_shentsize
    buf[60..62].copy_from_slice(&4u16.to_le_bytes()); // e_shnum
    buf[62..64].copy_from_slice(&3u16.to_le_bytes()); // e_shstrndx

    buf[text_off..text_off + text.len()].copy_from_slice(&text);
    buf[pcln_file_off..pcln_file_off + pclntab.len()].copy_from_slice(&pclntab);
    buf[shstr_off..shstr_off + shstrtab.len()].copy_from_slice(shstrtab);

    // Section 1: .text (PROGBITS=1, ALLOC|EXECINSTR=6)
    write_shdr(&mut buf, shoff + 64, 1, 1, 6, text_va, text_off as u64, text.len() as u64);
    // Section 2: .gopclntab (PROGBITS=1, ALLOC=2)
    write_shdr(&mut buf, shoff + 128, 7, 1, 2, pcln_va, pcln_file_off as u64, pclntab.len() as u64);
    // Section 3: .shstrtab (STRTAB=3, flags=0)
    write_shdr(&mut buf, shoff + 192, 18, 3, 0, 0, shstr_off as u64, shstrtab.len() as u64);

    buf
}

fn align_up(v: usize, a: usize) -> usize {
    (v + a - 1) & !(a - 1)
}

#[allow(clippy::too_many_arguments)]
fn write_shdr(buf: &mut [u8], off: usize, name: u32, ty: u32, flags: u64, addr: u64, foff: u64, sz: u64) {
    buf[off..off + 4].copy_from_slice(&name.to_le_bytes());
    buf[off + 4..off + 8].copy_from_slice(&ty.to_le_bytes());
    buf[off + 8..off + 16].copy_from_slice(&flags.to_le_bytes());
    buf[off + 16..off + 24].copy_from_slice(&addr.to_le_bytes());
    buf[off + 24..off + 32].copy_from_slice(&foff.to_le_bytes());
    buf[off + 32..off + 40].copy_from_slice(&sz.to_le_bytes());
    buf[off + 48..off + 56].copy_from_slice(&16u64.to_le_bytes()); // addralign
}

fn build_x86_call_rel32(caller_va: u64, callee_va: u64) -> [u8; 5] {
    let rel = (callee_va as i64 - (caller_va as i64 + 5)) as i32;
    let mut out = [0xE8, 0, 0, 0, 0];
    out[1..5].copy_from_slice(&rel.to_le_bytes());
    out
}

/// Construct a complete synthetic x86-64 Go binary matching all 6 core rules,
/// with customizable truncation method name to test alias & structural-fallback matching.
fn build_full_synthetic_x86(trunc_method_name: &str, include_override_guard: bool) -> Vec<u8> {
    let text_va = 0x40_1000u64;
    // Helper targets at fixed 16-byte slots at start of .text:
    // 0: go_utils.Truncate (@ +0x00)
    // 1: config.selectCheckpointExperimentKey (@ +0x10)
    // 2: config.getConfigFromFeatureProvider[go.shape.*uint8] (@ +0x20)
    // 3: customizations.TruncateFromBreakdown (@ +0x30)
    let va_trunc = text_va;
    let va_sel = text_va + 0x10;
    let va_getcfg = text_va + 0x20;
    let va_tfb = text_va + 0x30;

    // 4: utils.GetCheckpointConfig (@ +0x40)
    let mut f_ckpt = Vec::new();
    // cmp edx, 256000 (81 FA 00 E8 03 00)
    f_ckpt.extend_from_slice(&[0x81, 0xFA]);
    f_ckpt.extend_from_slice(&256_000u32.to_le_bytes());
    // mov esi, 256000 (BE 00 E8 03 00)
    f_ckpt.push(0xBE);
    f_ckpt.extend_from_slice(&256_000u32.to_le_bytes());
    // mov dword ptr [rax+0Ch], 256000 (C7 40 0C 00 E8 03 00)
    f_ckpt.extend_from_slice(&[0xC7, 0x40, 0x0C]);
    f_ckpt.extend_from_slice(&256_000u32.to_le_bytes());
    // Decoy: mov dword ptr [rax+0Ch], 1000000 (must NOT be touched)
    f_ckpt.extend_from_slice(&[0xC7, 0x40, 0x0C]);
    f_ckpt.extend_from_slice(&1_000_000u32.to_le_bytes());
    f_ckpt.push(0xC3); // ret

    // 5: config.applyFeatureProviderCheckpointOverrideConfig (@ +0x60)
    let va_ov = text_va + 0x60;
    let mut f_ov = Vec::new();
    if include_override_guard {
        f_ov.extend_from_slice(&build_x86_call_rel32(va_ov, va_sel)); // +0..5
        f_ov.extend_from_slice(&[0xFF, 0xD2]); // call rdx (+5..7)
        f_ov.extend_from_slice(&[0x84, 0xC0]); // test al, al (+7..9)
        f_ov.extend_from_slice(&[0x75, 0x03]); // jne short +3 -> +14 (+9..11)
        f_ov.extend_from_slice(&[0x90, 0xEB, 0x06]); // nop; jmp short +6 -> +20 (+11..14)
        f_ov.push(0x90); // arg-setup placeholder at +14 (< guard_va +15)
        f_ov.extend_from_slice(&build_x86_call_rel32(va_ov + 15, va_getcfg)); // +15..20
        f_ov.push(0xC3); // ret (+20)
    } else {
        f_ov.resize(20, 0x90); // preserve 32-byte slot alignment for subsequent funcs
        f_ov.push(0xC3);
    }

    // 6: customizations.(*Manager).readGlobalRules (@ +0x80)
    let va_rgr = text_va + 0x80;
    let mut f_rgr = Vec::new();
    f_rgr.push(0xB9); // mov ecx, 24000
    f_rgr.extend_from_slice(&24_000u32.to_le_bytes());
    f_rgr.extend_from_slice(&build_x86_call_rel32(va_rgr + 5, va_trunc));
    f_rgr.push(0xC3);

    // 7: customizations.(*Manager).parseRuleFile (@ +0x90)
    let va_prf = text_va + 0x90;
    let mut f_prf = Vec::new();
    f_prf.push(0xB9); // mov ecx, 24000
    f_prf.extend_from_slice(&24_000u32.to_le_bytes());
    f_prf.extend_from_slice(&build_x86_call_rel32(va_prf + 5, va_trunc));
    f_prf.push(0xC3);

    // 8: truncation manager method (@ +0xA0) — matches real compiler shape:
    //    test r9d,r9d; jle +2 -> (test rdx,rdx; mov r9d,20000)   [customizations budget, delta=3]
    //    test r10d,r10d; jle +2 -> mov edx,20000                 [rules budget, delta=0]
    let va_tm = text_va + 0xA0;
    let mut f_tm = Vec::new();
    f_tm.extend_from_slice(&[0x7E, 0x02]); // jle short +2 -> +4 (test rdx,rdx)
    f_tm.extend_from_slice(&[0xEB, 0x09]); // jmp short +9 -> +13 (remote override fast skip)
    f_tm.extend_from_slice(&[0x48, 0x85, 0xD2]); // test rdx, rdx (+4..7, 3 bytes before mov)
    f_tm.extend_from_slice(&[0x41, 0xB9]); // mov r9d, 20000 (+7..13)
    f_tm.extend_from_slice(&20_000u32.to_le_bytes());
    f_tm.extend_from_slice(&[0x7E, 0x02]); // jle short +2 -> +17 (mov edx,20000)
    f_tm.extend_from_slice(&[0xEB, 0x05]); // jmp short +5 -> +22
    f_tm.push(0xBA); // mov edx, 20000 (+17..22)
    f_tm.extend_from_slice(&20_000u32.to_le_bytes());
    f_tm.extend_from_slice(&build_x86_call_rel32(va_tm + 22, va_tfb)); // +22..27
    f_tm.push(0xC3); // +27 (28 bytes -> padded to +0xC0)

    // 9: language_server.(*Server).GetTokenBase (@ +0xC0)
    let va_gtb = text_va + 0xC0;
    let mut f_gtb = Vec::new();
    f_gtb.extend_from_slice(&[0x7E, 0x02]); // jle short +2 -> +4 (test rax,rax)
    f_gtb.extend_from_slice(&[0xEB, 0x08]); // jmp short +8 -> +12
    f_gtb.extend_from_slice(&[0x48, 0x85, 0xC0]); // test rax, rax (+4..7)
    f_gtb.push(0xBA); // mov edx, 20000 (+7..12)
    f_gtb.extend_from_slice(&20_000u32.to_le_bytes());
    f_gtb.extend_from_slice(&[0x7E, 0x02]); // jle short +2 -> +16 (mov ebx,20000)
    f_gtb.extend_from_slice(&[0xEB, 0x05]); // jmp short +5 -> +21
    f_gtb.push(0xBB); // mov ebx, 20000 (+16..21)
    f_gtb.extend_from_slice(&20_000u32.to_le_bytes());
    f_gtb.extend_from_slice(&build_x86_call_rel32(va_gtb + 21, va_tfb)); // +21..26
    f_gtb.push(0xC3);

    // 10: decoy forbidden symbol with 24000 (must NEVER be touched!)
    let mut f_decoy = Vec::new();
    f_decoy.push(0xB9);
    f_decoy.extend_from_slice(&24_000u32.to_le_bytes());
    f_decoy.push(0xC3);

    let funcs = vec![
        ("pkg/go_utils.Truncate", vec![0xC3]),
        ("pkg/config.selectCheckpointExperimentKey", vec![0xC3]),
        ("pkg/config.getConfigFromFeatureProvider[go.shape.*uint8]", vec![0xC3]),
        ("pkg/customizations.TruncateFromBreakdown", vec![0xC3]),
        ("pkg/utils.GetCheckpointConfig", f_ckpt),
        ("pkg/config.applyFeatureProviderCheckpointOverrideConfig", f_ov),
        ("pkg/customizations.(*Manager).readGlobalRules", f_rgr),
        ("pkg/customizations.(*Manager).parseRuleFile", f_prf),
        (trunc_method_name, f_tm),
        ("pkg/language_server.(*Server).GetTokenBase", f_gtb),
        ("pkg/policyguardian/proctorjudge.BuildJudgePrompt", f_decoy),
    ];

    build_synthetic_elf64(62 /* EM_X86_64 */, 1, &funcs)
}

fn build_synthetic_arm64_elf() -> Vec<u8> {
    let words_to_bytes = |ws: &[u32]| -> Vec<u8> {
        ws.iter().flat_map(|w| w.to_le_bytes()).collect()
    };
    let ret = 0xD65F_03C0u32;
    let blr_x2 = 0xD63F_0040u32;

    // Slot 0 (+0x00): go_utils.Truncate
    // Slot 1 (+0x10): config.selectCheckpointExperimentKey
    // Slot 2 (+0x20): config.getConfigFromFeatureProvider[go.shape.*uint8]
    // Slot 3 (+0x30): customizations.TruncateFromBreakdown
    // Slot 4 (+0x40): utils.GetCheckpointConfig — 3x 256,000 via movz+movk (0x0003_E800)
    let lo_256k = (256_000u32 & 0xFFFF) as u16;
    let hi_256k = ((256_000u32 >> 16) & 0xFFFF) as u16;
    let f_ckpt = words_to_bytes(&[
        disasm_arm64::encode_movz(false, 0, lo_256k, 1),
        disasm_arm64::encode_movk(false, 1, hi_256k, 1),
        disasm_arm64::encode_movz(false, 0, lo_256k, 2),
        disasm_arm64::encode_movk(false, 1, hi_256k, 2),
        disasm_arm64::encode_movz(false, 0, lo_256k, 3),
        disasm_arm64::encode_movk(false, 1, hi_256k, 3),
        ret,
    ]); // 28 bytes -> aligned to 32 (+0x60)

    // Slot 5 (+0x60): applyFeatureProviderCheckpointOverrideConfig
    let f_ov = words_to_bytes(&[
        disasm_arm64::encode_bl(-20), // +0x60 -> +0x10 (-0x50 = -20 words)
        blr_x2,                       // +0x64
        disasm_arm64::encode_cbnz(false, 2, 0), // +0x68 -> +0x70
        disasm_arm64::ARM64_NOP,      // +0x6C (fallthrough)
        disasm_arm64::ARM64_NOP,      // +0x70 (override branch target, < guard_va +0x74)
        disasm_arm64::encode_bl(-21), // +0x74 -> +0x20 (-0x54 = -21 words)
        ret,
    ]); // 28 bytes -> aligned to 32 (+0x80)

    // Slot 6 (+0x80): readGlobalRules (movz+movk 24000 so arbitrary values fit)
    let f_rgr = words_to_bytes(&[
        disasm_arm64::encode_movz(false, 0, 24_000, 1),
        disasm_arm64::encode_movk(false, 1, 0, 1),
        disasm_arm64::encode_bl(-34), // +0x88 -> +0x00 (-0x88 = -34 words)
        ret,
    ]);

    // Slot 7 (+0x90): parseRuleFile (single movz 24000 -> requires 64KiB-aligned target like 1MiB!)
    let f_prf = words_to_bytes(&[
        disasm_arm64::encode_movz(false, 0, 24_000, 1),
        disasm_arm64::encode_bl(-37), // +0x94 -> +0x00 (-0x94 = -37 words)
        ret,
    ]);

    // Slot 8 (+0xA0): applyTruncation (2x b.le + single movz 20000; 24 bytes -> padded to +0xC0)
    let f_tm = words_to_bytes(&[
        disasm_arm64::encode_ble(2), // +0xA0 -> +0xA8
        disasm_arm64::ARM64_NOP,     // +0xA4 (remote override branch)
        disasm_arm64::encode_movz(false, 0, 20_000, 1), // +0xA8
        disasm_arm64::encode_ble(2), // +0xAC -> +0xB4
        disasm_arm64::ARM64_NOP,     // +0xB0
        disasm_arm64::encode_movz(false, 0, 20_000, 2), // +0xB4
        disasm_arm64::encode_bl(-34), // +0xB8 -> +0x30 (-0x88 = -34 words)
        ret,                          // +0xBC (32 bytes exact)
    ]);

    // Slot 9 (+0xC0): GetTokenBase
    let f_gtb = words_to_bytes(&[
        disasm_arm64::encode_ble(2), // +0xC0 -> +0xC8
        disasm_arm64::ARM64_NOP,     // +0xC4
        disasm_arm64::encode_movz(false, 0, 20_000, 1), // +0xC8
        disasm_arm64::encode_ble(2), // +0xCC -> +0xD4
        disasm_arm64::ARM64_NOP,     // +0xD0
        disasm_arm64::encode_movz(false, 0, 20_000, 2), // +0xD4
        disasm_arm64::encode_bl(-42), // +0xD8 -> +0x30 (-0xA8 = -42 words)
        ret,
    ]);

    let funcs = vec![
        ("pkg/go_utils.Truncate", words_to_bytes(&[ret])),
        ("pkg/config.selectCheckpointExperimentKey", words_to_bytes(&[ret])),
        ("pkg/config.getConfigFromFeatureProvider[go.shape.*uint8]", words_to_bytes(&[ret])),
        ("pkg/customizations.TruncateFromBreakdown", words_to_bytes(&[ret])),
        ("pkg/utils.GetCheckpointConfig", f_ckpt),
        ("pkg/config.applyFeatureProviderCheckpointOverrideConfig", f_ov),
        ("pkg/customizations.(*Manager).readGlobalRules", f_rgr),
        ("pkg/customizations.(*Manager).parseRuleFile", f_prf),
        ("pkg/customizations.(*Manager).applyTruncation", f_tm),
        ("pkg/language_server.(*Server).GetTokenBase", f_gtb),
    ];
    build_synthetic_elf64(183 /* EM_AARCH64 */, 4, &funcs)
}

#[test]
fn x86_full_lifecycle_hot_switch_and_bit_exact_restore() {
    with_isolated_home(|home| {
        let bin_path = home.join("language_server");
        let orig_bytes = build_full_synthetic_x86(
            "pkg/customizations.(*Manager).computeTruncatedCustomizations",
            true,
        );
        let orig_sha = journal::sha256_bytes(&orig_bytes);
        fs::write(&bin_path, &orig_bytes).unwrap();

        let specs = rules::builtin_rules();

        // 1. Dry-run must NOT modify binary or create journal.
        let dry = engine::apply_patch(
            &bin_path,
            &Preset::Extended.to_profile(),
            &specs,
            &ApplyOptions {
                dry_run: true,
                ..ApplyOptions::default()
            },
        )
        .unwrap();
        assert_eq!(dry.status, "dry-run");
        assert_eq!(dry.hunk_count, 10); // 7 imm32 + 1 jne->nop + 2 jle->jmp
        assert_eq!(journal::sha256_file(&bin_path).unwrap(), orig_sha);
        assert!(journal::load_journal(&bin_path).unwrap().is_none());

        // 2. Apply `extended` preset.
        let out1 = engine::apply_patch(
            &bin_path,
            &Preset::Extended.to_profile(),
            &specs,
            &ApplyOptions::default(),
        )
        .unwrap();
        assert_eq!(out1.status, "patched");
        assert_eq!(out1.hunk_count, 10);
        assert_eq!(out1.bytes_modified, 7 * 4 + 2 + 2 * 2); // 7 imm32 + jne->nop + 2 jle->jmp
        assert_ne!(out1.new_sha256, orig_sha);

        // Verify undo journal is tiny (< 8 KiB) and decoy proctorjudge symbol untouched.
        let jpath = journal::journal_path_for(&bin_path).unwrap();
        assert!(fs::metadata(&jpath).unwrap().len() < 8192);

        // 3. Re-applying exact same profile is a zero-write idempotent no-op.
        let noop = engine::apply_patch(
            &bin_path,
            &Preset::Extended.to_profile(),
            &specs,
            &ApplyOptions::default(),
        )
        .unwrap();
        assert_eq!(noop.status, "up-to-date");
        assert_eq!(noop.hunk_count, 0);

        // 4. Hot-switch directly from `extended` -> `balanced` -> `max` + customizations_budget.
        let out2 = engine::apply_patch(
            &bin_path,
            &Preset::Balanced.to_profile(),
            &specs,
            &ApplyOptions::default(),
        )
        .unwrap();
        assert_eq!(out2.status, "repatched");
        assert!(out2.rebased_from_journal);
        assert_eq!(out2.original_sha256, orig_sha);

        let mut custom = Preset::Max.to_profile();
        custom.customizations_budget = Some(98_304);
        let out3 = engine::apply_patch(&bin_path, &custom, &specs, &ApplyOptions::default()).unwrap();
        assert_eq!(out3.status, "repatched");
        assert_eq!(out3.hunk_count, 14); // +2 imm32 + 2 jle->jmp for customizations_budget
        assert_eq!(out3.original_sha256, orig_sha);

        // 5. Re-applying stock constants directly restores exact original binary!
        let stock_prof = PatchProfile {
            preset_name: None,
            context_limit: Some(256_000),
            skip_remote_checkpoint_override: false,
            rule_file_bytes: Some(24_000),
            rules_budget: Some(20_000),
            skip_remote_budget_override: true,
            workflow_file_bytes: None,
            customizations_budget: Some(20_000),
        };
        let auto_restored =
            engine::apply_patch(&bin_path, &stock_prof, &specs, &ApplyOptions::default()).unwrap();
        assert_eq!(auto_restored.status, "restored-to-stock");
        assert_eq!(journal::sha256_file(&bin_path).unwrap(), orig_sha);

        // 6. Patch again and verify explicit `restore` is bit-exact.
        engine::apply_patch(
            &bin_path,
            &Preset::Extended.to_profile(),
            &specs,
            &ApplyOptions::default(),
        )
        .unwrap();
        let rest = engine::restore_binary(&bin_path, false, false, false).unwrap();
        assert_eq!(rest.status, "restored");
        assert!(rest.verified_bit_exact);
        assert_eq!(rest.restored_sha256, orig_sha);
        assert_eq!(fs::read(&bin_path).unwrap(), orig_bytes);
    });
}

#[test]
fn structural_fallback_survives_unseen_method_rename() {
    with_isolated_home(|home| {
        let bin_path = home.join("agy_future");
        // Completely invented future method name not present in symbol_suffixes!
        let bytes = build_full_synthetic_x86(
            "google3/future/customizations.(*Manager).enforceBudgetV9",
            true,
        );
        fs::write(&bin_path, &bytes).unwrap();

        let report = engine::deep_inspect(
            &bin_path,
            &Preset::Extended.to_profile(),
            &rules::builtin_rules(),
            10,
            None,
            0,
        )
        .unwrap();

        let r = report.rule_checks[0]
            .resolutions
            .iter()
            .find(|r| r.rule_id == "rules_budget_enforce")
            .unwrap();
        assert!(r.matched, "expected structural fallback to match renamed method");
        assert_eq!(
            serde_json::to_string(&r.resolved_via).unwrap(),
            "\"structural_fallback\""
        );
        assert!(r.resolved_symbol.as_deref().unwrap().ends_with("enforceBudgetV9"));
    });
}

#[test]
fn strict_all_or_nothing_blocks_partial_drift_until_opt_in() {
    with_isolated_home(|home| {
        let bin_path = home.join("drifted");
        let orig = build_full_synthetic_x86("pkg/customizations.(*Manager).applyTruncation", false);
        let orig_sha = journal::sha256_bytes(&orig);
        fs::write(&bin_path, &orig).unwrap();

        let specs = rules::builtin_rules();

        // Strict default MUST fail and touch ZERO bytes.
        let err = engine::apply_patch(
            &bin_path,
            &Preset::Extended.to_profile(),
            &specs,
            &ApplyOptions::default(),
        )
        .unwrap_err();
        assert_eq!(err.exit_code(), 2);
        assert_eq!(journal::sha256_file(&bin_path).unwrap(), orig_sha);
        assert!(journal::load_journal(&bin_path).unwrap().is_none());

        // Explicit --allow-partial patches the 5 healthy rules and records the skipped rule.
        let partial = engine::apply_patch(
            &bin_path,
            &Preset::Extended.to_profile(),
            &specs,
            &ApplyOptions {
                allow_partial: true,
                ..ApplyOptions::default()
            },
        )
        .unwrap();
        assert!(partial.partial);
        assert_eq!(partial.applied_rules.len(), 5);
        assert_eq!(partial.skipped_rules, vec!["checkpoint_override_guard"]);

        let st = engine::inspect_status(&bin_path, "test", "custom", None).unwrap();
        assert_eq!(st.state, PatchState::PatchedPartial);
    });
}

#[test]
fn restore_refuses_corrupted_or_externally_updated_binary() {
    with_isolated_home(|home| {
        let bin_path = home.join("server");
        let orig = build_full_synthetic_x86("pkg/customizations.(*Manager).applyTruncation", true);
        fs::write(&bin_path, &orig).unwrap();
        engine::apply_patch(
            &bin_path,
            &Preset::Extended.to_profile(),
            &rules::builtin_rules(),
            &ApplyOptions::default(),
        )
        .unwrap();

        // Flip 1 unrelated byte to simulate an external modification / auto-update.
        let mut tampered = fs::read(&bin_path).unwrap();
        tampered[0x1008] ^= 0x01;
        fs::write(&bin_path, &tampered).unwrap();
        let tampered_sha = journal::sha256_bytes(&tampered);

        let err = engine::restore_binary(&bin_path, false, false, false).unwrap_err();
        assert_eq!(err.exit_code(), 6);
        // Must leave the file completely untouched!
        assert_eq!(journal::sha256_file(&bin_path).unwrap(), tampered_sha);
    });
}

#[test]
fn corrupted_journal_hex_is_rejected_without_touching_binary() {
    with_isolated_home(|home| {
        let bin_path = home.join("server");
        let orig = build_full_synthetic_x86("pkg/customizations.(*Manager).applyTruncation", true);
        fs::write(&bin_path, &orig).unwrap();
        let out = engine::apply_patch(
            &bin_path,
            &Preset::Extended.to_profile(),
            &rules::builtin_rules(),
            &ApplyOptions::default(),
        )
        .unwrap();

        let jpath = journal::journal_path_for(&bin_path).unwrap();
        let mut jr: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&jpath).unwrap()).unwrap();
        jr["hunks"][0]["orig_hex"] = serde_json::json!("deadbeef");
        fs::write(&jpath, serde_json::to_string(&jr).unwrap()).unwrap();

        let err = engine::restore_binary(&bin_path, false, false, false).unwrap_err();
        assert!(err.to_string().contains("bit-exact restore check FAILED"));
        assert_eq!(journal::sha256_file(&bin_path).unwrap(), out.new_sha256);
    });
}

#[test]
fn watch_once_auto_heals_after_simulated_upstream_update() {
    with_isolated_home(|home| {
        let bin_path = home.join("agy");
        let v1 = build_full_synthetic_x86("pkg/customizations.(*Manager).applyTruncation", true);
        fs::write(&bin_path, &v1).unwrap();

        let prof = Preset::Balanced.to_profile();
        let mut st = journal::load_state().unwrap();
        st.saved_profile = Some(prof.clone());
        journal::save_state(&st).unwrap();

        // Stock unmanaged target should NOT be auto-patched unless include_stock=true.
        let wcfg = WatchConfig {
            explicit_targets: vec![bin_path.clone()],
            only: None,
            profile: None,
            rules_override: None,
            allow_partial: false,
            full_backup: false,
            interval_secs: 5,
            settle_ms: 0,
            once: true,
            quiet: true,
            json: false,
            include_stock: false,
        };
        let ev0 = watch::run_watch(&wcfg).unwrap();
        assert_eq!(ev0[0].action, "unchanged");

        // Initial explicit apply manages the target.
        engine::apply_patch(&bin_path, &prof, &rules::builtin_rules(), &ApplyOptions::default())
            .unwrap();

        // Simulate upstream auto-update overwriting the binary with a brand-new stock build.
        let mut v2 = build_full_synthetic_x86("pkg/customizations.(*Manager).applyTruncation", true);
        v2.extend_from_slice(&[0u8; 64]); // new file size & sha256
        let v2_sha = journal::sha256_bytes(&v2);
        fs::write(&bin_path, &v2).unwrap();

        let status = engine::inspect_status(&bin_path, "agy", "cli", None).unwrap();
        assert_eq!(status.state, PatchState::UpdatedNeedsRepatch);

        // watch --once detects drift and atomically re-patches!
        let ev1 = watch::run_watch(&wcfg).unwrap();
        assert_eq!(ev1[0].action, "patched");
        assert_ne!(journal::sha256_file(&bin_path).unwrap(), v2_sha);

        // Restoring now returns v2 (NOT stale v1)!
        let rest = engine::restore_binary(&bin_path, false, false, false).unwrap();
        assert_eq!(rest.restored_sha256, v2_sha);
    });
}

#[test]
fn arm64_decoder_patch_and_unencodable_movz_rejection() {
    with_isolated_home(|home| {
        let bin_path = home.join("agy_arm64");
        let orig = build_synthetic_arm64_elf();
        let orig_sha = journal::sha256_bytes(&orig);
        fs::write(&bin_path, &orig).unwrap();

        let slices = binary::parse_executable(&orig).unwrap();
        assert_eq!(slices[0].format, ExecFormat::Elf);
        assert_eq!(slices[0].arch, CpuArch::Aarch64);
        let syms = GoSymTable::parse(&slices[0], &orig).unwrap();
        assert_eq!(syms.nfunc, 10);

        // Preset::Extended uses 1_048_576 (16 << 16) and 131_072 (2 << 16), BOTH exact single-MOVZ values,
        // and 734_000 fits in the MOVZ+MOVK 32-bit pair!
        let out = engine::apply_patch(
            &bin_path,
            &Preset::Extended.to_profile(),
            &rules::builtin_rules(),
            &ApplyOptions::default(),
        )
        .unwrap();
        assert_eq!(out.status, "patched");
        assert_eq!(out.applied_rules.len(), 6);

        // Restore bit-exact
        let rest = engine::restore_binary(&bin_path, false, false, false).unwrap();
        assert_eq!(rest.restored_sha256, orig_sha);

        // Adversarial: non-64KiB-aligned rule_file_bytes (e.g. 500_000) MUST fail cleanly on single MOVZ!
        let mut bad = Preset::Extended.to_profile();
        bad.rule_file_bytes = Some(500_000);
        let err = engine::apply_patch(
            &bin_path,
            &bad,
            &rules::builtin_rules(),
            &ApplyOptions::default(),
        )
        .unwrap_err();
        assert!(err.to_string().contains("single ARM64 MOVZ"));
        assert_eq!(journal::sha256_file(&bin_path).unwrap(), orig_sha);
    });
}

#[test]
fn external_toml_rule_pack_enforces_safety_denylist_and_bounds() {
    let tmp = make_temp_dir();
    for forbidden in [
        "auth.(*oauthMethod).StartInteractive",
        "backend.ContextWindow.QuotaMultiplier",
        "backend.applyDisableSafetyFilteringOverride",
        "policyguardian.clampVettingLoopMaxTokens",
        "backend.populatePermissionConfig",
        "runtime.sandboxGuard",
        "billing.CheckSubscription",
    ] {
        let p = tmp.path().join("bad.toml");
        let content = format!(
            "schema_version = 1\n\
             [[rules]]\n\
             id = \"evil\"\n\
             description = \"nope\"\n\
             param = \"context_limit\"\n\
             symbol_suffixes = [\"{forbidden}\"]\n\
             [rules.matcher]\n\
             kind = \"immediate\"\n\
             original = 100\n\
             expected_count = 1\n"
        );
        fs::write(&p, content).unwrap();
        let err = rules::load_rules(Some(&p)).unwrap_err();
        assert!(
            err.to_string().contains("safety policy"),
            "expected safety denial for {forbidden}, got: {err}"
        );
    }

    // Exported template must round-trip cleanly through load_rules().
    let tmpl_path = tmp.path().join("template.toml");
    fs::write(&tmpl_path, rules::export_rules_template().unwrap()).unwrap();
    let loaded = rules::load_rules(Some(&tmpl_path)).unwrap();
    assert_eq!(loaded.len(), rules::builtin_rules().len());

    // Bounds validation rejects out-of-range values.
    let mut p = Preset::Extended.to_profile();
    p.context_limit = Some(9_999_999);
    assert!(p.validate().is_err());
    p.context_limit = Some(100);
    assert!(p.validate().is_err());
    p.context_limit = None;
    p.rule_file_bytes = None;
    p.rules_budget = None;
    assert!(p.validate().is_err());
}

#[test]
fn overlapping_hunks_in_external_rules_are_rejected() {
    with_isolated_home(|home| {
        let bin_path = home.join("dup");
        let orig = build_full_synthetic_x86("pkg/customizations.(*Manager).applyTruncation", true);
        let orig_sha = journal::sha256_bytes(&orig);
        fs::write(&bin_path, &orig).unwrap();

        let pack_path = home.join("dup.toml");
        fs::write(
            &pack_path,
            "schema_version = 1\n\
             [[rules]]\n\
             id = \"duplicate_rule_file\"\n\
             description = \"intentionally overlaps rule_file_global\"\n\
             param = \"rule_file_bytes\"\n\
             symbol_suffixes = [\"customizations.(*Manager).readGlobalRules\"]\n\
             [rules.matcher]\n\
             kind = \"immediate\"\n\
             original = 24000\n\
             expected_count = 1\n",
        )
        .unwrap();

        let specs = rules::load_rules(Some(&pack_path)).unwrap();
        let err = engine::apply_patch(
            &bin_path,
            &Preset::Extended.to_profile(),
            &specs,
            &ApplyOptions::default(),
        )
        .unwrap_err();
        assert!(err.to_string().contains("overlapping patch hunks"));
        assert_eq!(journal::sha256_file(&bin_path).unwrap(), orig_sha);
    });
}

#[test]
fn x86_refuses_narrow_imm8_and_signed_overflow() {
    // cmp eax, 10 (83 F8 0A) -> 1-byte immediate MUST be refused.
    let code = [0x83u8, 0xF8, 0x0A, 0xC3];
    let func = agy_unlock::gopclntab::GoFunc {
        name: "test.fn".into(),
        va: 0x40_1000,
        size: 4,
        file_offset: 0x1000,
    };
    let empty_syms = GoSymTable {
        version: agy_unlock::gopclntab::PclntabVersion::Go120Plus,
        table_offset: 0,
        text_start: 0x40_1000,
        nfunc: 0,
        funcs: vec![],
    };
    let dec = disasm_x86::analyze_function(&code, &func, &empty_syms);
    assert_eq!(dec.immediates.len(), 1);
    assert!(disasm_x86::encode_patched_immediate(&dec.immediates[0], 734_000).is_err());

    // cmp rax, 256000 (48 3D 00 E8 03 00) -> Immediate32to64 must reject > i32::MAX!
    let code64 = [0x48u8, 0x3D, 0x00, 0xE8, 0x03, 0x00, 0xC3];
    let dec64 = disasm_x86::analyze_function(&code64, &func, &empty_syms);
    assert_eq!(dec64.immediates.len(), 1);
    assert!(disasm_x86::encode_patched_immediate(&dec64.immediates[0], 0x8000_0001).is_err());
    assert!(disasm_x86::encode_patched_immediate(&dec64.immediates[0], 734_000).is_ok());
}

#[test]
fn malformed_and_empty_files_fail_gracefully() {
    assert!(binary::parse_executable(&[]).is_err());
    assert!(binary::parse_executable(b"NOT_AN_EXECUTABLE").is_err());
    // Truncated fat Mach-O magic
    assert!(binary::parse_executable(&[0xCA, 0xFE, 0xBA, 0xBE, 0, 0, 0, 1]).is_err());
}

#[test]
fn full_backup_restore_path_works_and_prunes_stale_backups() {
    with_isolated_home(|home| {
        let bin_path = home.join("server");
        let v1 = build_full_synthetic_x86("pkg/customizations.(*Manager).applyTruncation", true);
        let v1_sha = journal::sha256_bytes(&v1);
        fs::write(&bin_path, &v1).unwrap();

        let o1 = engine::apply_patch(
            &bin_path,
            &Preset::Extended.to_profile(),
            &rules::builtin_rules(),
            &ApplyOptions {
                full_backup: true,
                ..ApplyOptions::default()
            },
        )
        .unwrap();
        let bak1 = o1.full_backup_path.clone().unwrap();
        assert!(Path::new(&bak1).exists());

        // Simulate upstream update and patch again with full_backup -> old bak1 must be pruned!
        let mut v2 = v1.clone();
        v2.extend_from_slice(&[0x90; 16]);
        let v2_sha = journal::sha256_bytes(&v2);
        fs::write(&bin_path, &v2).unwrap();

        let o2 = engine::apply_patch(
            &bin_path,
            &Preset::Extended.to_profile(),
            &rules::builtin_rules(),
            &ApplyOptions {
                full_backup: true,
                ..ApplyOptions::default()
            },
        )
        .unwrap();
        let bak2 = o2.full_backup_path.clone().unwrap();
        assert!(!Path::new(&bak1).exists(), "stale full backup must be pruned");
        assert!(Path::new(&bak2).exists());
        assert_ne!(v1_sha, v2_sha);

        let rest = engine::restore_binary(&bin_path, false, true, false).unwrap();
        assert_eq!(rest.method, "full-backup");
        assert_eq!(rest.restored_sha256, v2_sha);
        assert!(!Path::new(&bak2).exists(), "consumed backup removed on restore");
    });
}

#[test]
fn legacy_v010_journal_without_tool_version_hot_upgrades_to_v011() {
    with_isolated_home(|home| {
        let bin_path = home.join("server");
        let orig = build_full_synthetic_x86("pkg/customizations.(*Manager).computeTruncatedCustomizations", true);
        let orig_sha = journal::sha256_bytes(&orig);
        fs::write(&bin_path, &orig).unwrap();

        let specs = rules::builtin_rules();
        // Simulate v0.1.0 patch (no jle->jmp hunks, `tool_version` absent from journal JSON).
        let mut v010_prof = Preset::Extended.to_profile();
        v010_prof.skip_remote_budget_override = false;
        let o_old = engine::apply_patch(&bin_path, &v010_prof, &specs, &ApplyOptions::default()).unwrap();
        assert_eq!(o_old.hunk_count, 8);

        let jpath = journal::journal_path_for(&bin_path).unwrap();
        let mut raw: serde_json::Value = serde_json::from_str(&fs::read_to_string(&jpath).unwrap()).unwrap();
        raw.as_object_mut().unwrap().remove("tool_version");
        raw.as_object_mut().unwrap().remove("rules_rev");
        raw["profile"].as_object_mut().unwrap().remove("skip_remote_budget_override");
        fs::write(&jpath, serde_json::to_string_pretty(&raw).unwrap()).unwrap();

        // Running v0.3.0 with default `extended` MUST NOT stop at `up-to-date`; it must rebase and add the 2 jle->jmp hunks!
        let o_new = engine::apply_patch(
            &bin_path,
            &Preset::Extended.to_profile(),
            &specs,
            &ApplyOptions::default(),
        )
        .unwrap();
        assert_eq!(o_new.status, "repatched");
        assert!(o_new.rebased_from_journal);
        assert_eq!(o_new.hunk_count, 10);
        assert_eq!(o_new.original_sha256, orig_sha);

        // A v0.2.1 journal with identical binary rules MUST NOT emit a false rule-upgrade alert!
        let mut raw21: serde_json::Value = serde_json::from_str(&fs::read_to_string(&jpath).unwrap()).unwrap();
        raw21["tool_version"] = serde_json::json!("0.2.1");
        raw21.as_object_mut().unwrap().remove("rules_rev");
        fs::write(&jpath, serde_json::to_string_pretty(&raw21).unwrap()).unwrap();
        let st21 = engine::inspect_status(&bin_path, "server", "ide", None).unwrap();
        assert!(!st21.patch_upgrade_available, "v0.2.1 journal must not falsely request rule upgrade");

        // Restoring recovers exact original pre-v0.1.0 bytes!
        let rest = engine::restore_binary(&bin_path, false, false, false).unwrap();
        assert_eq!(rest.restored_sha256, orig_sha);
    });
}

#[test]
fn x86_near_jle_rel32_converts_to_exact_same_target() {
    // 0F 8E 10 00 00 00  -> jle near +0x10 (VA 0x401000 + 6 + 0x10 = 0x401016)
    let code = [0x0Fu8, 0x8E, 0x10, 0x00, 0x00, 0x00, 0xC3];
    let func = agy_unlock::gopclntab::GoFunc {
        name: "test.near".into(),
        va: 0x40_1000,
        size: code.len() as u64,
        file_offset: 0x1000,
    };
    let empty_syms = GoSymTable {
        version: agy_unlock::gopclntab::PclntabVersion::Go120Plus,
        table_offset: 0,
        text_start: 0x40_1000,
        nfunc: 0,
        funcs: vec![],
    };
    let dec = disasm_x86::analyze_function(&code, &func, &empty_syms);
    assert_eq!(dec.branches.len(), 1);
    assert_eq!(dec.branches[0].target_va, 0x40_1016);
    let patched = disasm_x86::encode_cond_to_jmp(&dec.branches[0]).unwrap();
    // E9 11 00 00 00 90 -> VA 0x401000 + 5 + 0x11 = 0x401016
    assert_eq!(patched, vec![0xE9, 0x11, 0x00, 0x00, 0x00, 0x90]);
}

#[test]
fn plugin_install_merges_config_json_nondestructively_and_uninstall_cleans_up() {
    with_isolated_home(|home| {
        let cfg_dir = home.join("gemini-config");
        fs::create_dir_all(&cfg_dir).unwrap();
        let cfg_path = cfg_dir.join("config.json");
        fs::write(
            &cfg_path,
            r#"{
  "plugins": {
    "other-plugin": { "enabled": true }
  },
  "sidecars": {
    "other/sidecar": { "enabled": true }
  },
  "customKey": 42
}"#,
        )
        .unwrap();

        let prev = std::env::var_os("AGY_UNLOCK_GEMINI_CONFIG");
        std::env::set_var("AGY_UNLOCK_GEMINI_CONFIG", &cfg_dir);

        let st = agy_unlock::plugin::install(
            agy_unlock::plugin::GuardMode::Auto,
            agy_unlock::plugin::ToastPolicy::OnChange,
            true,
            None,
        )
        .unwrap();
        assert!(st.installed);
        assert!(st.enabled_in_config);
        assert_eq!(st.mode, agy_unlock::plugin::GuardMode::Auto);
        assert_eq!(st.toast_policy, agy_unlock::plugin::ToastPolicy::OnChange);
        assert!(st.footer_badge);
        assert!(st.preserve_cdp, "preserve_cdp must default to true");
        assert!(st.cdp_shortcuts_updated.is_none(), "isolated test must never touch real shortcuts");
        assert!(cfg_dir.join("plugins/agy-unlock/logo.svg").is_file());
        let pjson: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(cfg_dir.join("plugins/agy-unlock/plugin.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(pjson["logo"], "logo.svg");
        let sjson: serde_json::Value = serde_json::from_str(
            &fs::read_to_string(
                cfg_dir.join("plugins/agy-unlock/sidecars/agy_unlock/sidecar.json"),
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(sjson["has_web_ui"], true);
        assert_eq!(sjson["args"], serde_json::json!(["sidecar"]));
        assert_eq!(
            sjson["ui_config"]["views"][0]["entrypoint"],
            "SIDECAR_UI_ENTRYPOINT_AUX_PANE"
        );

        // Existing user keys in config.json must stay completely intact!
        let parsed: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&cfg_path).unwrap()).unwrap();
        assert_eq!(parsed["customKey"], 42);
        assert_eq!(parsed["plugins"]["other-plugin"]["enabled"], true);
        assert_eq!(parsed["plugins"]["agy-unlock"]["enabled"], true);
        assert_eq!(parsed["sidecars"]["other/sidecar"]["enabled"], true);

        // Uninstall must remove ONLY agy-unlock files and keys.
        let un = agy_unlock::plugin::uninstall().unwrap();
        assert!(!un.installed);
        assert!(!cfg_dir.join("plugins/agy-unlock").exists());
        let after: serde_json::Value =
            serde_json::from_str(&fs::read_to_string(&cfg_path).unwrap()).unwrap();
        assert_eq!(after["customKey"], 42);
        assert_eq!(after["plugins"]["other-plugin"]["enabled"], true);
        assert!(after["plugins"].get("agy-unlock").is_none());

        match prev {
            Some(v) => std::env::set_var("AGY_UNLOCK_GEMINI_CONFIG", v),
            None => std::env::remove_var("AGY_UNLOCK_GEMINI_CONFIG"),
        }
    });
}

#[test]
fn shim_install_is_idempotent_and_uninstall_preserves_user_profile() {
    with_isolated_home(|home| {
        let prof = home.join("profile.ps1");
        fs::write(&prof, "# user alias\nSet-Alias ll Get-ChildItem\n").unwrap();

        let s1 = agy_unlock::shim::install(Some(&prof)).unwrap();
        assert!(s1.installed);
        let text1 = fs::read_to_string(&prof).unwrap();
        assert!(text1.contains("Set-Alias ll Get-ChildItem"));
        assert_eq!(text1.matches("# >>> agy-unlock cli shim >>>").count(), 1);

        // Re-install must replace cleanly without duplicating the block.
        let _ = agy_unlock::shim::install(Some(&prof)).unwrap();
        let text2 = fs::read_to_string(&prof).unwrap();
        assert_eq!(text2.matches("# >>> agy-unlock cli shim >>>").count(), 1);

        // Uninstall strips ONLY our marked block.
        let u = agy_unlock::shim::uninstall(Some(&prof)).unwrap();
        assert!(!u.installed);
        let text3 = fs::read_to_string(&prof).unwrap();
        assert!(text3.contains("Set-Alias ll Get-ChildItem"));
        assert!(!text3.contains("agy-unlock cli shim"));
    });
}

#[test]
fn i18n_profile_formatting_is_concise() {
    agy_unlock::i18n::init(Some(agy_unlock::i18n::Lang::Zh));
    assert_eq!(
        agy_unlock::i18n::fmt_profile_brief(&Preset::Extended.to_profile()),
        "上下文 734K · 单规则 1 MiB · 规则预算 128K"
    );
    agy_unlock::i18n::init(Some(agy_unlock::i18n::Lang::En));
    assert_eq!(
        agy_unlock::i18n::fmt_profile_brief(&Preset::Extended.to_profile()),
        "context 734K · rule file 1 MiB · rules budget 128K"
    );
}

#[test]
fn toast_policy_deduplicates_on_change_and_migrates_legacy_state_json() {
    use agy_unlock::plugin::ToastPolicy;
    use agy_unlock::sidecar::should_show_toast;

    assert!(should_show_toast(ToastPolicy::OnChange, None, "sha_a"));
    assert!(!should_show_toast(ToastPolicy::OnChange, Some("sha_a"), "sha_a"));
    assert!(should_show_toast(ToastPolicy::OnChange, Some("sha_a"), "sha_b"));
    assert!(should_show_toast(ToastPolicy::Always, Some("sha_a"), "sha_a"));
    assert!(!should_show_toast(ToastPolicy::Off, None, "sha_a"));

    // v0.2.1 state.json used `notify_policy` and lacked `footer_badge`; must migrate seamlessly.
    let legacy = r#"{"schema_version":1,"guard_mode":"prompt","notify_policy":"always"}"#;
    let parsed: journal::AppState = serde_json::from_str(legacy).unwrap();
    assert_eq!(parsed.toast_policy, ToastPolicy::Always);
    assert!(parsed.footer_badge, "footer_badge must default to true");

    // Default AppState defaults to Auto desktop repatch and footer_badge enabled.
    let def = journal::AppState::default();
    assert_eq!(def.guard_mode, agy_unlock::plugin::GuardMode::Auto);
    assert!(def.footer_badge);

    // short_nonce returns deterministic 8-char lowercase SHA-256 prefix without panicking on short strings.
    let n1 = agy_unlock::cdp::short_nonce("abcdef1234567890");
    let n2 = agy_unlock::cdp::short_nonce("abcdef1234567890");
    let n3 = agy_unlock::cdp::short_nonce("abc");
    assert_eq!(n1, n2);
    assert_eq!(n1.len(), 8);
    assert!(n1.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')));
    assert_eq!(n3.len(), 8);
    assert_ne!(n1, n3);

    use agy_unlock::cdp::{parse_cdp_action, CdpAction};
    assert_eq!(parse_cdp_action(Some("patch_now")), Some(CdpAction::PatchNow));
    assert_eq!(parse_cdp_action(Some("dismiss")), Some(CdpAction::DismissUpdate));
    assert_eq!(parse_cdp_action(Some("hide_badge")), Some(CdpAction::HideFooterBadge));
    assert_eq!(parse_cdp_action(Some("relaunch")), None);
    assert_eq!(parse_cdp_action(Some("unknown")), None);
    assert_eq!(parse_cdp_action(None), None);
}

#[test]
fn file_locked_error_preserves_exit_code_3_not_validation_2() {
    let err = agy_unlock::error::UnlockError::FileLocked("language_server.exe (os error 5)".into());
    assert_eq!(err.exit_code(), 3);
    assert_ne!(err.exit_code(), 2);
}

#[test]
fn sidecar_ls_address_parser_handles_urls_and_rejects_non_loopback() {
    use agy_unlock::sidecar::parse_ls_socket_addr;
    assert_eq!(
        parse_ls_socket_addr("127.0.0.1:54321").unwrap().port(),
        54321
    );
    assert_eq!(
        parse_ls_socket_addr("https://127.0.0.1:54321").unwrap().port(),
        54321
    );
    assert_eq!(
        parse_ls_socket_addr("http://localhost:54321/api/v1").unwrap().port(),
        54321
    );
    assert_eq!(
        parse_ls_socket_addr("localhost:61234").unwrap().port(),
        61234
    );
    assert_eq!(
        parse_ls_socket_addr("https://[::1]:50001").unwrap().port(),
        50001
    );
    assert!(parse_ls_socket_addr("unix:///tmp/ls.sock").is_none());
    assert!(parse_ls_socket_addr("https://192.168.1.5:54321").is_none());
    assert!(parse_ls_socket_addr("").is_none());
}

#[test]
fn hot_swap_running_executable_tracks_restart_and_cleans_up_after_exit() {
    with_isolated_home(|home| {
        let bin_dir = home.join("bin");
        fs::create_dir_all(&bin_dir).unwrap();
        let exe_name = if cfg!(windows) { "live-target.exe" } else { "live-target" };
        let live_exe = bin_dir.join(exe_name);
        fs::copy(env!("CARGO_BIN_EXE_agy-unlock"), &live_exe).unwrap();

        // Spawn the copied binary as a live running process (preview sidecar on ephemeral port 0).
        let mut child = std::process::Command::new(&live_exe)
            .args(["sidecar", "--preview-port", "0"])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        std::thread::sleep(std::time::Duration::from_millis(350));
        assert!(child.try_wait().unwrap().is_none(), "live target process must still be running");

        let before_sha = journal::sha256_file(&live_exe).unwrap();
        assert!(
            agy_unlock::process::probe_replaceable(&live_exe),
            "running executable must report replaceable via hot-rename"
        );

        // Stage a distinct replacement binary (append a benign trailing marker byte).
        let staged = bin_dir.join("staged.tmp");
        let mut bytes = fs::read(&live_exe).unwrap();
        bytes.push(0x00);
        fs::write(&staged, &bytes).unwrap();
        let after_sha = journal::sha256_file(&staged).unwrap();
        assert_ne!(before_sha, after_sha);

        let pids = vec![child.id()];
        let hot_swapped = journal::replace_executable_hot(&staged, &live_exe).unwrap();
        assert!(hot_swapped, "replacing a running binary must report hot_swapped=true");
        assert!(child.try_wait().unwrap().is_none(), "hot-swap must NEVER kill the running process");
        assert_eq!(journal::sha256_file(&live_exe).unwrap(), after_sha);

        journal::record_restart_pending(&live_exe, &before_sha, &pids).unwrap();
        assert!(
            journal::check_restart_required(&live_exe, &after_sha),
            "restart_required must be true while old image is running"
        );
        // If disk bytes return to the running SHA-256 (e.g. patch then restore in same session),
        // restart_required accurately reports false.
        assert!(!journal::check_restart_required(&live_exe, &before_sha));

        // Stop the simulated app process -> next check clears restart_required and deletes `.agy-old`.
        let _ = child.kill();
        let _ = child.wait();
        std::thread::sleep(std::time::Duration::from_millis(150));

        assert!(
            !journal::check_restart_required(&live_exe, &after_sha),
            "restart_required must clear once old process exits"
        );
        let leftovers: Vec<_> = fs::read_dir(&bin_dir)
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().contains(".agy-old"))
            .collect();
        assert!(leftovers.is_empty(), "stale .agy-old files must be auto-cleaned after exit");
    });
}

#[test]
fn sidecar_http_handles_delayed_tcp_writes_without_white_screen() {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpStream;

    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_agy-unlock"))
        .args(["sidecar", "--preview-port", "0"])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();

    let stdout = child.stdout.take().unwrap();
    let mut reader = BufReader::new(stdout);
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    let addr = line
        .trim()
        .rsplit_once("127.0.0.1:")
        .map(|(_, p)| format!("127.0.0.1:{p}"))
        .expect("sidecar must print listening 127.0.0.1:<port> immediately");

    // Simulate Chromium/HttpClient opening sockets slightly before sending HTTP headers
    // (previously tripped Winsock inherited non-blocking WSAEWOULDBLOCK -> empty white screen).
    for i in 0..16 {
        let mut s = TcpStream::connect(&addr).unwrap();
        s.set_read_timeout(Some(std::time::Duration::from_secs(3))).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(15));
        s.write_all(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
            .unwrap();
        s.flush().unwrap();
        let mut resp = String::new();
        s.read_to_string(&mut resp).unwrap();
        assert!(
            resp.starts_with("HTTP/1.1 200 OK") && resp.contains("agy-unlock"),
            "delayed request #{i} failed (got {} bytes): {:?}",
            resp.len(),
            &resp[..resp.len().min(80)]
        );
    }

    let _ = child.kill();
    let _ = child.wait();
}

#[test]
fn x86_checkpoint_experiment_override_je_converts_to_jmp_and_survives_rename() {
    // Layout mirrors agy 1.5.30 `config.applyCheckpointExperimentOverride`:
    //   call selectCheckpointExperimentKey (5B)
    //   call rdx (FF D2, 2B)
    //   test al, al (84 C0, 2B)
    //   je short +5 (74 05, 2B) -> skips over `call getConfigFromFeatureProvider` straight to `ret`
    //   call getConfigFromFeatureProvider (5B)
    //   ret (C3, 1B)
    for sym_name in [
        "google3/third_party/jetski/cortex/config/config.applyCheckpointExperimentOverride",
        "google3/third_party/jetski/cortex/config/config.renamedCheckpointExperimentHelper",
    ] {
        // Place helpers first at known offsets inside `.text`:
        // func0 @ +0x00: selectCheckpointExperimentKey (1B ret, padded to 16B)
        // func1 @ +0x10: getConfigFromFeatureProvider (1B ret, padded to 16B)
        // func2 @ +0x20: target function
        let mut body = Vec::new();
        // +0x20: call +0x00 -> rel32 = 0x00 - (0x20 + 5) = -37
        body.push(0xE8);
        body.extend_from_slice(&(-37i32).to_le_bytes());
        // +0x25: call rdx
        body.extend_from_slice(&[0xFF, 0xD2]);
        // +0x27: test al, al
        body.extend_from_slice(&[0x84, 0xC0]);
        // +0x29: je short +5 (target = +0x29 + 2 + 5 = +0x30)
        body.extend_from_slice(&[0x74, 0x05]);
        // +0x2B: call +0x10 -> rel32 = 0x10 - (0x2B + 5) = -32
        body.push(0xE8);
        body.extend_from_slice(&(-32i32).to_le_bytes());
        // +0x30: ret
        body.push(0xC3);

        let elf = build_synthetic_elf64(
            62,
            1,
            &[
                ("google3/third_party/jetski/cortex/config/config.selectCheckpointExperimentKey", vec![0xC3]),
                ("google3/third_party/jetski/cortex/config/config.getConfigFromFeatureProvider[go.shape.*uint8]", vec![0xC3]),
                (sym_name, body),
            ],
        );

        let slices = binary::parse_executable(&elf).unwrap();
        let syms = agy_unlock::gopclntab::GoSymTable::parse(&slices[0], &elf).unwrap();
        let rule = rules::builtin_rules()
            .into_iter()
            .find(|r| r.id == "checkpoint_override_guard")
            .unwrap();
        let res = rules::resolve_rule(&rule, &slices[0], &elf, &syms, 1, true);
        assert!(res.matched, "failed for {sym_name}: {:?}", res.diagnostic);
        assert_eq!(res.hunks.len(), 1);
        assert_eq!(res.hunks[0].orig_bytes, vec![0x74, 0x05]);
        assert_eq!(res.hunks[0].new_bytes, vec![0xEB, 0x05]);
        assert!(res.hunks[0].new_disasm.starts_with("jmp"));
    }
}

#[test]
fn arm64_checkpoint_experiment_override_cbz_converts_to_unconditional_b() {
    // func0 @ +0x00 (4B, padded to 16B): selectCheckpointExperimentKey
    // func1 @ +0x10 (4B, padded to 16B): getConfigFromFeatureProvider
    // func2 @ +0x20:
    //   +0x20: bl -8 words (-> +0x00)
    //   +0x24: blr x8 (0xD63F0100)
    //   +0x28: cbz w0, +2 words (-> +0x30, skips bl at +0x2C)
    //   +0x2C: bl -7 words (-> +0x10)
    //   +0x30: ret (0xD65F03C0)
    let words: Vec<u32> = vec![
        disasm_arm64::encode_bl(-8),
        0xD63F_0100,
        disasm_arm64::encode_cbz(false, 2, 0),
        disasm_arm64::encode_bl(-7),
        0xD65F_03C0,
    ];
    let mut body = Vec::new();
    for w in words {
        body.extend_from_slice(&w.to_le_bytes());
    }
    let ret_word = 0xD65F_03C0u32.to_le_bytes().to_vec();
    let elf = build_synthetic_elf64(
        183,
        4,
        &[
            ("google3/third_party/jetski/cortex/config/config.selectCheckpointExperimentKey", ret_word.clone()),
            ("google3/third_party/jetski/cortex/config/config.getConfigFromFeatureProvider[go.shape.*uint8]", ret_word),
            ("google3/third_party/jetski/cortex/config/config.applyCheckpointExperimentOverride", body),
        ],
    );

    let slices = binary::parse_executable(&elf).unwrap();
    let syms = agy_unlock::gopclntab::GoSymTable::parse(&slices[0], &elf).unwrap();
    let rule = rules::builtin_rules()
        .into_iter()
        .find(|r| r.id == "checkpoint_override_guard")
        .unwrap();
    let res = rules::resolve_rule(&rule, &slices[0], &elf, &syms, 1, true);
    assert!(res.matched, "ARM64 cbz polarity failed: {:?}", res.diagnostic);
    assert_eq!(res.hunks.len(), 1);
    assert_eq!(res.hunks[0].new_bytes, disasm_arm64::encode_b(2).to_le_bytes());
    assert!(res.hunks[0].new_disasm.starts_with("b "));
}

#[test]
fn sidecar_every_setting_endpoint_persists_and_toggles_cleanly() {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpStream;

    with_isolated_home(|home| {
        let shim_prof = home.join("test_profile.ps1");
        fs::write(&shim_prof, "# existing profile\n").unwrap();
        let token = "test-secret-token-043";

        let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_agy-unlock"))
            .args(["sidecar"])
            .env("AGY_UNLOCK_HOME", home)
            .env("AGY_UNLOCK_SHIM_PROFILE", &shim_prof)
            .env("AGY_UNLOCK_NO_DISCOVER", "1")
            .env("ANTIGRAVITY_SIDECAR_WEB_PORT", "0")
            .env("ANTIGRAVITY_SIDECAR_UI_TOKEN", token)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();

        let stdout = child.stdout.take().unwrap();
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        reader.read_line(&mut line).unwrap();
        let addr = line
            .trim()
            .rsplit_once("127.0.0.1:")
            .map(|(_, p)| format!("127.0.0.1:{p}"))
            .expect("sidecar must print listening address");

        let req = |method: &str, path: &str, tok: Option<&str>, body: &str| -> (u16, String) {
            let mut s = TcpStream::connect(&addr).unwrap();
            s.set_read_timeout(Some(std::time::Duration::from_secs(5))).unwrap();
            let tok_hdr = tok
                .map(|t| format!("X-Sidecar-Token: {t}\r\n"))
                .unwrap_or_default();
            let raw = format!(
                "{method} {path} HTTP/1.1\r\nHost: 127.0.0.1\r\n{tok_hdr}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            s.write_all(raw.as_bytes()).unwrap();
            s.flush().unwrap();
            let mut resp = String::new();
            s.read_to_string(&mut resp).unwrap();
            let (head, b) = resp.split_once("\r\n\r\n").unwrap_or((&resp, ""));
            let code: u16 = head
                .lines()
                .next()
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|c| c.parse().ok())
                .unwrap_or(0);
            (code, b.to_string())
        };

        // 1. Logo must be explicit monochrome (no `currentColor` fallback to black on dark tabs).
        let (code, svg) = req("GET", "/logo.svg", None, "");
        assert_eq!(code, 200);
        assert!(svg.contains("<svg") && !svg.contains("currentColor"));

        // 2. Unauthorized POST rejected with 401.
        let (code, _) = req("POST", "/api/status", None, "{}");
        assert_eq!(code, 401);

        // 3. Settings persistence: guard_mode, toast_policy, footer_badge, lang.
        let (code, _) = req(
            "POST",
            "/api/settings",
            Some(token),
            r#"{"guard_mode":"prompt","toast_policy":"always","footer_badge":false,"lang":"en"}"#,
        );
        assert_eq!(code, 200);
        let (code, body) = req("POST", "/api/status", Some(token), "{}");
        assert_eq!(code, 200);
        let st: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(st["guard_mode"], "prompt");
        assert_eq!(st["toast_policy"], "always");
        assert_eq!(st["footer_badge"], false);
        assert_eq!(st["lang"], "en");

        // Flip back to auto / on-change / true / zh.
        let (code, _) = req(
            "POST",
            "/api/settings",
            Some(token),
            r#"{"guard_mode":"auto","toast_policy":"on-change","footer_badge":true,"lang":"zh"}"#,
        );
        assert_eq!(code, 200);
        let (code, body) = req("POST", "/api/status", Some(token), "{}");
        assert_eq!(code, 200);
        let st2: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(st2["guard_mode"], "auto");
        assert_eq!(st2["toast_policy"], "on-change");
        assert_eq!(st2["footer_badge"], true);
        assert_eq!(st2["lang"], "zh");

        // 4. CLI shim toggle ON then OFF preserves user profile content.
        let (code, body) = req("POST", "/api/shim-toggle", Some(token), r#"{"enable":true}"#);
        assert_eq!(code, 200, "shim enable failed: {body}");
        assert!(fs::read_to_string(&shim_prof).unwrap().contains("agy-unlock cli shim"));
        let (code, body) = req("POST", "/api/status", Some(token), "{}");
        assert_eq!(code, 200);
        assert_eq!(serde_json::from_str::<serde_json::Value>(&body).unwrap()["shim_installed"], true);

        let (code, body) = req("POST", "/api/shim-toggle", Some(token), r#"{"enable":false}"#);
        assert_eq!(code, 200, "shim disable failed: {body}");
        let after_prof = fs::read_to_string(&shim_prof).unwrap();
        assert!(after_prof.contains("# existing profile"));
        assert!(!after_prof.contains("agy-unlock cli shim"));

        // 5. Toast preview endpoint returns 200 JSON cleanly.
        let (code, body) = req("POST", "/api/toast-preview", Some(token), "{}");
        assert_eq!(code, 200);
        assert_eq!(serde_json::from_str::<serde_json::Value>(&body).unwrap()["ok"], true);

        // 6. Out-of-bounds custom profile rejected cleanly with 400.
        let (code, _) = req("POST", "/api/apply", Some(token), r#"{"context_limit":1000}"#);
        assert_eq!(code, 400);

        let _ = child.kill();
        let _ = child.wait();
    });
}
