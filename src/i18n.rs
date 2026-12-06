use crate::rules::PatchProfile;
use std::sync::atomic::{AtomicU8, Ordering};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lang {
    En,
    Zh,
}

// 0 = auto/unset, 1 = En, 2 = Zh
static LANG_STATE: AtomicU8 = AtomicU8::new(0);

pub fn init(explicit: Option<Lang>) {
    let resolved = explicit.unwrap_or_else(detect_system_lang);
    LANG_STATE.store(
        match resolved {
            Lang::En => 1,
            Lang::Zh => 2,
        },
        Ordering::Relaxed,
    );
}

pub fn current() -> Lang {
    match LANG_STATE.load(Ordering::Relaxed) {
        1 => Lang::En,
        2 => Lang::Zh,
        _ => {
            let d = detect_system_lang();
            init(Some(d));
            d
        }
    }
}

pub fn is_zh() -> bool {
    current() == Lang::Zh
}

#[inline]
pub fn t<'a>(zh: &'a str, en: &'a str) -> &'a str {
    if is_zh() {
        zh
    } else {
        en
    }
}

fn detect_system_lang() -> Lang {
    for key in ["AGY_UNLOCK_LANG", "LC_ALL", "LC_MESSAGES", "LANG"] {
        if let Ok(val) = std::env::var(key) {
            let low = val.trim().to_ascii_lowercase();
            if low.starts_with("zh") {
                return Lang::Zh;
            }
            if low.starts_with("en") || low == "c" || low == "posix" {
                return Lang::En;
            }
        }
    }
    #[cfg(windows)]
    {
        if win_is_chinese_ui() {
            return Lang::Zh;
        }
    }
    Lang::En
}

#[cfg(windows)]
fn win_is_chinese_ui() -> bool {
    use windows_sys::Win32::Foundation::FreeLibrary;
    use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
    unsafe {
        let name: Vec<u16> = "kernel32.dll\0".encode_utf16().collect();
        let h = LoadLibraryW(name.as_ptr());
        if h.is_null() {
            return false;
        }
        let res = if let Some(sym) = GetProcAddress(h, b"GetUserDefaultUILanguage\0".as_ptr()) {
            let f: unsafe extern "system" fn() -> u16 = std::mem::transmute(sym);
            (f() & 0x03FF) == 0x04 // LANG_CHINESE
        } else {
            false
        };
        FreeLibrary(h);
        res
    }
}

pub fn fmt_tokens(v: u64) -> String {
    if v >= 1_000_000 && v % 1_000_000 == 0 {
        format!("{}M", v / 1_000_000)
    } else if v % 1024 == 0 && matches!(v / 1024, 32 | 64 | 96 | 128 | 192 | 256 | 384 | 512) {
        format!("{}K", v / 1024)
    } else if v >= 1000 && v % 1000 == 0 {
        format!("{}K", v / 1000)
    } else {
        v.to_string()
    }
}

pub fn fmt_bytes(v: u64) -> String {
    const MIB: u64 = 1024 * 1024;
    const KIB: u64 = 1024;
    if v >= MIB && v % MIB == 0 {
        format!("{} MiB", v / MIB)
    } else if v >= KIB && v % KIB == 0 {
        format!("{} KiB", v / KIB)
    } else if v >= 1000 && v % 1000 == 0 {
        format!("{} KB", v / 1000)
    } else {
        format!("{v} B")
    }
}

pub fn fmt_profile_brief(p: &PatchProfile) -> String {
    let mut parts = Vec::new();
    if let Some(c) = p.context_limit {
        parts.push(if is_zh() {
            format!("上下文 {}", fmt_tokens(c))
        } else {
            format!("context {}", fmt_tokens(c))
        });
    }
    if let Some(rf) = p.rule_file_bytes {
        parts.push(if is_zh() {
            format!("单规则 {}", fmt_bytes(rf))
        } else {
            format!("rule file {}", fmt_bytes(rf))
        });
    }
    if let Some(rb) = p.rules_budget {
        parts.push(if is_zh() {
            format!("规则预算 {}", fmt_tokens(rb))
        } else {
            format!("rules budget {}", fmt_tokens(rb))
        });
    }
    if let Some(wf) = p.workflow_file_bytes {
        parts.push(if is_zh() {
            format!("workflow {}", fmt_bytes(wf))
        } else {
            format!("workflow {}", fmt_bytes(wf))
        });
    }
    if let Some(cb) = p.customizations_budget {
        parts.push(if is_zh() {
            format!("扩展预算 {}", fmt_tokens(cb))
        } else {
            format!("customizations {}", fmt_tokens(cb))
        });
    }
    if parts.is_empty() {
        t("原版默认", "stock").to_string()
    } else {
        parts.join(" · ")
    }
}

pub fn friendly_target_name(path: &str) -> String {
    let fname = std::path::Path::new(path)
        .file_name()
        .map(|s| s.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    if fname.starts_with("language_server") {
        t("Antigravity 桌面端", "Antigravity Desktop").to_string()
    } else if fname == "agy" || fname == "agy.exe" {
        "Antigravity CLI (agy)".to_string()
    } else {
        std::path::Path::new(path)
            .file_name()
            .map(|s| s.to_string_lossy().into_owned())
            .unwrap_or_else(|| path.to_string())
    }
}
