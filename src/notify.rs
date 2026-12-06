use serde::{Deserialize, Serialize};

/// Controls when the startup sidecar emits a silent non-blocking OS toast notification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum NotifyPolicy {
    /// Show once each time a newly patched build or preset launches (default — zero daily spam).
    OnChange,
    /// Show a quiet toast on every Antigravity launch confirming active limits.
    Always,
    /// Never show active-status toasts (still prompts when an update overwrites the patch).
    Off,
}

impl Default for NotifyPolicy {
    fn default() -> Self {
        NotifyPolicy::OnChange
    }
}

impl NotifyPolicy {
    pub fn as_str(self) -> &'static str {
        match self {
            NotifyPolicy::OnChange => "on-change",
            NotifyPolicy::Always => "always",
            NotifyPolicy::Off => "off",
        }
    }
}

/// Emit a silent, non-blocking, focus-preserving OS toast notification.
/// Returns `true` if dispatched to the OS notification system, `false` in headless environments.
pub fn show_toast(title: &str, body: &str) -> bool {
    #[cfg(windows)]
    {
        win_show_toast(title, body, 4500)
    }
    #[cfg(target_os = "macos")]
    {
        mac_show_toast(title, body)
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        linux_show_toast(title, body)
    }
}

/// Helper copying a Rust `&str` into a fixed-size UTF-16 buffer with guaranteed NUL terminator.
#[cfg(any(windows, test))]
pub fn copy_utf16_z(dst: &mut [u16], text: &str) {
    dst.fill(0);
    if dst.is_empty() {
        return;
    }
    let limit = dst.len() - 1;
    let mut i = 0usize;
    for ch in text.chars() {
        let mut buf = [0u16; 2];
        let enc = ch.encode_utf16(&mut buf);
        if i + enc.len() > limit {
            break;
        }
        dst[i..i + enc.len()].copy_from_slice(enc);
        i += enc.len();
    }
    dst[i] = 0;
}

/// Lazily load `user32.dll` and `shell32.dll` so static-CRT binaries NEVER fail startup
/// (`0xC0000142`) inside headless or sandboxed subshells without a desktop heap.
#[cfg(windows)]
fn win_show_toast(title: &str, body: &str, hold_ms: u64) -> bool {
    use std::ffi::c_void;
    use std::mem::size_of;
    use std::time::Duration;
    use windows_sys::Win32::Foundation::{FreeLibrary, HINSTANCE, HWND};
    use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};
    use windows_sys::Win32::UI::Shell::{
        NIF_ICON, NIF_INFO, NIF_TIP, NIIF_INFO, NIIF_NOSOUND, NIIF_RESPECT_QUIET_TIME, NIM_ADD,
        NIM_DELETE, NOTIFYICONDATAW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{HICON, HMENU, HWND_MESSAGE, IDI_APPLICATION};

    type FnCreateWindowExW = unsafe extern "system" fn(
        u32,
        *const u16,
        *const u16,
        u32,
        i32,
        i32,
        i32,
        i32,
        HWND,
        HMENU,
        HINSTANCE,
        *const c_void,
    ) -> HWND;
    type FnDestroyWindow = unsafe extern "system" fn(HWND) -> i32;
    type FnLoadIconW = unsafe extern "system" fn(HINSTANCE, *const u16) -> HICON;
    type FnShellNotifyIconW = unsafe extern "system" fn(u32, *const NOTIFYICONDATAW) -> i32;

    unsafe {
        let u32_name: Vec<u16> = "user32.dll\0".encode_utf16().collect();
        let s32_name: Vec<u16> = "shell32.dll\0".encode_utf16().collect();
        let hu = LoadLibraryW(u32_name.as_ptr());
        if hu.is_null() {
            return false;
        }
        let hs = LoadLibraryW(s32_name.as_ptr());
        if hs.is_null() {
            FreeLibrary(hu);
            return false;
        }

        let dispatched = (|| -> bool {
            let Some(p_cw) = GetProcAddress(hu, b"CreateWindowExW\0".as_ptr()) else {
                return false;
            };
            let Some(p_dw) = GetProcAddress(hu, b"DestroyWindow\0".as_ptr()) else {
                return false;
            };
            let Some(p_li) = GetProcAddress(hu, b"LoadIconW\0".as_ptr()) else {
                return false;
            };
            let Some(p_sn) = GetProcAddress(hs, b"Shell_NotifyIconW\0".as_ptr()) else {
                return false;
            };

            let create_window: FnCreateWindowExW = std::mem::transmute(p_cw);
            let destroy_window: FnDestroyWindow = std::mem::transmute(p_dw);
            let load_icon: FnLoadIconW = std::mem::transmute(p_li);
            let shell_notify: FnShellNotifyIconW = std::mem::transmute(p_sn);

            let cls: Vec<u16> = "STATIC\0".encode_utf16().collect();
            let empty: [u16; 1] = [0];
            let hwnd = create_window(
                0,
                cls.as_ptr(),
                empty.as_ptr(),
                0,
                0,
                0,
                0,
                0,
                HWND_MESSAGE,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null(),
            );
            if hwnd.is_null() {
                return false;
            }

            let mut nid: NOTIFYICONDATAW = std::mem::zeroed();
            nid.cbSize = size_of::<NOTIFYICONDATAW>() as u32;
            nid.hWnd = hwnd;
            nid.uID = 0xA671;
            nid.uFlags = NIF_ICON | NIF_TIP | NIF_INFO;
            nid.hIcon = load_icon(std::ptr::null_mut(), IDI_APPLICATION);
            copy_utf16_z(&mut nid.szTip, "agy-unlock");
            copy_utf16_z(&mut nid.szInfoTitle, title);
            copy_utf16_z(&mut nid.szInfo, body);
            nid.dwInfoFlags = NIIF_INFO | NIIF_NOSOUND | NIIF_RESPECT_QUIET_TIME;

            let ok = shell_notify(NIM_ADD, &nid) != 0;
            if ok {
                // Keep the temporary message-only owner alive briefly so Windows 10/11 renders the
                // toast banner cleanly, then remove the tray icon leaving zero residue.
                std::thread::sleep(Duration::from_millis(hold_ms));
                let _ = shell_notify(NIM_DELETE, &nid);
            }
            let _ = destroy_window(hwnd);
            ok
        })();

        FreeLibrary(hs);
        FreeLibrary(hu);
        dispatched
    }
}

#[cfg(target_os = "macos")]
fn mac_show_toast(title: &str, body: &str) -> bool {
    let esc = |s: &str| s.replace('\\', "\\\\").replace('"', "\\\"").replace('\n', " ");
    let script = format!(
        "display notification \"{}\" with title \"{}\"",
        esc(body),
        esc(title)
    );
    std::process::Command::new("osascript")
        .args(["-e", &script])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}

#[cfg(all(unix, not(target_os = "macos")))]
fn linux_show_toast(title: &str, body: &str) -> bool {
    std::process::Command::new("notify-send")
        .args(["-a", "agy-unlock", "-t", "4500", title, body])
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false)
}
