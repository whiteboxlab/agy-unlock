use crate::error::{Result, UnlockError};
use serde::Serialize;
use std::path::Path;

#[derive(Debug, Clone, Serialize)]
pub struct BlockingProcess {
    pub pid: u32,
    pub name: String,
    pub service: Option<String>,
    pub is_ancestor_or_self: bool,
}

/// Non-destructive check verifying whether `path` can currently be opened for writing/replacement.
pub fn probe_writable(path: &Path) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // Requesting write access without truncation fails cleanly with ERROR_SHARING_VIOLATION
        // or ERROR_ACCESS_DENIED when the executable is mapped by a running process.
        std::fs::OpenOptions::new()
            .write(true)
            .share_mode(0)
            .open(path)
            .is_ok()
    }
    #[cfg(not(windows))]
    {
        // On Unix, atomic rename replaces directory entry even while an old inode runs;
        // verify parent directory writability.
        let parent = path.parent().unwrap_or_else(|| Path::new("."));
        let probe = parent.join(format!(".agy-unlock-probe-{}.tmp", std::process::id()));
        match std::fs::File::create(&probe) {
            Ok(_) => {
                let _ = std::fs::remove_file(&probe);
                true
            }
            Err(_) => false,
        }
    }
}

/// Non-destructive check verifying whether `path` can currently be replaced on disk —
/// either by direct write OR via same-directory hot-rename (moving a running Windows `.exe`
/// aside to `.agy-old` while its `SEC_IMAGE` mapping remains untouched, or POSIX `rename()`).
pub fn probe_replaceable(path: &Path) -> bool {
    if probe_writable(path) {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        const DELETE_ACCESS: u32 = 0x0001_0000;
        const SHARE_ALL: u32 = 0x1 | 0x2 | 0x4;
        let can_rename = std::fs::OpenOptions::new()
            .access_mode(DELETE_ACCESS)
            .share_mode(SHARE_ALL)
            .open(path)
            .is_ok();
        if !can_rename {
            return false;
        }
        let parent = path.parent().unwrap_or_else(|| Path::new("."));
        let probe = parent.join(format!(".agy-unlock-probe-{}.tmp", std::process::id()));
        match std::fs::File::create(&probe) {
            Ok(_) => {
                let _ = std::fs::remove_file(&probe);
                true
            }
            Err(_) => false,
        }
    }
    #[cfg(not(windows))]
    {
        false
    }
}

/// Fast liveness check for a recorded PID.
pub fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Foundation::CloseHandle;
        use windows_sys::Win32::System::Threading::{
            GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
        };
        const STILL_ACTIVE: u32 = 259;
        unsafe {
            let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if h.is_null() {
                return false;
            }
            let mut code: u32 = 0;
            let ok = GetExitCodeProcess(h, &mut code);
            CloseHandle(h);
            ok != 0 && code == STILL_ACTIVE
        }
    }
    #[cfg(not(windows))]
    {
        std::process::Command::new("kill")
            .args(["-0", &pid.to_string()])
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false)
    }
}

/// Identify running processes currently locking or backed by `path`.
/// Uses the Windows Restart Manager API (`RmGetList`) with ToolHelp ancestor detection.
pub fn find_locking_processes(path: &Path) -> Vec<BlockingProcess> {
    #[cfg(windows)]
    {
        win_find_locking_processes(path)
    }
    #[cfg(not(windows))]
    {
        unix_find_locking_processes(path)
    }
}

/// Explicitly terminate blocking processes when the user passes `--kill`.
/// Protects the current process and its ancestor chain (so an IDE-hosted terminal or agent cannot
/// accidentally kill itself mid-command unless `--force-kill-self` is also supplied).
pub fn terminate_blockers(blockers: &[BlockingProcess], force_kill_self: bool) -> Result<()> {
    let self_pid = std::process::id();
    let protected: Vec<_> = blockers
        .iter()
        .filter(|b| b.is_ancestor_or_self && (!force_kill_self || b.pid == self_pid))
        .collect();
    if !protected.is_empty() {
        let names = protected
            .iter()
            .map(|p| format!("{} (PID {})", p.name, p.pid))
            .collect::<Vec<_>>()
            .join(", ");
        return Err(UnlockError::FileLocked(format!(
            "refusing to kill ancestor/current process(es) {names}; close Antigravity and run agy-unlock from an external terminal (or use --defer)"
        )));
    }

    for b in blockers {
        if b.pid == self_pid {
            continue;
        }
        terminate_pid(b.pid)?;
    }
    Ok(())
}

#[cfg(windows)]
pub(crate) fn terminate_pid(pid: u32) -> Result<()> {
    use windows_sys::Win32::Foundation::CloseHandle;
    use windows_sys::Win32::System::Threading::{
        OpenProcess, TerminateProcess, WaitForSingleObject, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
    };
    unsafe {
        let handle = OpenProcess(PROCESS_TERMINATE | PROCESS_SYNCHRONIZE, 0, pid);
        if handle.is_null() {
            return Err(UnlockError::FileLocked(format!(
                "cannot open PID {pid} to terminate: {}",
                std::io::Error::last_os_error()
            )));
        }
        let ok = TerminateProcess(handle, 1);
        if ok != 0 {
            WaitForSingleObject(handle, 3000);
        }
        CloseHandle(handle);
        if ok == 0 {
            return Err(UnlockError::FileLocked(format!(
                "failed terminating PID {pid}: {}",
                std::io::Error::last_os_error()
            )));
        }
    }
    Ok(())
}

#[cfg(not(windows))]
pub(crate) fn terminate_pid(pid: u32) -> Result<()> {
    let status = std::process::Command::new("kill")
        .args(["-TERM", &pid.to_string()])
        .status()?;
    if !status.success() {
        return Err(UnlockError::FileLocked(format!(
            "failed sending SIGTERM to PID {pid}"
        )));
    }
    Ok(())
}

#[cfg(windows)]
fn win_find_locking_processes(path: &Path) -> Vec<BlockingProcess> {
    use std::collections::HashSet;
    use std::ffi::c_void;
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Foundation::{FreeLibrary, ERROR_MORE_DATA, FILETIME};
    use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct RmUniqueProcess {
        dw_process_id: u32,
        process_start_time: FILETIME,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct RmProcessInfo {
        process: RmUniqueProcess,
        str_app_name: [u16; 256],
        str_service_short_name: [u16; 64],
        application_type: u32,
        app_status: u32,
        ts_session_id: u32,
        b_restartable: i32,
    }

    type FnRmStartSession = unsafe extern "system" fn(*mut u32, u32, *mut u16) -> u32;
    type FnRmRegisterResources = unsafe extern "system" fn(
        u32,
        u32,
        *const *const u16,
        u32,
        *const c_void,
        u32,
        *const *const u16,
    ) -> u32;
    type FnRmGetList =
        unsafe extern "system" fn(u32, *mut u32, *mut u32, *mut RmProcessInfo, *mut u32) -> u32;
    type FnRmEndSession = unsafe extern "system" fn(u32) -> u32;

    let ancestors = win_ancestor_pids();
    let mut found = Vec::new();
    let mut seen = HashSet::new();

    // Load rstrtmgr.dll lazily so static CRT binaries never fail startup (0xC0000142) in minimal environments.
    unsafe {
        let dll_name: Vec<u16> = "rstrtmgr.dll\0".encode_utf16().collect();
        let hmod = LoadLibraryW(dll_name.as_ptr());
        if !hmod.is_null() {
            let p_start = GetProcAddress(hmod, b"RmStartSession\0".as_ptr());
            let p_reg = GetProcAddress(hmod, b"RmRegisterResources\0".as_ptr());
            let p_list = GetProcAddress(hmod, b"RmGetList\0".as_ptr());
            let p_end = GetProcAddress(hmod, b"RmEndSession\0".as_ptr());
            if let (Some(f_start), Some(f_reg), Some(f_list), Some(f_end)) =
                (p_start, p_reg, p_list, p_end)
            {
                let rm_start: FnRmStartSession = std::mem::transmute(f_start);
                let rm_reg: FnRmRegisterResources = std::mem::transmute(f_reg);
                let rm_list: FnRmGetList = std::mem::transmute(f_list);
                let rm_end: FnRmEndSession = std::mem::transmute(f_end);

                let mut session: u32 = 0;
                let mut session_key = [0u16; 64];
                if rm_start(&mut session, 0, session_key.as_mut_ptr()) == 0 {
                    let wide: Vec<u16> = path.as_os_str().encode_wide().chain(Some(0)).collect();
                    let ptrs = [wide.as_ptr()];
                    if rm_reg(session, 1, ptrs.as_ptr(), 0, std::ptr::null(), 0, std::ptr::null())
                        == 0
                    {
                        let mut needed: u32 = 0;
                        let mut count: u32 = 16;
                        let mut reboot: u32 = 0;
                        let mut infos: Vec<RmProcessInfo> =
                            vec![std::mem::zeroed(); count as usize];
                        let mut rc =
                            rm_list(session, &mut needed, &mut count, infos.as_mut_ptr(), &mut reboot);
                        if rc == ERROR_MORE_DATA && needed > 0 {
                            count = needed;
                            infos.resize(count as usize, std::mem::zeroed());
                            rc = rm_list(
                                session,
                                &mut needed,
                                &mut count,
                                infos.as_mut_ptr(),
                                &mut reboot,
                            );
                        }
                        if rc == 0 {
                            for info in infos.iter().take(count as usize) {
                                let pid = info.process.dw_process_id;
                                if pid == 0 || !seen.insert(pid) {
                                    continue;
                                }
                                let name = utf16_z_to_string(&info.str_app_name);
                                let svc = utf16_z_to_string(&info.str_service_short_name);
                                found.push(BlockingProcess {
                                    pid,
                                    name: if name.is_empty() {
                                        format!("pid-{pid}")
                                    } else {
                                        name
                                    },
                                    service: if svc.is_empty() { None } else { Some(svc) },
                                    is_ancestor_or_self: ancestors.contains(&pid),
                                });
                            }
                        }
                    }
                    rm_end(session);
                }
            }
            FreeLibrary(hmod);
        }
    }

    // Always merge with ToolHelp scan so mapped executable images and child daemons (e.g.
    // `multicall schedule`) are reported even when Restart Manager omits them.
    let target_norm = crate::journal::normalize_key_path(path);
    let target_name = path
        .file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_default();
    let mut name_fallback = Vec::new();
    for (pid, name, full_path) in win_enumerate_processes() {
        if seen.contains(&pid) {
            continue;
        }
        match full_path.as_deref() {
            Some(fp) => {
                if crate::journal::normalize_key_path(Path::new(fp)) == target_norm {
                    seen.insert(pid);
                    found.push(BlockingProcess {
                        pid,
                        name,
                        service: None,
                        is_ancestor_or_self: ancestors.contains(&pid),
                    });
                }
            }
            None if !target_name.is_empty() && name.eq_ignore_ascii_case(&target_name) => {
                name_fallback.push((pid, name));
            }
            None => {}
        }
    }
    if found.is_empty() && !probe_writable(path) {
        for (pid, name) in name_fallback {
            if seen.insert(pid) {
                found.push(BlockingProcess {
                    pid,
                    name,
                    service: None,
                    is_ancestor_or_self: ancestors.contains(&pid),
                });
            }
        }
    }

    found.sort_by_key(|b| b.pid);
    found
}

#[cfg(windows)]
pub(crate) fn win_ancestor_pids() -> std::collections::HashSet<u32> {
    use std::collections::{HashMap, HashSet};
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };

    let mut parent_map = HashMap::new();
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap != INVALID_HANDLE_VALUE && !snap.is_null() {
            let mut entry: PROCESSENTRY32W = std::mem::zeroed();
            entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
            if Process32FirstW(snap, &mut entry) != 0 {
                loop {
                    parent_map.insert(entry.th32ProcessID, entry.th32ParentProcessID);
                    if Process32NextW(snap, &mut entry) == 0 {
                        break;
                    }
                }
            }
            CloseHandle(snap);
        }
    }
    let mut out = HashSet::new();
    let mut cur = std::process::id();
    for _ in 0..64 {
        if cur == 0 || !out.insert(cur) {
            break;
        }
        cur = match parent_map.get(&cur) {
            Some(&p) => p,
            None => break,
        };
    }
    out
}

#[cfg(windows)]
pub(crate) fn win_enumerate_processes() -> Vec<(u32, String, Option<String>)> {
    use windows_sys::Win32::Foundation::{CloseHandle, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    use windows_sys::Win32::System::Threading::{
        OpenProcess, QueryFullProcessImageNameW, PROCESS_QUERY_LIMITED_INFORMATION,
    };

    let mut out = Vec::new();
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE || snap.is_null() {
            return out;
        }
        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        if Process32FirstW(snap, &mut entry) != 0 {
            loop {
                let pid = entry.th32ProcessID;
                let name = utf16_z_to_string(&entry.szExeFile);
                let mut full = None;
                let h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
                if !h.is_null() {
                    let mut buf = [0u16; 1024];
                    let mut len = buf.len() as u32;
                    if QueryFullProcessImageNameW(h, 0, buf.as_mut_ptr(), &mut len) != 0 {
                        full = Some(String::from_utf16_lossy(&buf[..len as usize]));
                    }
                    CloseHandle(h);
                }
                out.push((pid, name, full));
                if Process32NextW(snap, &mut entry) == 0 {
                    break;
                }
            }
        }
        CloseHandle(snap);
    }
    out
}

#[cfg(windows)]
fn utf16_z_to_string(slice: &[u16]) -> String {
    let end = slice.iter().position(|&c| c == 0).unwrap_or(slice.len());
    String::from_utf16_lossy(&slice[..end])
}

#[cfg(not(windows))]
fn unix_find_locking_processes(path: &Path) -> Vec<BlockingProcess> {
    let Ok(out) = std::process::Command::new("lsof")
        .args(["-F", "pcn"])
        .arg(path)
        .output()
    else {
        return vec![];
    };
    if !out.status.success() {
        return vec![];
    }
    let self_pid = std::process::id();
    let text = String::from_utf8_lossy(&out.stdout);
    let mut res = Vec::new();
    let mut cur_pid: Option<u32> = None;
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix('p') {
            cur_pid = rest.parse().ok();
        } else if let Some(rest) = line.strip_prefix('c') {
            if let Some(pid) = cur_pid.take() {
                res.push(BlockingProcess {
                    pid,
                    name: rest.to_string(),
                    service: None,
                    is_ancestor_or_self: pid == self_pid,
                });
            }
        }
    }
    res
}
