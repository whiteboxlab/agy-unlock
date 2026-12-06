use crate::error::{Result, UnlockError};
use crate::journal;
use serde::Serialize;
use std::fs;
use std::path::PathBuf;
use std::process::Command;

#[derive(Debug, Clone, Serialize)]
pub struct ServiceStatus {
    pub platform: String,
    pub backend: String,
    pub name: String,
    pub installed: bool,
    pub executable: Option<String>,
    pub interval_minutes: Option<u32>,
    pub detail: String,
}

#[cfg(windows)]
const WIN_TASK_NAME: &str = "AgyUnlockAutoHeal";
#[cfg(target_os = "macos")]
const MAC_LABEL: &str = "dev.whiteboxlab.agy-unlock";
#[cfg(all(unix, not(target_os = "macos")))]
const LINUX_UNIT: &str = "agy-unlock";

pub fn install(interval_minutes: u32, include_stock: bool) -> Result<ServiceStatus> {
    if !(1..=1440).contains(&interval_minutes) {
        return Err(UnlockError::Service(format!(
            "interval_minutes must be in 1..=1440, got {interval_minutes}"
        )));
    }
    let exe = std::env::current_exe()
        .map_err(|e| UnlockError::Service(format!("cannot locate current executable: {e}")))?;

    #[cfg(windows)]
    {
        win_install(&exe, interval_minutes, include_stock)
    }
    #[cfg(target_os = "macos")]
    {
        mac_install(&exe, interval_minutes, include_stock)
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        linux_install(&exe, interval_minutes, include_stock)
    }
}

pub fn uninstall() -> Result<ServiceStatus> {
    #[cfg(windows)]
    {
        win_uninstall()
    }
    #[cfg(target_os = "macos")]
    {
        mac_uninstall()
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        linux_uninstall()
    }
}

pub fn status() -> Result<ServiceStatus> {
    #[cfg(windows)]
    {
        win_status()
    }
    #[cfg(target_os = "macos")]
    {
        mac_status()
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        linux_status()
    }
}

#[cfg(windows)]
fn vbs_launcher_path() -> Result<PathBuf> {
    Ok(journal::state_dir()?.join("auto-heal.vbs"))
}

#[cfg(windows)]
fn win_install(exe: &std::path::Path, interval_minutes: u32, include_stock: bool) -> Result<ServiceStatus> {
    let dir = journal::state_dir()?;
    fs::create_dir_all(&dir)?;

    let exe_str = exe.to_string_lossy().replace('"', "\"\"");
    let stock_flag = if include_stock { " --include-stock" } else { "" };
    let vbs_content = format!(
        "Set sh = CreateObject(\"WScript.Shell\")\r\n\
         sh.Run \"\"\"{exe_str}\"\" watch --once --quiet{stock_flag}\", 0, False\r\n"
    );
    let vbs_path = vbs_launcher_path()?;
    fs::write(&vbs_path, vbs_content)?;

    let vbs_xml = escape_xml(&vbs_path.to_string_lossy());
    let xml = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-16\"?>\r\n\
<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">\r\n\
  <RegistrationInfo>\r\n\
    <Description>agy-unlock silent auto-heal watcher (re-applies saved profile after Antigravity updates when idle)</Description>\r\n\
  </RegistrationInfo>\r\n\
  <Triggers>\r\n\
    <LogonTrigger>\r\n\
      <Enabled>true</Enabled>\r\n\
      <Delay>PT20S</Delay>\r\n\
    </LogonTrigger>\r\n\
    <TimeTrigger>\r\n\
      <Repetition>\r\n\
        <Interval>PT{interval_minutes}M</Interval>\r\n\
        <StopAtDurationEnd>false</StopAtDurationEnd>\r\n\
      </Repetition>\r\n\
      <StartBoundary>2026-01-01T00:00:00</StartBoundary>\r\n\
      <Enabled>true</Enabled>\r\n\
    </TimeTrigger>\r\n\
  </Triggers>\r\n\
  <Principals>\r\n\
    <Principal id=\"Author\">\r\n\
      <LogonType>InteractiveToken</LogonType>\r\n\
      <RunLevel>LeastPrivilege</RunLevel>\r\n\
    </Principal>\r\n\
  </Principals>\r\n\
  <Settings>\r\n\
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>\r\n\
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>\r\n\
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>\r\n\
    <StartWhenAvailable>true</StartWhenAvailable>\r\n\
    <Hidden>true</Hidden>\r\n\
    <ExecutionTimeLimit>PT5M</ExecutionTimeLimit>\r\n\
  </Settings>\r\n\
  <Actions Context=\"Author\">\r\n\
    <Exec>\r\n\
      <Command>wscript.exe</Command>\r\n\
      <Arguments>//B //Nologo &quot;{vbs_xml}&quot;</Arguments>\r\n\
    </Exec>\r\n\
  </Actions>\r\n\
</Task>\r\n"
    );

    let xml_path = dir.join(format!("task-{}.xml", std::process::id()));
    let mut utf16 = Vec::with_capacity(2 + xml.len() * 2);
    utf16.extend_from_slice(&[0xFF, 0xFE]);
    for u in xml.encode_utf16() {
        utf16.extend_from_slice(&u.to_le_bytes());
    }
    fs::write(&xml_path, utf16)?;

    let out = Command::new("schtasks")
        .args(["/Create", "/TN", WIN_TASK_NAME, "/XML"])
        .arg(&xml_path)
        .arg("/F")
        .output();
    let _ = fs::remove_file(&xml_path);

    let out = out.map_err(|e| UnlockError::Service(format!("failed running schtasks: {e}")))?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        let stdout = String::from_utf8_lossy(&out.stdout);
        return Err(UnlockError::Service(format!(
            "schtasks /Create failed: {} {}",
            stdout.trim(),
            stderr.trim()
        )));
    }

    Ok(ServiceStatus {
        platform: "windows".into(),
        backend: "Task Scheduler (silent wscript)".into(),
        name: WIN_TASK_NAME.into(),
        installed: true,
        executable: Some(exe.to_string_lossy().into_owned()),
        interval_minutes: Some(interval_minutes),
        detail: format!("installed logon + every {interval_minutes}m hidden task"),
    })
}

#[cfg(windows)]
fn win_uninstall() -> Result<ServiceStatus> {
    let out = Command::new("schtasks")
        .args(["/Delete", "/TN", WIN_TASK_NAME, "/F"])
        .output()
        .map_err(|e| UnlockError::Service(format!("failed running schtasks: {e}")))?;
    if let Ok(vbs) = vbs_launcher_path() {
        let _ = fs::remove_file(vbs);
    }
    let detail = if out.status.success() {
        "removed scheduled task and hidden launcher".into()
    } else {
        "task was not installed (cleaned launcher if present)".into()
    };
    Ok(ServiceStatus {
        platform: "windows".into(),
        backend: "Task Scheduler".into(),
        name: WIN_TASK_NAME.into(),
        installed: false,
        executable: None,
        interval_minutes: None,
        detail,
    })
}

#[cfg(windows)]
fn win_status() -> Result<ServiceStatus> {
    let out = Command::new("schtasks")
        .args(["/Query", "/TN", WIN_TASK_NAME, "/FO", "LIST"])
        .output()
        .map_err(|e| UnlockError::Service(format!("failed querying schtasks: {e}")))?;
    let installed = out.status.success();
    let vbs_exists = vbs_launcher_path().map(|p| p.exists()).unwrap_or(false);
    let detail = if installed {
        if vbs_exists {
            "active (scheduled task + hidden launcher present)".into()
        } else {
            "warning: scheduled task exists, but auto-heal.vbs is missing (re-run `service install`)".into()
        }
    } else {
        "not installed".into()
    };
    Ok(ServiceStatus {
        platform: "windows".into(),
        backend: "Task Scheduler".into(),
        name: WIN_TASK_NAME.into(),
        installed,
        executable: None,
        interval_minutes: None,
        detail,
    })
}

#[cfg(target_os = "macos")]
fn mac_plist_path() -> Result<PathBuf> {
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or_else(|| UnlockError::Service("HOME not set".into()))?;
    Ok(home
        .join("Library")
        .join("LaunchAgents")
        .join(format!("{MAC_LABEL}.plist")))
}

#[cfg(target_os = "macos")]
fn mac_install(exe: &std::path::Path, interval_minutes: u32, include_stock: bool) -> Result<ServiceStatus> {
    let plist_path = mac_plist_path()?;
    if let Some(parent) = plist_path.parent() {
        fs::create_dir_all(parent)?;
    }
    let mut args_xml = format!(
        "    <string>{}</string>\n    <string>watch</string>\n    <string>--once</string>\n    <string>--quiet</string>\n",
        escape_xml(&exe.to_string_lossy())
    );
    if include_stock {
        args_xml.push_str("    <string>--include-stock</string>\n");
    }
    let secs = interval_minutes * 60;
    let plist = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
<!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\">\n\
<plist version=\"1.0\">\n\
<dict>\n\
  <key>Label</key>\n\
  <string>{MAC_LABEL}</string>\n\
  <key>ProgramArguments</key>\n\
  <array>\n{args_xml}  </array>\n\
  <key>RunAtLoad</key>\n\
  <true/>\n\
  <key>StartInterval</key>\n\
  <integer>{secs}</integer>\n\
</dict>\n\
</plist>\n"
    );
    fs::write(&plist_path, plist)?;
    let _ = Command::new("launchctl")
        .args(["unload"])
        .arg(&plist_path)
        .output();
    let out = Command::new("launchctl")
        .args(["load", "-w"])
        .arg(&plist_path)
        .output()
        .map_err(|e| UnlockError::Service(format!("launchctl load failed: {e}")))?;
    if !out.status.success() {
        return Err(UnlockError::Service(format!(
            "launchctl load exited {}: {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(ServiceStatus {
        platform: "macos".into(),
        backend: "launchd LaunchAgent".into(),
        name: MAC_LABEL.into(),
        installed: true,
        executable: Some(exe.to_string_lossy().into_owned()),
        interval_minutes: Some(interval_minutes),
        detail: format!("loaded {}", plist_path.display()),
    })
}

#[cfg(target_os = "macos")]
fn mac_uninstall() -> Result<ServiceStatus> {
    let plist_path = mac_plist_path()?;
    if plist_path.exists() {
        let _ = Command::new("launchctl")
            .args(["unload", "-w"])
            .arg(&plist_path)
            .output();
        fs::remove_file(&plist_path)?;
    }
    Ok(ServiceStatus {
        platform: "macos".into(),
        backend: "launchd LaunchAgent".into(),
        name: MAC_LABEL.into(),
        installed: false,
        executable: None,
        interval_minutes: None,
        detail: "unloaded and removed plist".into(),
    })
}

#[cfg(target_os = "macos")]
fn mac_status() -> Result<ServiceStatus> {
    let plist_path = mac_plist_path()?;
    let installed = plist_path.exists();
    Ok(ServiceStatus {
        platform: "macos".into(),
        backend: "launchd LaunchAgent".into(),
        name: MAC_LABEL.into(),
        installed,
        executable: None,
        interval_minutes: None,
        detail: if installed {
            format!("installed at {}", plist_path.display())
        } else {
            "not installed".into()
        },
    })
}

#[cfg(all(unix, not(target_os = "macos")))]
fn linux_unit_dir() -> Result<PathBuf> {
    let home = std::env::var_os("HOME")
        .map(PathBuf::from)
        .ok_or_else(|| UnlockError::Service("HOME not set".into()))?;
    Ok(home.join(".config").join("systemd").join("user"))
}

#[cfg(all(unix, not(target_os = "macos")))]
fn linux_install(exe: &std::path::Path, interval_minutes: u32, include_stock: bool) -> Result<ServiceStatus> {
    let dir = linux_unit_dir()?;
    fs::create_dir_all(&dir)?;
    let stock_flag = if include_stock { " --include-stock" } else { "" };
    let svc = format!(
        "[Unit]\nDescription=agy-unlock auto-heal watcher\n\n\
         [Service]\nType=oneshot\nExecStart=\"{}\" watch --once --quiet{stock_flag}\n",
        exe.display()
    );
    let timer = format!(
        "[Unit]\nDescription=agy-unlock periodic auto-heal timer\n\n\
         [Timer]\nOnStartupSec=30s\nOnUnitActiveSec={interval_minutes}m\nPersistent=true\n\n\
         [Install]\nWantedBy=timers.target\n"
    );
    fs::write(dir.join(format!("{LINUX_UNIT}.service")), svc)?;
    fs::write(dir.join(format!("{LINUX_UNIT}.timer")), timer)?;
    let _ = Command::new("systemctl")
        .args(["--user", "daemon-reload"])
        .output();
    let out = Command::new("systemctl")
        .args(["--user", "enable", "--now", &format!("{LINUX_UNIT}.timer")])
        .output()
        .map_err(|e| UnlockError::Service(format!("systemctl failed: {e}")))?;
    if !out.status.success() {
        return Err(UnlockError::Service(format!(
            "systemctl enable exited {}: {}",
            out.status,
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    Ok(ServiceStatus {
        platform: "linux".into(),
        backend: "systemd --user timer".into(),
        name: format!("{LINUX_UNIT}.timer"),
        installed: true,
        executable: Some(exe.to_string_lossy().into_owned()),
        interval_minutes: Some(interval_minutes),
        detail: format!("enabled every {interval_minutes}m"),
    })
}

#[cfg(all(unix, not(target_os = "macos")))]
fn linux_uninstall() -> Result<ServiceStatus> {
    let dir = linux_unit_dir()?;
    let _ = Command::new("systemctl")
        .args(["--user", "disable", "--now", &format!("{LINUX_UNIT}.timer")])
        .output();
    let _ = fs::remove_file(dir.join(format!("{LINUX_UNIT}.timer")));
    let _ = fs::remove_file(dir.join(format!("{LINUX_UNIT}.service")));
    let _ = Command::new("systemctl")
        .args(["--user", "daemon-reload"])
        .output();
    Ok(ServiceStatus {
        platform: "linux".into(),
        backend: "systemd --user timer".into(),
        name: format!("{LINUX_UNIT}.timer"),
        installed: false,
        executable: None,
        interval_minutes: None,
        detail: "disabled and removed unit files".into(),
    })
}

#[cfg(all(unix, not(target_os = "macos")))]
fn linux_status() -> Result<ServiceStatus> {
    let dir = linux_unit_dir()?;
    let installed = dir.join(format!("{LINUX_UNIT}.timer")).exists();
    Ok(ServiceStatus {
        platform: "linux".into(),
        backend: "systemd --user timer".into(),
        name: format!("{LINUX_UNIT}.timer"),
        installed,
        executable: None,
        interval_minutes: None,
        detail: if installed {
            "installed".into()
        } else {
            "not installed".into()
        },
    })
}

#[cfg(any(windows, target_os = "macos"))]
fn escape_xml(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}
