use crate::discovery::{self, TargetKind};
use crate::error::{Result, UnlockError};
use crate::journal;
use serde::Serialize;
use std::fs;
use std::path::{Path, PathBuf};

const MARK_START: &str = "# >>> agy-unlock cli shim >>>";
const MARK_END: &str = "# <<< agy-unlock cli shim <<<";

#[derive(Debug, Clone, Serialize)]
pub struct ShimStatus {
    pub installed: bool,
    pub profiles: Vec<String>,
    pub detail: String,
}

pub fn install(explicit_profile: Option<&Path>) -> Result<ShimStatus> {
    let unlock_exe = std::env::current_exe()
        .map_err(|e| UnlockError::Config(format!("cannot locate agy-unlock binary: {e}")))?;
    let agy_exe = discovery::discover_all()
        .into_iter()
        .find(|t| t.kind == TargetKind::Cli)
        .map(|t| t.path);

    let targets = target_profile_paths(explicit_profile, true)?;
    let state_dir = journal::state_dir()?;
    let stamp_path = state_dir.join("cli-stamp.txt");

    let block = build_block(&unlock_exe, agy_exe.as_deref(), &stamp_path);
    let mut updated = Vec::new();
    for p in targets {
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent)?;
        }
        let existing = fs::read_to_string(&p).unwrap_or_default();
        let cleaned = strip_block(&existing);
        let mut next = cleaned.trim_end().to_string();
        if !next.is_empty() {
            next.push_str("\n\n");
        }
        next.push_str(&block);
        next.push('\n');
        fs::write(&p, next)?;
        updated.push(p.to_string_lossy().into_owned());
    }

    Ok(ShimStatus {
        installed: !updated.is_empty(),
        profiles: updated.clone(),
        detail: format!("installed in {} shell profile(s)", updated.len()),
    })
}

pub fn uninstall(explicit_profile: Option<&Path>) -> Result<ShimStatus> {
    let targets = target_profile_paths(explicit_profile, false)?;
    let mut removed = Vec::new();
    for p in targets {
        if !p.is_file() {
            continue;
        }
        let existing = fs::read_to_string(&p)?;
        if !existing.contains(MARK_START) {
            continue;
        }
        let cleaned = strip_block(&existing);
        fs::write(&p, cleaned)?;
        removed.push(p.to_string_lossy().into_owned());
    }
    Ok(ShimStatus {
        installed: false,
        profiles: removed.clone(),
        detail: if removed.is_empty() {
            "not installed".into()
        } else {
            format!("removed from {} shell profile(s)", removed.len())
        },
    })
}

pub fn status(explicit_profile: Option<&Path>) -> Result<ShimStatus> {
    let targets = target_profile_paths(explicit_profile, false)?;
    let mut present = Vec::new();
    for p in targets {
        if let Ok(text) = fs::read_to_string(&p) {
            if text.contains(MARK_START) {
                present.push(p.to_string_lossy().into_owned());
            }
        }
    }
    Ok(ShimStatus {
        installed: !present.is_empty(),
        profiles: present.clone(),
        detail: if present.is_empty() {
            "not installed".into()
        } else {
            format!("active in {} shell profile(s)", present.len())
        },
    })
}

fn target_profile_paths(explicit: Option<&Path>, for_install: bool) -> Result<Vec<PathBuf>> {
    if let Some(p) = explicit {
        return Ok(vec![p.to_path_buf()]);
    }
    if let Ok(custom) = std::env::var("AGY_UNLOCK_SHIM_PROFILE") {
        let trimmed = custom.trim();
        if !trimmed.is_empty() {
            return Ok(vec![PathBuf::from(trimmed)]);
        }
    }
    let home = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .map(PathBuf::from)
        .ok_or_else(|| UnlockError::Config("cannot determine user home directory".into()))?;

    #[cfg(windows)]
    {
        let docs = home.join("Documents");
        let ps7 = docs.join("PowerShell").join("Microsoft.PowerShell_profile.ps1");
        let ps5 = docs
            .join("WindowsPowerShell")
            .join("Microsoft.PowerShell_profile.ps1");
        let mut out = vec![ps7];
        if ps5.is_file() || !for_install {
            out.push(ps5);
        }
        Ok(out)
    }
    #[cfg(not(windows))]
    {
        let shell = std::env::var("SHELL").unwrap_or_default();
        let mut out = Vec::new();
        let zshrc = home.join(".zshrc");
        let bashrc = home.join(".bashrc");
        if shell.contains("zsh") || zshrc.is_file() {
            out.push(zshrc);
        }
        if shell.contains("bash") || bashrc.is_file() || (out.is_empty() && for_install) {
            out.push(bashrc);
        }
        if !for_install {
            for p in [home.join(".zshrc"), home.join(".bashrc")] {
                if !out.contains(&p) {
                    out.push(p);
                }
            }
        }
        Ok(out)
    }
}

#[cfg(windows)]
fn build_block(unlock_exe: &Path, agy_exe: Option<&Path>, stamp_path: &Path) -> String {
    let unlock = unlock_exe.to_string_lossy().replace('\'', "''");
    let stamp = stamp_path.to_string_lossy().replace('\'', "''");
    let agy_lookup = match agy_exe {
        Some(p) => format!("'{}'", p.to_string_lossy().replace('\'', "''")),
        None => "(Get-Command agy.exe -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty Source)".into(),
    };
    format!(
        "{MARK_START}\n\
function agy {{\n\
    $__bin = {agy_lookup}\n\
    if (-not $__bin -or -not (Test-Path $__bin)) {{ $__bin = (Get-Command agy.exe -CommandType Application | Select-Object -First 1 -ExpandProperty Source) }}\n\
    $__fi = [IO.FileInfo]::new($__bin)\n\
    $__cur = \"$($__fi.Length):$($__fi.LastWriteTimeUtc.Ticks)\"\n\
    $__sf = '{stamp}'\n\
    if (-not (Test-Path $__sf) -or ([IO.File]::ReadAllText($__sf).Trim() -ne $__cur)) {{\n\
        $__out = (& '{unlock}' watch --only cli --once --settle-ms 0 2>$null) -join \"`n\"\n\
        if ($__out -match '\\[(patched|repatched)\\]') {{\n\
            [Console]::Error.WriteLine(\"[agy-unlock] agy updated -> auto-repatched & ready\")\n\
            $__fi.Refresh()\n\
            [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($__sf)) | Out-Null\n\
            [IO.File]::WriteAllText($__sf, \"$($__fi.Length):$($__fi.LastWriteTimeUtc.Ticks)\")\n\
        }} elseif ($__out -match '\\[drift-refused\\]') {{\n\
            [Console]::Error.WriteLine(\"[agy-unlock] agy updated, rule check failed -> run: agy-unlock inspect --only cli\")\n\
            [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($__sf)) | Out-Null\n\
            [IO.File]::WriteAllText($__sf, \"$($__fi.Length):$($__fi.LastWriteTimeUtc.Ticks)\")\n\
        }} elseif ($__out -match '\\[(pending|error)\\]') {{\n\
            [Console]::Error.WriteLine(\"[agy-unlock] agy updated -> run: agy-unlock apply --only cli\")\n\
        }} else {{\n\
            $__fi.Refresh()\n\
            [IO.Directory]::CreateDirectory([IO.Path]::GetDirectoryName($__sf)) | Out-Null\n\
            [IO.File]::WriteAllText($__sf, \"$($__fi.Length):$($__fi.LastWriteTimeUtc.Ticks)\")\n\
        }}\n\
    }}\n\
    & $__bin @args\n\
}}\n\
{MARK_END}"
    )
}

#[cfg(not(windows))]
fn build_block(unlock_exe: &Path, agy_exe: Option<&Path>, stamp_path: &Path) -> String {
    let unlock = unlock_exe.to_string_lossy().replace('\'', "'\\''");
    let stamp = stamp_path.to_string_lossy().replace('\'', "'\\''");
    let agy_default = agy_exe
        .map(|p| p.to_string_lossy().replace('\'', "'\\''"))
        .unwrap_or_default();
    format!(
        "{MARK_START}\n\
agy() {{\n\
    local __bin='{agy_default}'\n\
    [ -x \"$__bin\" ] || __bin=\"$(command which agy 2>/dev/null)\"\n\
    local __sf='{stamp}'\n\
    local __cur=\"$(stat -c '%s:%Y' \"$__bin\" 2>/dev/null || stat -f '%z:%m' \"$__bin\" 2>/dev/null)\"\n\
    if [ ! -f \"$__sf\" ] || [ \"$(cat \"$__sf\" 2>/dev/null)\" != \"$__cur\" ]; then\n\
        local __out=\"$('{unlock}' watch --only cli --once --settle-ms 0 2>/dev/null || true)\"\n\
        case \"$__out\" in\n\
          *'[patched]'*|*'[repatched]'*)\n\
            printf '[agy-unlock] agy updated -> auto-repatched & ready\\n' >&2\n\
            mkdir -p \"$(dirname \"$__sf\")\"\n\
            printf '%s' \"$(stat -c '%s:%Y' \"$__bin\" 2>/dev/null || stat -f '%z:%m' \"$__bin\" 2>/dev/null)\" > \"$__sf\" ;;\n\
          *'[drift-refused]'*)\n\
            printf '[agy-unlock] agy updated, rule check failed -> run: agy-unlock inspect --only cli\\n' >&2\n\
            mkdir -p \"$(dirname \"$__sf\")\"\n\
            printf '%s' \"$(stat -c '%s:%Y' \"$__bin\" 2>/dev/null || stat -f '%z:%m' \"$__bin\" 2>/dev/null)\" > \"$__sf\" ;;\n\
          *'[pending]'*|*'[error]'*)\n\
            printf '[agy-unlock] agy updated -> run: agy-unlock apply --only cli\\n' >&2 ;;\n\
          *)\n\
            mkdir -p \"$(dirname \"$__sf\")\"\n\
            printf '%s' \"$(stat -c '%s:%Y' \"$__bin\" 2>/dev/null || stat -f '%z:%m' \"$__bin\" 2>/dev/null)\" > \"$__sf\" ;;\n\
        esac\n\
    fi\n\
    \"$__bin\" \"$@\"\n\
}}\n\
{MARK_END}"
    )
}

pub fn strip_block(text: &str) -> String {
    let mut out = Vec::new();
    let mut inside = false;
    for line in text.lines() {
        if line.trim() == MARK_START {
            inside = true;
            continue;
        }
        if inside {
            if line.trim() == MARK_END {
                inside = false;
            }
            continue;
        }
        out.push(line);
    }
    let joined = out.join("\n");
    if text.ends_with('\n') && !joined.is_empty() {
        format!("{joined}\n")
    } else {
        joined
    }
}
