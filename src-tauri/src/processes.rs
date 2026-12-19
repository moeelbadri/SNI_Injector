use crate::Result;
use serde::Serialize;
use windows_sys::Win32::{
    Foundation::{CloseHandle, FILETIME, INVALID_HANDLE_VALUE},
    System::{
        Diagnostics::ToolHelp::{
            CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
            TH32CS_SNAPPROCESS,
        },
        Threading::{
            GetProcessTimes, OpenProcess, QueryFullProcessImageNameW,
            PROCESS_QUERY_LIMITED_INFORMATION,
        },
    },
};

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Process {
    pid: u32,
    name: String,
    path: Option<String>,
    birth: Option<String>,
}

// This is an on-demand inventory, not persistent process history. Path and creation
// FILETIME come from one handle; a PID alone is never a selectable identity.
#[tauri::command]
pub fn list_processes() -> Result<Vec<Process>> {
    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snapshot == INVALID_HANDLE_VALUE {
            return Err(std::io::Error::last_os_error().to_string());
        }
        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        let mut available = Process32FirstW(snapshot, &mut entry);
        let mut processes = Vec::new();
        while available != 0 {
            let mut process = Process {
                pid: entry.th32ProcessID,
                name: String::from_utf16_lossy(
                    &entry.szExeFile[..entry
                        .szExeFile
                        .iter()
                        .position(|c| *c == 0)
                        .unwrap_or(entry.szExeFile.len())],
                ),
                path: None,
                birth: None,
            };
            let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, process.pid);
            if !handle.is_null() {
                let mut path = vec![0u16; 32768];
                let mut length = path.len() as u32;
                if QueryFullProcessImageNameW(handle, 0, path.as_mut_ptr(), &mut length) != 0 {
                    process.path = Some(String::from_utf16_lossy(&path[..length as usize]));
                    // The inventory PID can have been reused since the snapshot.
                    if let Some(name) = process
                        .path
                        .as_ref()
                        .and_then(|p| std::path::Path::new(p).file_name())
                    {
                        process.name = name.to_string_lossy().into_owned();
                    }
                }
                let mut birth: FILETIME = std::mem::zeroed();
                let mut exit = birth;
                let mut kernel = birth;
                let mut user = birth;
                if GetProcessTimes(handle, &mut birth, &mut exit, &mut kernel, &mut user) != 0 {
                    let ticks =
                        (u64::from(birth.dwHighDateTime) << 32) | u64::from(birth.dwLowDateTime);
                    if ticks != 0 {
                        process.birth = Some(ticks.to_string());
                    }
                }
                CloseHandle(handle);
            }
            processes.push(process);
            available = Process32NextW(snapshot, &mut entry);
        }
        let error = std::io::Error::last_os_error();
        CloseHandle(snapshot);
        if error.raw_os_error() != Some(18) {
            // ERROR_NO_MORE_FILES
            return Err(error.to_string());
        }
        processes.sort_by_cached_key(|p| (p.name.to_lowercase(), p.pid));
        Ok(processes)
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn inventory_includes_this_process_with_lossless_identity() {
        let processes = super::list_processes().unwrap();
        let this = processes
            .iter()
            .find(|p| p.pid == std::process::id())
            .unwrap();
        assert!(std::path::Path::new(this.path.as_ref().unwrap()).is_absolute());
        assert!(this.birth.as_ref().unwrap().parse::<u64>().unwrap() > 0);
    }
}
