//! Start a process with a per-launch AppContainer SID and no capabilities.
//! The job and security attributes apply during CreateProcess, before user
//! code runs. Only the three standard handles are inherited.
use std::os::windows::ffi::OsStringExt;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::path::PathBuf;
use std::process::{Command, ExitCode};
use std::{ffi::OsString, io, ptr};
use windows_sys::Win32::{
    Foundation::*,
    Security::{Authorization::ConvertSidToStringSidW, Isolation::*, *},
    System::{Console::*, JobObjects::*, SystemInformation::GetSystemDirectoryW, Threading::*},
};

fn checked(ok: i32) -> io::Result<()> {
    if ok == 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

struct Profile {
    name: Vec<u16>,
    sid: PSID,
    acl_tool: PathBuf,
    sid_text: String,
    grants: Vec<PathBuf>,
}

impl Profile {
    fn new() -> io::Result<Self> {
        let mut sysdir = vec![0u16; 32768];
        let len = unsafe { GetSystemDirectoryW(sysdir.as_mut_ptr(), sysdir.len() as u32) } as usize;
        if len == 0 || len >= sysdir.len() {
            return Err(io::Error::last_os_error());
        }
        let sysdir = PathBuf::from(OsString::from_wide(&sysdir[..len]));
        let time = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default();
        let name = wide(&format!(
            "asafe.{}.{:x}",
            std::process::id(),
            time.as_nanos()
        ));
        let mut sid = ptr::null_mut();
        let hr = unsafe {
            CreateAppContainerProfile(
                name.as_ptr(),
                name.as_ptr(),
                name.as_ptr(),
                ptr::null(),
                0,
                &mut sid,
            )
        };
        if hr < 0 {
            return Err(io::Error::other(format!(
                "CreateAppContainerProfile: {hr:#x}"
            )));
        }
        let mut profile = Self {
            name,
            sid,
            acl_tool: sysdir.join("icacls.exe"),
            sid_text: String::new(),
            grants: vec![],
        };
        unsafe {
            let mut raw = ptr::null_mut();
            checked(ConvertSidToStringSidW(sid, &mut raw))?;
            let mut count = 0;
            while *raw.add(count) != 0 {
                count += 1;
            }
            profile.sid_text = format!(
                "*{}",
                String::from_utf16_lossy(std::slice::from_raw_parts(raw, count))
            );
            LocalFree(raw.cast());
        }
        Ok(profile)
    }

    fn grant(&mut self, path: PathBuf, rights: &str) -> io::Result<()> {
        let inherit = if path.is_dir() { "(OI)(CI)" } else { "" };
        let ace = format!("{}:{inherit}{rights}", self.sid_text);
        self.grants.push(path.clone());
        let output = Command::new(&self.acl_tool)
            .arg(&path)
            .arg("/grant")
            .arg(ace)
            .output()?;
        if !output.status.success() {
            return Err(io::Error::other(format!(
                "ACL grant failed for {}: {}",
                path.display(),
                String::from_utf8_lossy(&output.stderr)
            )));
        }
        Ok(())
    }
}

impl Drop for Profile {
    fn drop(&mut self) {
        for path in self.grants.iter().rev() {
            if !Command::new(&self.acl_tool)
                .arg(path)
                .arg("/remove:g")
                .arg(&self.sid_text)
                .output()
                .is_ok_and(|o| o.status.success())
            {
                eprintln!(
                    "asafe: could not remove {} grant on {}",
                    self.sid_text,
                    path.display()
                );
            }
        }
        unsafe {
            FreeSid(self.sid);
            if DeleteAppContainerProfile(self.name.as_ptr()) < 0 {
                eprintln!("asafe: could not delete AppContainer profile");
            }
        }
    }
}

struct Attributes(Vec<usize>);

impl Attributes {
    fn new(count: u32) -> io::Result<Self> {
        let mut bytes = 0;
        unsafe {
            InitializeProcThreadAttributeList(ptr::null_mut(), count, 0, &mut bytes);
        }
        if bytes == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut data = vec![0; bytes.div_ceil(size_of::<usize>())];
        checked(unsafe {
            InitializeProcThreadAttributeList(data.as_mut_ptr().cast(), count, 0, &mut bytes)
        })?;
        Ok(Self(data))
    }
    // Values must outlive CreateProcessW.
    unsafe fn set<T>(&mut self, key: u32, value: &T) -> io::Result<()> {
        checked(unsafe {
            UpdateProcThreadAttribute(
                self.0.as_mut_ptr().cast(),
                0,
                key as usize,
                ptr::from_ref(value).cast(),
                size_of::<T>(),
                ptr::null_mut(),
                ptr::null(),
            )
        })
    }
}

impl Drop for Attributes {
    fn drop(&mut self) {
        unsafe {
            DeleteProcThreadAttributeList(self.0.as_mut_ptr().cast());
        }
    }
}

fn std_handle(id: STD_HANDLE) -> io::Result<OwnedHandle> {
    let mut out = ptr::null_mut();
    unsafe {
        let process = GetCurrentProcess();
        checked(DuplicateHandle(
            process,
            GetStdHandle(id),
            process,
            &mut out,
            0,
            1,
            DUPLICATE_SAME_ACCESS,
        ))?;
        Ok(OwnedHandle::from_raw_handle(out))
    }
}

// Escape each argument for the Windows C runtime's argv decoding.
fn quote(arg: &str) -> String {
    let mut result = String::from("\"");
    let mut slashes = 0;
    for ch in arg.chars() {
        if ch == '\\' {
            slashes += 1;
            continue;
        }
        if ch == '"' {
            slashes = slashes * 2 + 1;
        }
        result.extend(std::iter::repeat_n('\\', slashes));
        result.push(ch);
        slashes = 0;
    }
    result.extend(std::iter::repeat_n('\\', slashes * 2));
    result.push('"');
    result
}

fn launch(profile: &Profile, cmd: &[String]) -> io::Result<u32> {
    let raw = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
    if raw.is_null() {
        return Err(io::Error::last_os_error());
    }
    let job = unsafe { OwnedHandle::from_raw_handle(raw) };
    let mut limits = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    checked(unsafe {
        SetInformationJobObject(
            job.as_raw_handle(),
            JobObjectExtendedLimitInformation,
            ptr::from_ref(&limits).cast(),
            size_of_val(&limits) as u32,
        )
    })?;
    let streams = [
        std_handle(STD_INPUT_HANDLE)?,
        std_handle(STD_OUTPUT_HANDLE)?,
        std_handle(STD_ERROR_HANDLE)?,
    ];
    let handles = streams.each_ref().map(|h| h.as_raw_handle());
    let caps = SECURITY_CAPABILITIES {
        AppContainerSid: profile.sid,
        ..Default::default()
    };
    // A less-privileged AppContainer (opting out of ALL APPLICATION PACKAGES)
    // cannot open NUL, start Winsock or create a child process, so ordinary
    // tools fail in it. A standard AppContainer with no capabilities can.
    let mut attrs = Attributes::new(3)?;
    unsafe {
        attrs.set(PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES, &caps)?;
        attrs.set(PROC_THREAD_ATTRIBUTE_JOB_LIST, &raw)?;
        attrs.set(PROC_THREAD_ATTRIBUTE_HANDLE_LIST, &handles)?;
    }
    let mut startup = STARTUPINFOEXW::default();
    startup.StartupInfo.cb = size_of_val(&startup) as u32;
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    [
        startup.StartupInfo.hStdInput,
        startup.StartupInfo.hStdOutput,
        startup.StartupInfo.hStdError,
    ] = handles;
    startup.lpAttributeList = attrs.0.as_mut_ptr().cast();
    let mut info = PROCESS_INFORMATION::default();
    let line = match crate::shell::cmd_tail(cmd) {
        Some(tail) => format!("{} {tail}", quote(&cmd[0])),
        None => cmd.iter().map(|s| quote(s)).collect::<Vec<_>>().join(" "),
    };
    let mut line = wide(&line);
    unsafe {
        checked(CreateProcessW(
            ptr::null(),
            line.as_mut_ptr(),
            ptr::null(),
            ptr::null(),
            1,
            EXTENDED_STARTUPINFO_PRESENT,
            ptr::null(),
            ptr::null(),
            &startup.StartupInfo,
            &mut info,
        ))?;
        let process = OwnedHandle::from_raw_handle(info.hProcess);
        CloseHandle(info.hThread);
        if WaitForSingleObject(process.as_raw_handle(), INFINITE) != WAIT_OBJECT_0 {
            return Err(io::Error::last_os_error());
        }
        let mut code = 0;
        checked(GetExitCodeProcess(process.as_raw_handle(), &mut code))?;
        Ok(code)
    }
}

pub fn run(
    ro: &[PathBuf],
    rw: &[PathBuf],
    _no_net: bool,
    cmd: &[String],
) -> Result<ExitCode, String> {
    let mut profile = Profile::new().map_err(|e| e.to_string())?;
    for (roots, rights) in [(ro, "RX"), (rw, "M")] {
        for path in super::eligible(roots, rights == "M")? {
            profile.grant(path, rights).map_err(|e| e.to_string())?;
        }
    }
    let code = launch(&profile, cmd).map_err(|e| format!("AppContainer: {e}"))?;
    drop(profile);
    std::process::exit(code as i32)
}
