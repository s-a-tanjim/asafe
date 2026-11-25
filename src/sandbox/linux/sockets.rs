//! seccomp socket policy for the native 64-bit ABI. Reject alternate ABIs
//! before reading syscall numbers or arguments. Deny io_uring setup because
//! its socket operations are submitted outside individual syscall filters.
use libc::sock_filter;
use std::io;

fn instruction(code: u32, k: u32, jt: u8, jf: u8) -> sock_filter {
    sock_filter {
        code: code as u16,
        k,
        jt,
        jf,
    }
}

pub fn filter(no_net: bool) -> io::Result<Vec<sock_filter>> {
    let arch = match std::env::consts::ARCH {
        "x86_64" => 0xc000003e,
        "aarch64" => 0xc00000b7,
        _ => return Err(io::Error::other("unsupported seccomp architecture")),
    };
    let load = |offset| instruction(libc::BPF_LD | libc::BPF_W | libc::BPF_ABS, offset, 0, 0);
    let equal =
        |value, yes, no| instruction(libc::BPF_JMP | libc::BPF_JEQ | libc::BPF_K, value, yes, no);
    let ret = |value| instruction(libc::BPF_RET | libc::BPF_K, value, 0, 0);
    let deny = ret(libc::SECCOMP_RET_ERRNO | libc::EPERM as u32);
    let allow = ret(libc::SECCOMP_RET_ALLOW);
    let mut code = vec![
        load(4), // seccomp_data.arch
        equal(arch, 1, 0),
        ret(libc::SECCOMP_RET_KILL_PROCESS),
        load(0), // seccomp_data.nr
        instruction(
            libc::BPF_JMP | libc::BPF_JSET | libc::BPF_K,
            0x40000000,
            0,
            1,
        ),
        deny, // x32 ABI
    ];
    for nr in [
        libc::SYS_io_uring_setup,
        libc::SYS_io_uring_enter,
        libc::SYS_io_uring_register,
        libc::SYS_pidfd_getfd,
        libc::SYS_socketpair,
    ] {
        code.extend([equal(nr as u32, 0, 1), deny]);
    }
    code.extend([equal(libc::SYS_socket as u32, 1, 0), allow]);
    if !no_net {
        code.extend([
            load(16), // seccomp_data.args[0] (socket family)
            equal(libc::AF_INET as u32, 0, 1),
            allow,
            equal(libc::AF_INET6 as u32, 0, 1),
            allow,
        ]);
    }
    code.push(deny);
    Ok(code)
}

pub fn install(filter: &[sock_filter]) -> io::Result<()> {
    let program = libc::sock_fprog {
        len: filter.len() as u16,
        filter: filter.as_ptr().cast_mut(),
    };
    let rc = unsafe { libc::prctl(libc::PR_SET_SECCOMP, libc::SECCOMP_MODE_FILTER, &program) };
    if rc < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}
