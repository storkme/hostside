//! Mach messages, only until the guest first reads a disk. One that a process queues to itself is the kernel's
//! memory, which no limit counts: a helper that has been taken over could fill the Mac's in a
//! second. Hypervisor.framework needs them to make the VM, and nothing here needs them after
//! ([`crate::waits`]). A profile is for good and there is no second one, so profile.sb refuses mach_msg
//! while the process holds an extension, a sandbox's token; and refuses to give one back.

use std::ffi::{c_char, c_int, c_void, CStr, CString};
use std::io;
use std::sync::{Mutex, Once, OnceLock};

const CLASS: &CStr = c"com.hostside.boot";
/// What the runner waits for on stderr (CONTRACT.md).
const RELEASED: &str = "helper: released";
static TOKEN: Mutex<Option<CString>> = Mutex::new(None);

// SAFETY: libsystem_sandbox's and libsystem_kernel's, as others that use them declare them: no public
// header has the first two.
unsafe extern "C" {
    fn sandbox_extension_issue_generic(class: *const c_char, flags: u32) -> *mut c_char;
    fn sandbox_extension_consume(token: *const c_char) -> i64;
    fn mach_msg(header: *mut [u32; 6], option: i32, send: u32, receive: u32, name: u32, timeout: u32, notify: u32) -> i32;
}

/// The token, which can be made before the profile alone.
pub fn issue() -> io::Result<CString> {
    // SAFETY: a C string; what comes back is null or a C string that is ours to free.
    unsafe {
        let token = sandbox_extension_issue_generic(CLASS.as_ptr(), 0);
        if token.is_null() {
            return Err(io::Error::last_os_error());
        }
        let ours = CStr::from_ptr(token).to_owned();
        libc::memset(token.cast(), 0, ours.as_bytes().len());
        libc::free(token.cast());
        Ok(ours)
    }
}

/// For the proof alone: a token that somebody outside issued, consumed after the release. libsandbox
/// faults on the refusal, which is this process's end: nothing is said then.
#[cfg(feature = "hostile")]
pub fn regain(token: &str) -> i32 {
    let token = CString::new(token).unwrap();
    // SAFETY: a C string.
    unsafe { sandbox_extension_consume(token.as_ptr()) };
    send_nowhere()
}

/// Keeps the token for [`release`].
pub fn keep(token: CString) {
    *TOKEN.lock().unwrap() = Some(token);
}

/// What mach_msg answers where the profile refuses the trap.
const REFUSED: i32 = 0x35;

/// A Mach message to no port: refused by the profile, or an invalid destination where it is not.
pub fn send_nowhere() -> i32 {
    let mut header = [0x12u32, 24, 0, 0, 0, 0];
    // SAFETY: a header of the size given, this frame's, sent with no time to wait.
    unsafe { mach_msg(&mut header, 0x11, 24, 0, 0, 0, 0) }
}

type Preadv = unsafe extern "C" fn(c_int, *const libc::iovec, c_int, libc::off_t) -> isize;

/// The system's `preadv`, which libkrun reads a guest's disks by, and the release before the first one:
/// the guest's kernel has started all its CPUs before it looks at a disk, so the VM is whole by then, and
/// nothing that a guest left on its disk has been looked at. (imago reads the first bytes of each disk by
/// `pread` as it opens it, to learn how reads must be aligned; it looks at none of them, and each disk is opened as raw, never
/// by what is on it.) A libkrun that read disks by another call would never come here, and the runner serves no
/// guest whose helper has not said [`RELEASED`]. The linker takes this one, as in [`crate::waits`].
///
/// # Safety
///
/// As the system's.
// SAFETY: the system's own name, arguments and answer.
#[unsafe(no_mangle)]
unsafe extern "C" fn preadv(fd: c_int, parts: *const libc::iovec, n: c_int, offset: libc::off_t) -> isize {
    static FIRST: Once = Once::new();
    static SYSTEMS: OnceLock<Preadv> = OnceLock::new();
    FIRST.call_once(release);
    let systems = SYSTEMS.get_or_init(|| {
        // SAFETY: a C string; what comes back is null or the system's `preadv`, of that type.
        unsafe { std::mem::transmute::<*mut c_void, Option<Preadv>>(libc::dlsym(libc::RTLD_NEXT, c"preadv".as_ptr())) }.expect("the system has a preadv")
    });
    // SAFETY: the caller's word.
    unsafe { systems(fd, parts, n, offset) }
}

/// Gives mach_msg up for good by consuming the extension, and ends the process unless that went well and a
/// message is refused from here on.
fn release() {
    let token = TOKEN.lock().unwrap().take();
    // SAFETY: a C string; no token was kept where there is none, and that is a failure too.
    let consumed = token.map_or(-1, |t| unsafe { sandbox_extension_consume(t.as_ptr()) });
    let sent = send_nowhere();
    if consumed < 0 || sent != REFUSED {
        eprintln!("helper: a Mach message was not refused after the release ({consumed}, {sent:#x})");
        // SAFETY: it ends the process, and nothing after it runs.
        unsafe { libc::_exit(8) }
    }
    eprintln!("{RELEASED}");
}
