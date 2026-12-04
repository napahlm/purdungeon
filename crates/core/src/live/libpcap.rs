//! libpcap, loaded at run time.
//!
//! The capture driver needs about twenty libpcap calls, and links none of
//! them. libpcap is opened when capture is first asked for: the system
//! library on macOS and Linux, Npcap's `wpcap.dll` on Windows. So building
//! purdungeon needs no libpcap headers, import library or SDK anywhere, the
//! app starts and imports files on a machine without libpcap (Npcap is not
//! part of Windows, and its licence keeps it out of the installer), and the
//! one thing that cannot work says why: [`CaptureError::DriverMissing`].
//! libpcap's C API has been stable for over a decade; everything used here
//! is in 1.5 (2013) and in every Npcap.
//!
//! Everything unsafe lives in this module. Outside it, a [`Capture`] is an
//! owned handle with safe methods, and [`devices`] a plain list.

use std::ffi::{c_char, c_int, c_uint, c_void, CStr, CString};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::ptr::{self, NonNull};
use std::sync::OnceLock;
use std::time::Duration;

use crate::live::types::CaptureError;

const ERRBUF_SIZE: usize = 256;
const NETMASK_UNKNOWN: u32 = 0xffff_ffff;
const IF_LOOPBACK: u32 = 0x1;
const IF_UP: u32 = 0x2;

// What `pcap_activate` returns besides 0: warnings are positive, errors
// negative.
const WARNING_PROMISC_NOTSUP: c_int = 2;
const ERROR_NO_SUCH_DEVICE: c_int = -5;
const ERROR_PERM_DENIED: c_int = -8;
const ERROR_PROMISC_PERM_DENIED: c_int = -11;

/// An opened `pcap_t`; only ever handled by pointer.
#[repr(C)]
struct PcapT {
    _private: [u8; 0],
}

#[repr(C)]
struct PcapIf {
    next: *mut PcapIf,
    name: *mut c_char,
    description: *mut c_char,
    addresses: *mut PcapAddr,
    flags: u32,
}

// The C layouts below are mirrored field for field, read or not.
#[repr(C)]
#[allow(dead_code)]
struct PcapAddr {
    next: *mut PcapAddr,
    addr: *mut c_void,
    netmask: *mut c_void,
    broadaddr: *mut c_void,
    dstaddr: *mut c_void,
}

#[repr(C)]
#[allow(dead_code)]
struct BpfProgram {
    bf_len: c_uint,
    bf_insns: *mut c_void,
}

#[cfg(unix)]
type Timeval = libc::timeval;

/// Windows' `struct timeval`: two `long`s, which are 32 bits there.
#[cfg(windows)]
#[repr(C)]
#[derive(Clone, Copy)]
struct Timeval {
    tv_sec: i32,
    tv_usec: i32,
}

#[repr(C)]
struct PktHdr {
    ts: Timeval,
    caplen: u32,
    len: u32,
}

/// `struct pcap_stat`; Npcap's carries three more counters.
#[repr(C)]
#[derive(Default)]
#[allow(dead_code, clippy::struct_field_names)]
struct Stat {
    ps_recv: c_uint,
    ps_drop: c_uint,
    ps_ifdrop: c_uint,
    #[cfg(windows)]
    ps_capt: c_uint,
    #[cfg(windows)]
    ps_sent: c_uint,
    #[cfg(windows)]
    ps_netdrop: c_uint,
}

/// The calls the driver makes, resolved once from the loaded library,
/// which stays loaded for the life of the process.
struct Api {
    _library: libloading::Library,
    findalldevs: unsafe extern "C" fn(*mut *mut PcapIf, *mut c_char) -> c_int,
    freealldevs: unsafe extern "C" fn(*mut PcapIf),
    create: unsafe extern "C" fn(*const c_char, *mut c_char) -> *mut PcapT,
    set_snaplen: unsafe extern "C" fn(*mut PcapT, c_int) -> c_int,
    set_promisc: unsafe extern "C" fn(*mut PcapT, c_int) -> c_int,
    set_immediate_mode: unsafe extern "C" fn(*mut PcapT, c_int) -> c_int,
    set_buffer_size: unsafe extern "C" fn(*mut PcapT, c_int) -> c_int,
    activate: unsafe extern "C" fn(*mut PcapT) -> c_int,
    compile: unsafe extern "C" fn(*mut PcapT, *mut BpfProgram, *const c_char, c_int, u32) -> c_int,
    setfilter: unsafe extern "C" fn(*mut PcapT, *mut BpfProgram) -> c_int,
    freecode: unsafe extern "C" fn(*mut BpfProgram),
    setnonblock: unsafe extern "C" fn(*mut PcapT, c_int, *mut c_char) -> c_int,
    next_ex: unsafe extern "C" fn(*mut PcapT, *mut *mut PktHdr, *mut *const u8) -> c_int,
    stats: unsafe extern "C" fn(*mut PcapT, *mut Stat) -> c_int,
    datalink: unsafe extern "C" fn(*mut PcapT) -> c_int,
    datalink_val_to_name: unsafe extern "C" fn(c_int) -> *const c_char,
    geterr: unsafe extern "C" fn(*mut PcapT) -> *mut c_char,
    close: unsafe extern "C" fn(*mut PcapT),
    #[cfg(unix)]
    get_selectable_fd: unsafe extern "C" fn(*mut PcapT) -> c_int,
    #[cfg(windows)]
    getevent: unsafe extern "C" fn(*mut PcapT) -> *mut c_void,
}

impl Api {
    fn load() -> Result<Self, CaptureError> {
        let library = open_library().ok_or(CaptureError::DriverMissing)?;
        // SAFETY: each symbol is a libpcap function with exactly the
        // signature its field declares (pcap/pcap.h), and the library they
        // come from is kept alive alongside them.
        unsafe {
            Ok(Self {
                findalldevs: symbol(&library, "pcap_findalldevs")?,
                freealldevs: symbol(&library, "pcap_freealldevs")?,
                create: symbol(&library, "pcap_create")?,
                set_snaplen: symbol(&library, "pcap_set_snaplen")?,
                set_promisc: symbol(&library, "pcap_set_promisc")?,
                set_immediate_mode: symbol(&library, "pcap_set_immediate_mode")?,
                set_buffer_size: symbol(&library, "pcap_set_buffer_size")?,
                activate: symbol(&library, "pcap_activate")?,
                compile: symbol(&library, "pcap_compile")?,
                setfilter: symbol(&library, "pcap_setfilter")?,
                freecode: symbol(&library, "pcap_freecode")?,
                setnonblock: symbol(&library, "pcap_setnonblock")?,
                next_ex: symbol(&library, "pcap_next_ex")?,
                stats: symbol(&library, "pcap_stats")?,
                datalink: symbol(&library, "pcap_datalink")?,
                datalink_val_to_name: symbol(&library, "pcap_datalink_val_to_name")?,
                geterr: symbol(&library, "pcap_geterr")?,
                close: symbol(&library, "pcap_close")?,
                #[cfg(unix)]
                get_selectable_fd: symbol(&library, "pcap_get_selectable_fd")?,
                #[cfg(windows)]
                getevent: symbol(&library, "pcap_getevent")?,
                _library: library,
            })
        }
    }
}

/// A function from `library`, copied out as a plain function pointer.
///
/// # Safety
/// `T` must be the function's true signature, and the pointer must not be
/// called once `library` is unloaded.
unsafe fn symbol<T: Copy>(library: &libloading::Library, name: &str) -> Result<T, CaptureError> {
    let nul_terminated = format!("{name}\0");
    library
        .get::<T>(nul_terminated.as_bytes())
        .map(|found| *found)
        .map_err(|_| {
            CaptureError::Pcap(format!(
                "the installed libpcap has no {name}; capture needs libpcap 1.5 or later, or Npcap"
            ))
        })
}

/// Only the system copy, by absolute path, so nothing in the working
/// directory or a DYLD path can stand in for it. It is in the dyld shared
/// cache, so it loads whether or not the file is on disk.
#[cfg(target_os = "macos")]
fn open_library() -> Option<libloading::Library> {
    // SAFETY: loading the system libpcap runs no initialisers of note.
    unsafe { libloading::Library::new("/usr/lib/libpcap.A.dylib") }.ok()
}

#[cfg(all(unix, not(target_os = "macos")))]
fn open_library() -> Option<libloading::Library> {
    // The runtime package's soname first; the unversioned name only comes
    // with the development package.
    ["libpcap.so.1", "libpcap.so.0.8", "libpcap.so"]
        .into_iter()
        // SAFETY: loading libpcap runs no initialisers of note.
        .find_map(|name| unsafe { libloading::Library::new(name) }.ok())
}

/// Npcap installs `wpcap.dll` (and the `Packet.dll` it needs) in
/// `System32\Npcap`, which is not on the DLL search path; only its
/// WinPcap-compatible mode adds a copy to `System32`. Those two places and
/// no others: a `wpcap.dll` beside the app or in the working directory is
/// never loaded.
#[cfg(windows)]
fn open_library() -> Option<libloading::Library> {
    use libloading::os::windows::{
        Library, LOAD_LIBRARY_SEARCH_SYSTEM32, LOAD_WITH_ALTERED_SEARCH_PATH,
    };
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;

    let mut buffer = [0u16; 260];
    // SAFETY: the buffer and its length in UTF-16 units match.
    let len = unsafe { GetSystemDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) } as usize;
    let npcap = (len > 0 && len < buffer.len()).then(|| {
        std::path::PathBuf::from(std::ffi::OsString::from_wide(&buffer[..len]))
            .join("Npcap")
            .join("wpcap.dll")
    });
    // SAFETY: loading Npcap runs no initialisers of note. With an absolute
    // path, LOAD_WITH_ALTERED_SEARCH_PATH resolves Packet.dll beside it.
    npcap
        .and_then(|path| {
            unsafe { Library::load_with_flags(path, LOAD_WITH_ALTERED_SEARCH_PATH) }.ok()
        })
        .or_else(|| {
            unsafe { Library::load_with_flags("wpcap.dll", LOAD_LIBRARY_SEARCH_SYSTEM32) }.ok()
        })
        .map(Into::into)
}

static API: OnceLock<Api> = OnceLock::new();

/// The loaded library. A failure is not remembered: libpcap or Npcap may be
/// installed while purdungeon runs.
fn api() -> Result<&'static Api, CaptureError> {
    if let Some(api) = API.get() {
        return Ok(api);
    }
    let loaded = Api::load()?;
    Ok(API.get_or_init(|| loaded))
}

/// One interface libpcap can open.
pub(crate) struct Device {
    pub name: String,
    pub description: Option<String>,
    /// Each address with the length of its network's prefix, where the
    /// system gave a netmask that is one.
    pub addresses: Vec<(IpAddr, Option<u8>)>,
    pub is_up: bool,
    pub is_loopback: bool,
}

/// Every interface libpcap can open, in its order.
pub(crate) fn devices() -> Result<Vec<Device>, CaptureError> {
    let api = api()?;
    let mut errbuf = [0 as c_char; ERRBUF_SIZE];
    let mut list: *mut PcapIf = ptr::null_mut();
    // SAFETY: valid out-pointer and error buffer of PCAP_ERRBUF_SIZE.
    if unsafe { (api.findalldevs)(&raw mut list, errbuf.as_mut_ptr()) } != 0 {
        return Err(classify(&text(errbuf.as_ptr()), CaptureError::Pcap));
    }
    let mut devices = Vec::new();
    let mut node = list;
    // SAFETY: a list libpcap built and owns until pcap_freealldevs; every
    // string and sockaddr in it is valid while the list is.
    unsafe {
        while let Some(dev) = node.as_ref() {
            let mut addresses = Vec::new();
            let mut addr = dev.addresses;
            while let Some(a) = addr.as_ref() {
                if let Some(ip) = ip_of(a.addr) {
                    addresses.push((ip, prefix_length(mask_of(a.netmask, ip))));
                }
                addr = a.next;
            }
            devices.push(Device {
                name: text(dev.name),
                description: (!dev.description.is_null()).then(|| text(dev.description)),
                addresses,
                is_up: dev.flags & IF_UP != 0,
                is_loopback: dev.flags & IF_LOOPBACK != 0,
            });
            node = dev.next;
        }
        if !list.is_null() {
            (api.freealldevs)(list);
        }
    }
    Ok(devices)
}

/// A C string libpcap returned, or an empty one for a null pointer.
fn text(ptr: *const c_char) -> String {
    if ptr.is_null() {
        return String::new();
    }
    // SAFETY: libpcap returns NUL-terminated strings.
    unsafe { CStr::from_ptr(ptr) }
        .to_string_lossy()
        .into_owned()
}

/// The address in a `sockaddr` libpcap handed over, if it is IPv4 or IPv6.
/// Read unaligned: libpcap promises nothing about how they are allocated.
#[cfg(unix)]
unsafe fn ip_of(sa: *const c_void) -> Option<IpAddr> {
    if sa.is_null() {
        return None;
    }
    let sa = sa.cast::<libc::sockaddr>();
    let family = c_int::from(ptr::addr_of!((*sa).sa_family).read_unaligned());
    match family {
        libc::AF_INET => {
            let sin = ptr::read_unaligned(sa.cast::<libc::sockaddr_in>());
            Some(IpAddr::V4(Ipv4Addr::from(u32::from_be(
                sin.sin_addr.s_addr,
            ))))
        }
        libc::AF_INET6 => {
            let sin6 = ptr::read_unaligned(sa.cast::<libc::sockaddr_in6>());
            Some(IpAddr::V6(Ipv6Addr::from(sin6.sin6_addr.s6_addr)))
        }
        _ => None,
    }
}

/// How many bytes of a `sockaddr` libpcap handed over are there to read.
/// Where sockaddrs carry their own length that is the answer: a netmask is
/// often cut short there, its trailing zeros left out. Elsewhere it is the
/// size the family implies, and nothing for a family that is neither.
#[cfg(unix)]
unsafe fn readable(sa: *const libc::sockaddr) -> usize {
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        usize::from(ptr::addr_of!((*sa).sa_len).read_unaligned())
    }
    #[cfg(not(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )))]
    {
        match c_int::from(ptr::addr_of!((*sa).sa_family).read_unaligned()) {
            libc::AF_INET => std::mem::size_of::<libc::sockaddr_in>(),
            libc::AF_INET6 => std::mem::size_of::<libc::sockaddr_in6>(),
            _ => 0,
        }
    }
}

/// The netmask in a `sockaddr` that goes with the address `like`, as an
/// address of the same family. The mask's own family field is not trusted
/// (BSD leaves it unset on some), only how much of it there is to read.
#[cfg(unix)]
unsafe fn mask_of(sa: *const c_void, like: IpAddr) -> Option<IpAddr> {
    if sa.is_null() {
        return None;
    }
    let available = readable(sa.cast::<libc::sockaddr>());
    // Where the address starts in `sockaddr_in` and `sockaddr_in6`.
    let (offset, size) = match like {
        IpAddr::V4(_) => (std::mem::offset_of!(libc::sockaddr_in, sin_addr), 4),
        IpAddr::V6(_) => (std::mem::offset_of!(libc::sockaddr_in6, sin6_addr), 16),
    };
    if available <= offset {
        return None;
    }
    let mut bytes = [0u8; 16];
    let take = size.min(available - offset);
    ptr::copy_nonoverlapping(sa.cast::<u8>().add(offset), bytes.as_mut_ptr(), take);
    Some(match like {
        IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::new(bytes[0], bytes[1], bytes[2], bytes[3])),
        IpAddr::V6(_) => IpAddr::V6(Ipv6Addr::from(bytes)),
    })
}

/// Winsock's netmask for `like`: only one of the same family is read.
#[cfg(windows)]
unsafe fn mask_of(sa: *const c_void, like: IpAddr) -> Option<IpAddr> {
    ip_of(sa).filter(|mask| mask.is_ipv4() == like.is_ipv4())
}

/// The prefix length a netmask stands for: its leading ones, when nothing
/// but zeros follows them. A mask of all ones or all zeros names no
/// network of neighbours.
fn prefix_length(mask: Option<IpAddr>) -> Option<u8> {
    let (ones, zeros, bits) = match mask? {
        IpAddr::V4(v4) => {
            let mask = u32::from(v4);
            (mask.leading_ones(), mask.trailing_zeros(), 32)
        }
        IpAddr::V6(v6) => {
            let mask = u128::from(v6);
            (mask.leading_ones(), mask.trailing_zeros(), 128)
        }
    };
    (ones + zeros == bits && ones > 0 && ones < bits)
        .then(|| u8::try_from(ones).ok())
        .flatten()
}

/// Winsock's `SOCKADDR_IN` and `SOCKADDR_IN6` (AF_INET 2, AF_INET6 23).
#[cfg(windows)]
unsafe fn ip_of(sa: *const c_void) -> Option<IpAddr> {
    #[repr(C)]
    #[allow(dead_code)]
    struct SockaddrIn {
        family: u16,
        port: u16,
        addr: [u8; 4],
        zero: [u8; 8],
    }
    #[repr(C)]
    #[allow(dead_code)]
    struct SockaddrIn6 {
        family: u16,
        port: u16,
        flowinfo: u32,
        addr: [u8; 16],
        scope_id: u32,
    }
    if sa.is_null() {
        return None;
    }
    match ptr::read_unaligned(sa.cast::<u16>()) {
        2 => Some(IpAddr::V4(Ipv4Addr::from(
            ptr::read_unaligned(sa.cast::<SockaddrIn>()).addr,
        ))),
        23 => Some(IpAddr::V6(Ipv6Addr::from(
            ptr::read_unaligned(sa.cast::<SockaddrIn6>()).addr,
        ))),
        _ => None,
    }
}

/// How libpcap words a lack of capture rights where it gives no status
/// code (listing interfaces), across platforms and versions.
const PERMISSION_WORDINGS: [&str; 6] = [
    "permission denied",
    "operation not permitted",
    "cannot open bpf device",
    "you don't have permission",
    // Linux, libpcap 1.10.5 and later.
    "cap_net_raw",
    // Npcap installed for administrators only.
    "access is denied",
];

/// The error a user can act on, from what libpcap said; `otherwise` when it
/// is none of those.
pub(crate) fn classify(message: &str, otherwise: fn(String) -> CaptureError) -> CaptureError {
    let lower = message.to_lowercase();
    if PERMISSION_WORDINGS.iter().any(|w| lower.contains(w)) {
        return CaptureError::PermissionDenied {
            device: message.to_string(),
        };
    }
    if lower.contains("no such device") || lower.contains("doesn't exist") {
        return CaptureError::NoSuchDevice(message.to_string());
    }
    otherwise(message.to_string())
}

/// One packet, borrowed from libpcap until the next read.
pub(crate) struct Packet<'a> {
    pub seconds: i64,
    pub micros: u32,
    /// Length on the wire; `data` may be shorter when the snaplen cut it.
    pub len: u32,
    pub data: &'a [u8],
}

/// libpcap's own counters, from the kernel or driver.
pub(crate) struct Stats {
    pub received: u32,
    pub dropped: u32,
    pub if_dropped: u32,
}

/// An activated live capture. Closed when dropped.
pub(crate) struct Capture {
    api: &'static Api,
    handle: NonNull<PcapT>,
}

// SAFETY: a pcap_t may move between threads; it is only ever used by the
// one that owns it (`&mut self` for everything that reads or changes it).
unsafe impl Send for Capture {}

impl Drop for Capture {
    fn drop(&mut self) {
        // SAFETY: the handle is open and closed exactly once, here.
        unsafe { (self.api.close)(self.handle.as_ptr()) };
    }
}

/// What a capture is opened with.
pub(crate) struct OpenOptions<'a> {
    pub interface: &'a str,
    pub promiscuous: bool,
    pub snaplen: i32,
    pub buffer_size: i32,
}

impl Capture {
    /// Open and activate `options.interface` in immediate mode. Returns
    /// whether promiscuous mode was granted: some interfaces (Wi-Fi,
    /// tunnels) refuse it, and the user still wants their own traffic.
    pub(crate) fn open(options: &OpenOptions<'_>) -> Result<(Self, bool), CaptureError> {
        match Self::activate(options, options.promiscuous) {
            Err(CaptureError::Pcap(_) | CaptureError::PermissionDenied { .. })
                if options.promiscuous =>
            {
                // Retry without it; a real lack of rights fails again.
                Self::activate(options, false)
            }
            other => other,
        }
    }

    fn activate(
        options: &OpenOptions<'_>,
        promiscuous: bool,
    ) -> Result<(Self, bool), CaptureError> {
        let api = api()?;
        let name = CString::new(options.interface)
            .map_err(|_| CaptureError::NoSuchDevice(options.interface.to_string()))?;
        let mut errbuf = [0 as c_char; ERRBUF_SIZE];
        // SAFETY: a valid C string and error buffer.
        let raw = unsafe { (api.create)(name.as_ptr(), errbuf.as_mut_ptr()) };
        let handle = NonNull::new(raw)
            .ok_or_else(|| classify(&text(errbuf.as_ptr()), CaptureError::NoSuchDevice))?;
        let capture = Self { api, handle };
        let p = capture.handle.as_ptr();
        // SAFETY: setters on a created, not yet activated handle.
        let status = unsafe {
            (api.set_snaplen)(p, options.snaplen);
            (api.set_promisc)(p, c_int::from(promiscuous));
            (api.set_immediate_mode)(p, 1);
            (api.set_buffer_size)(p, options.buffer_size);
            (api.activate)(p)
        };
        if status < 0 {
            let message = capture.last_error();
            return Err(match status {
                ERROR_PERM_DENIED | ERROR_PROMISC_PERM_DENIED => {
                    CaptureError::PermissionDenied { device: message }
                }
                ERROR_NO_SUCH_DEVICE => CaptureError::NoSuchDevice(message),
                _ => classify(&message, CaptureError::Pcap),
            });
        }
        Ok((capture, promiscuous && status != WARNING_PROMISC_NOTSUP))
    }

    fn last_error(&self) -> String {
        // SAFETY: an open handle; the message lives until the next call.
        text(unsafe { (self.api.geterr)(self.handle.as_ptr()) })
    }

    /// Install a BPF filter, compiled for this interface's link type.
    pub(crate) fn set_filter(&mut self, expression: &str) -> Result<(), CaptureError> {
        let expr = CString::new(expression)
            .map_err(|_| CaptureError::BadFilter("the filter contains a NUL byte".into()))?;
        let mut program = BpfProgram {
            bf_len: 0,
            bf_insns: ptr::null_mut(),
        };
        let p = self.handle.as_ptr();
        // SAFETY: an activated handle, a valid C string and program out
        // parameter; the program is freed once installed (setfilter copies).
        unsafe {
            if (self.api.compile)(p, &raw mut program, expr.as_ptr(), 1, NETMASK_UNKNOWN) != 0 {
                return Err(CaptureError::BadFilter(self.last_error()));
            }
            let installed = (self.api.setfilter)(p, &raw mut program);
            (self.api.freecode)(&raw mut program);
            if installed != 0 {
                return Err(CaptureError::BadFilter(self.last_error()));
            }
        }
        Ok(())
    }

    /// Reads return at once when nothing is waiting; [`wait`](Self::wait)
    /// does the waiting.
    pub(crate) fn set_nonblocking(&mut self) -> Result<(), CaptureError> {
        let mut errbuf = [0 as c_char; ERRBUF_SIZE];
        // SAFETY: an activated handle and an error buffer.
        if unsafe { (self.api.setnonblock)(self.handle.as_ptr(), 1, errbuf.as_mut_ptr()) } != 0 {
            return Err(CaptureError::Pcap(text(errbuf.as_ptr())));
        }
        Ok(())
    }

    /// The next packet, or `None` when nothing is waiting.
    pub(crate) fn next_packet(&mut self) -> Result<Option<Packet<'_>>, CaptureError> {
        let mut header: *mut PktHdr = ptr::null_mut();
        let mut data: *const u8 = ptr::null();
        // SAFETY: an activated handle and valid out-pointers.
        let status =
            unsafe { (self.api.next_ex)(self.handle.as_ptr(), &raw mut header, &raw mut data) };
        match status {
            1 => {
                // SAFETY: on success both point into libpcap's buffer, valid
                // until the next read, which `&mut self` rules out meanwhile.
                let header = unsafe { &*header };
                let data = unsafe { std::slice::from_raw_parts(data, header.caplen as usize) };
                // time_t is 32 bits in Windows' timeval.
                #[allow(clippy::useless_conversion)]
                let seconds = i64::from(header.ts.tv_sec);
                Ok(Some(Packet {
                    seconds,
                    micros: header.ts.tv_usec as u32,
                    len: header.len,
                    data,
                }))
            }
            0 => Ok(None),
            _ => Err(classify(&self.last_error(), CaptureError::Pcap)),
        }
    }

    pub(crate) fn stats(&mut self) -> Option<Stats> {
        let mut stat = Stat::default();
        // SAFETY: an activated handle and a pcap_stat of the platform's size.
        let ok = unsafe { (self.api.stats)(self.handle.as_ptr(), &raw mut stat) } == 0;
        ok.then_some(Stats {
            received: stat.ps_recv,
            dropped: stat.ps_drop,
            if_dropped: stat.ps_ifdrop,
        })
    }

    /// The link type (a DLT value) frames arrive in.
    pub(crate) fn datalink(&self) -> i32 {
        // SAFETY: an activated handle.
        unsafe { (self.api.datalink)(self.handle.as_ptr()) }
    }

    /// libpcap's name for the link type, such as `EN10MB`.
    pub(crate) fn datalink_name(&self) -> Option<String> {
        // SAFETY: returns a static string or null.
        let name = unsafe { (self.api.datalink_val_to_name)(self.datalink()) };
        (!name.is_null()).then(|| text(name))
    }

    /// Sleep until the interface has something to read or `timeout` passes,
    /// whichever is first. Spurious wakeups are harmless: the next read
    /// simply finds nothing.
    #[cfg(unix)]
    pub(crate) fn wait(&self, timeout: Duration) {
        // SAFETY: an activated handle.
        let fd = unsafe { (self.api.get_selectable_fd)(self.handle.as_ptr()) };
        if fd < 0 {
            std::thread::sleep(timeout);
            return;
        }
        let mut pollfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let millis = c_int::try_from(timeout.as_millis()).unwrap_or(c_int::MAX);
        // SAFETY: one valid pollfd that outlives the call. An error (EINTR)
        // only ends the wait early.
        unsafe { libc::poll(&raw mut pollfd, 1, millis) };
    }

    /// Npcap signals this event when the driver has data for the reader (at
    /// once, in immediate mode).
    #[cfg(windows)]
    pub(crate) fn wait(&self, timeout: Duration) {
        use windows_sys::Win32::System::Threading::WaitForSingleObject;
        let millis = u32::try_from(timeout.as_millis()).unwrap_or(u32::MAX);
        // SAFETY: the event belongs to the open handle, which outlives the
        // wait.
        unsafe {
            let event = (self.api.getevent)(self.handle.as_ptr());
            if event.is_null() {
                std::thread::sleep(timeout);
                return;
            }
            WaitForSingleObject(event, millis);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pcap(message: String) -> CaptureError {
        CaptureError::Pcap(message)
    }

    #[test]
    fn a_lack_of_capture_rights_is_recognised_in_every_wording() {
        for text in [
            // Linux before libpcap 1.10.5, and after.
            "socket: Operation not permitted",
            "Attempt to create packet socket failed - CAP_NET_RAW may be required",
            // macOS without ChmodBPF.
            "(cannot open BPF device) /dev/bpf0: Permission denied",
            "You don't have permission to capture on that device",
            // Npcap restricted to administrators.
            "Error opening adapter: Access is denied.  (5)",
        ] {
            assert!(
                matches!(classify(text, pcap), CaptureError::PermissionDenied { .. }),
                "{text}"
            );
        }
    }

    #[test]
    fn a_netmask_is_a_prefix_length_only_when_it_is_one() {
        let length = |mask: &str| prefix_length(Some(mask.parse().unwrap()));
        assert_eq!(length("255.255.255.0"), Some(24));
        assert_eq!(length("255.255.254.0"), Some(23));
        assert_eq!(length("255.0.0.0"), Some(8));
        assert_eq!(length("ffff:ffff:ffff:ffff::"), Some(64));
        // One address, every address, and a mask with a hole in it.
        assert_eq!(length("255.255.255.255"), None);
        assert_eq!(length("0.0.0.0"), None);
        assert_eq!(length("255.0.255.0"), None);
        assert_eq!(length("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"), None);
        assert_eq!(prefix_length(None), None);
    }

    /// Against the real library, where there is one: the loopback address
    /// has an eight-bit mask on every system, so reading it checks the
    /// walk through libpcap's own structures.
    #[test]
    fn the_loopback_netmask_is_read_from_the_system() {
        let Ok(devices) = devices() else { return };
        for device in devices.iter().filter(|d| d.is_loopback) {
            for (ip, prefix) in &device.addresses {
                if *ip == IpAddr::V4(Ipv4Addr::LOCALHOST) {
                    assert_eq!(*prefix, Some(8), "{}", device.name);
                }
            }
        }
    }

    #[test]
    fn other_failures_keep_their_own_codes() {
        assert!(matches!(
            classify(
                "eth9: No such device exists (SIOCGIFHWADDR: No such device)",
                pcap
            ),
            CaptureError::NoSuchDevice(_)
        ));
        assert!(matches!(
            classify("syntax error in filter expression", pcap),
            CaptureError::Pcap(_)
        ));
    }

    /// The header layout is the one thing a wrong declaration would get
    /// silently wrong: timestamps and lengths read from the wrong offsets.
    #[test]
    fn packet_header_matches_the_platform_layout() {
        #[cfg(unix)]
        let expected = std::mem::size_of::<libc::timeval>() + 8;
        #[cfg(windows)]
        let expected = 16;
        assert_eq!(std::mem::size_of::<PktHdr>(), expected);
        assert_eq!(
            std::mem::offset_of!(PktHdr, caplen),
            std::mem::size_of::<Timeval>()
        );
    }
}
