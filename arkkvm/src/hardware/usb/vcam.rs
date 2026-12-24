//! Pure-Rust UVC gadget bridge for Rockchip RV1106 (Linux 5.10 32-bit ARM ABI).
//!
//! Answers USB UVC control/probe/commit requests so the host OS enumerates
//! Keyboard + Absolute Mouse + Mic + Camera cleanly without bus resets, and
//! feeds live 640x480 MJPEG frames received over `/webrtc/vcam/ws`.

#![allow(non_camel_case_types)]
#![allow(non_snake_case)]

use std::ffi::CString;
use std::fs;
use std::os::raw::{c_int, c_ulong, c_void};
use std::path::Path;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};
use tracing::{debug, info, warn};

pub const VCAM_WIDTH: u32 = 640;
pub const VCAM_HEIGHT: u32 = 480;
pub const VCAM_MAX_FRAME_SIZE: u32 = VCAM_WIDTH * VCAM_HEIGHT * 2;
const VCAM_BUFFER_COUNT: u32 = 4;
const SUPPORTED_INTERVALS_100NS: [u32; 4] = [333_333, 666_666, 1_000_000, 2_000_000];

static PLACEHOLDER_JPEG: &[u8] = include_bytes!("vcam_placeholder.jpg");

struct FrameSlot {
    jpeg: Vec<u8>,
    seq: u64,
    updated_at: Instant,
}

static LATEST_FRAME: OnceLock<Mutex<FrameSlot>> = OnceLock::new();
static STARTED: OnceLock<()> = OnceLock::new();

fn frame_slot() -> &'static Mutex<FrameSlot> {
    LATEST_FRAME.get_or_init(|| {
        Mutex::new(FrameSlot {
            jpeg: PLACEHOLDER_JPEG.to_vec(),
            seq: 0,
            updated_at: Instant::now(),
        })
    })
}

/// Publish the latest MJPEG frame from `/webrtc/vcam/ws` (overwrites older frame for lowest latency).
pub fn publish_jpeg_frame(bytes: Vec<u8>) {
    if bytes.len() < 128 || bytes.len() > VCAM_MAX_FRAME_SIZE as usize {
        return;
    }
    if bytes[0] != 0xFF || bytes[1] != 0xD8 {
        return;
    }
    if let Ok(mut slot) = frame_slot().lock() {
        slot.jpeg = bytes;
        slot.seq = slot.seq.wrapping_add(1);
        slot.updated_at = Instant::now();
    }
}

fn current_jpeg_bytes() -> Vec<u8> {
    if let Ok(slot) = frame_slot().lock() {
        if slot.seq > 0 && slot.updated_at.elapsed() < Duration::from_secs(3) {
            return slot.jpeg.clone();
        }
    }
    PLACEHOLDER_JPEG.to_vec()
}

/// Start the background UVC gadget responder loop (idempotent).
pub fn start_vcam_bridge() {
    if STARTED.set(()).is_err() {
        return;
    }
    std::thread::Builder::new()
        .name("arkkvm-vcam".to_string())
        .spawn(|| {
            info!("UVC vcam bridge thread started");
            loop {
                match find_uvc_video_device() {
                    Some(dev_path) => {
                        warn!("Found UVC gadget device: {}", dev_path);
                        if let Err(e) = run_uvc_device_loop(&dev_path) {
                            warn!("UVC device loop ended for {}: {}", dev_path, e);
                        }
                        std::thread::sleep(Duration::from_millis(500));
                    }
                    None => {
                        std::thread::sleep(Duration::from_millis(1000));
                    }
                }
            }
        })
        .expect("Failed to spawn arkkvm-vcam thread");
}

fn find_uvc_video_device() -> Option<String> {
    let entries = fs::read_dir("/sys/class/video4linux").ok()?;
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if !name.starts_with("video") {
            continue;
        }
        let label_path = entry.path().join("name");
        let label = fs::read_to_string(&label_path).unwrap_or_default().to_lowercase();
        if label.contains("rkcif") || label.contains("rkisp") || label.contains("mipi") {
            continue;
        }
        if label.contains("uvc") || label.contains("ffb00000") || label.contains("gadget") {
            let dev_path = format!("/dev/{}", name);
            if Path::new(&dev_path).exists() {
                return Some(dev_path);
            }
        }
    }
    None
}

// --- Linux 32-bit ARM (RV1106 uClibc) V4L2 + UVC ABI ---

const V4L2_BUF_TYPE_VIDEO_OUTPUT: u32 = 2;
const V4L2_MEMORY_MMAP: u32 = 1;
const V4L2_FIELD_NONE: u32 = 1;
const V4L2_PIX_FMT_MJPEG: u32 = 0x4750_4A4D; // 'MJPG'
const V4L2_COLORSPACE_SRGB: u32 = 8;

const VIDIOC_S_FMT: c_ulong = 0xc0cc_5605;
const VIDIOC_REQBUFS: c_ulong = 0xc014_5608;
const VIDIOC_QUERYBUF: c_ulong = 0xc044_5609;
const VIDIOC_QBUF: c_ulong = 0xc044_560f;
const VIDIOC_DQBUF: c_ulong = 0xc044_5611;
const VIDIOC_STREAMON: c_ulong = 0x4004_5612;
const VIDIOC_STREAMOFF: c_ulong = 0x4004_5613;
const VIDIOC_SUBSCRIBE_EVENT: c_ulong = 0x4020_565a;
const VIDIOC_DQEVENT: c_ulong = 0x8080_5659;
const UVCIOC_SEND_RESPONSE: c_ulong = 0x4040_5501;

const UVC_EVENT_FIRST: u32 = 0x0800_0000;
const UVC_EVENT_CONNECT: u32 = UVC_EVENT_FIRST;
const UVC_EVENT_DISCONNECT: u32 = UVC_EVENT_FIRST + 1;
const UVC_EVENT_STREAMON: u32 = UVC_EVENT_FIRST + 2;
const UVC_EVENT_STREAMOFF: u32 = UVC_EVENT_FIRST + 3;
const UVC_EVENT_SETUP: u32 = UVC_EVENT_FIRST + 4;
const UVC_EVENT_DATA: u32 = UVC_EVENT_FIRST + 5;

const UVC_SET_CUR: u8 = 0x01;
const UVC_GET_CUR: u8 = 0x81;
const UVC_GET_MIN: u8 = 0x82;
const UVC_GET_MAX: u8 = 0x83;
const UVC_GET_RES: u8 = 0x84;
const UVC_GET_LEN: u8 = 0x85;
const UVC_GET_INFO: u8 = 0x86;
const UVC_GET_DEF: u8 = 0x87;

const UVC_VS_PROBE_CONTROL: u8 = 0x01;
const UVC_VS_COMMIT_CONTROL: u8 = 0x02;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Timeval32 {
    tv_sec: i32,
    tv_usec: i32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct V4l2Format {
    type_: u32,
    fmt: [u8; 200],
}

impl Default for V4l2Format {
    fn default() -> Self {
        Self { type_: 0, fmt: [0u8; 200] }
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct V4l2RequestBuffers {
    count: u32,
    type_: u32,
    memory: u32,
    capabilities: u32,
    reserved: [u32; 1],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct V4l2Buffer {
    index: u32,
    type_: u32,
    bytesused: u32,
    flags: u32,
    field: u32,
    timestamp: Timeval32,
    timecode: [u32; 4],
    sequence: u32,
    memory: u32,
    offset: u32,
    length: u32,
    reserved2: u32,
    request_fd: i32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct V4l2EventSubscription {
    type_: u32,
    id: u32,
    flags: u32,
    reserved: [u32; 5],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct V4l2Event {
    type_: u32,
    _pad0: u32,
    u: [u8; 64],
    pending: u32,
    sequence: u32,
    timestamp: Timeval32,
    id: u32,
    reserved: [u32; 8],
    _pad1: u32,
}

impl Default for V4l2Event {
    fn default() -> Self {
        unsafe { std::mem::zeroed() }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct UvcRequestData {
    length: i32,
    data: [u8; 60],
}

impl Default for UvcRequestData {
    fn default() -> Self {
        Self { length: 0, data: [0u8; 60] }
    }
}

#[cfg(target_arch = "arm")]
const _: () = {
    assert!(std::mem::size_of::<V4l2Format>() == 204);
    assert!(std::mem::size_of::<V4l2RequestBuffers>() == 20);
    assert!(std::mem::size_of::<V4l2Buffer>() == 68);
    assert!(std::mem::size_of::<V4l2EventSubscription>() == 32);
    assert!(std::mem::size_of::<V4l2Event>() == 128);
    assert!(std::mem::size_of::<UvcRequestData>() == 64);
};

struct FdGuard(c_int);
impl Drop for FdGuard {
    fn drop(&mut self) {
        if self.0 >= 0 {
            unsafe { libc::close(self.0) };
        }
    }
}

struct MmapBuf {
    ptr: *mut c_void,
    len: usize,
}

impl MmapBuf {
    fn write_frame(&mut self, src: &[u8]) -> usize {
        let n = src.len().min(self.len);
        unsafe {
            std::ptr::copy_nonoverlapping(src.as_ptr(), self.ptr as *mut u8, n);
        }
        n
    }
}

fn free_mmaps(fd: c_int, bufs: &mut Vec<MmapBuf>) {
    if !bufs.is_empty() {
        let mut buf_type = V4L2_BUF_TYPE_VIDEO_OUTPUT;
        unsafe { libc::ioctl(fd, VIDIOC_STREAMOFF, &mut buf_type as *mut u32) };
        for b in bufs.drain(..) {
            if !b.ptr.is_null() && b.ptr != libc::MAP_FAILED {
                unsafe { libc::munmap(b.ptr, b.len) };
            }
        }
        let mut req = V4l2RequestBuffers {
            count: 0,
            type_: V4L2_BUF_TYPE_VIDEO_OUTPUT,
            memory: V4L2_MEMORY_MMAP,
            ..Default::default()
        };
        unsafe { libc::ioctl(fd, VIDIOC_REQBUFS, &mut req as *mut V4l2RequestBuffers) };
    }
}

fn clamp_interval_100ns(v: u32) -> u32 {
    if v == 0 {
        return SUPPORTED_INTERVALS_100NS[0];
    }
    *SUPPORTED_INTERVALS_100NS
        .iter()
        .min_by_key(|&&cand| cand.abs_diff(v))
        .unwrap_or(&SUPPORTED_INTERVALS_100NS[0])
}


fn read_uvc_configfs_info() -> (u8, u32) {
    let mut streaming_intf: u8 = 6;
    let mut max_payload: u32 = 1024;
    if let Ok(entries) = fs::read_dir("/sys/kernel/config/usb_gadget/arkkvm/functions") {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().to_string();
            if name.starts_with("uvc.") {
                if let Ok(s) = fs::read_to_string(entry.path().join("streaming/bInterfaceNumber")) {
                    if let Ok(v) = s.trim().parse::<u8>() {
                        streaming_intf = v;
                    }
                }
                if let Ok(s) = fs::read_to_string(entry.path().join("streaming_maxpacket")) {
                    if let Ok(v) = s.trim().parse::<u32>() {
                        if v >= 64 && v <= 3072 {
                            max_payload = v;
                        }
                    }
                }
                break;
            }
        }
    }
    (streaming_intf, max_payload)
}

fn build_streaming_ctrl(interval_100ns: u32, max_payload: u32, w_length: usize) -> UvcRequestData {
    let mut ctrl = [0u8; 34];
    // bmHint = 1 (keep dwFrameInterval)
    ctrl[0..2].copy_from_slice(&1u16.to_le_bytes());
    // bFormatIndex = 1 (MJPEG), bFrameIndex = 1 (640x480)
    ctrl[2] = 1;
    ctrl[3] = 1;
    // dwFrameInterval (100ns units)
    ctrl[4..8].copy_from_slice(&interval_100ns.to_le_bytes());
    // dwMaxVideoFrameSize
    ctrl[18..22].copy_from_slice(&VCAM_MAX_FRAME_SIZE.to_le_bytes());
    // dwMaxPayloadTransferSize
    ctrl[22..26].copy_from_slice(&max_payload.to_le_bytes());
    // UVC 1.1 tail
    ctrl[30] = 0x03; // bmFramingInfo: FID + EOF
    ctrl[31] = 1;
    ctrl[32] = 1;
    ctrl[33] = 1;

    let len = w_length.min(34);
    let mut resp = UvcRequestData::default();
    resp.length = len as i32;
    resp.data[..len].copy_from_slice(&ctrl[..len]);
    resp
}

fn start_streaming(fd: c_int) -> Result<Vec<MmapBuf>, String> {
    let mut fmt = V4l2Format { type_: V4L2_BUF_TYPE_VIDEO_OUTPUT, fmt: [0u8; 200] };
    fmt.fmt[0..4].copy_from_slice(&VCAM_WIDTH.to_le_bytes());
    fmt.fmt[4..8].copy_from_slice(&VCAM_HEIGHT.to_le_bytes());
    fmt.fmt[8..12].copy_from_slice(&V4L2_PIX_FMT_MJPEG.to_le_bytes());
    fmt.fmt[12..16].copy_from_slice(&V4L2_FIELD_NONE.to_le_bytes());
    fmt.fmt[20..24].copy_from_slice(&VCAM_MAX_FRAME_SIZE.to_le_bytes());
    fmt.fmt[24..28].copy_from_slice(&V4L2_COLORSPACE_SRGB.to_le_bytes());

    if unsafe { libc::ioctl(fd, VIDIOC_S_FMT, &mut fmt as *mut V4l2Format) } < 0 {
        return Err(format!("VIDIOC_S_FMT failed: {}", std::io::Error::last_os_error()));
    }

    let mut req = V4l2RequestBuffers {
        count: VCAM_BUFFER_COUNT,
        type_: V4L2_BUF_TYPE_VIDEO_OUTPUT,
        memory: V4L2_MEMORY_MMAP,
        ..Default::default()
    };
    if unsafe { libc::ioctl(fd, VIDIOC_REQBUFS, &mut req as *mut V4l2RequestBuffers) } < 0 {
        return Err(format!("VIDIOC_REQBUFS failed: {}", std::io::Error::last_os_error()));
    }
    if req.count == 0 {
        return Err("VIDIOC_REQBUFS returned 0 buffers".to_string());
    }

    let mut bufs = Vec::with_capacity(req.count as usize);
    let initial = current_jpeg_bytes();
    for i in 0..req.count {
        let mut buf = V4l2Buffer {
            index: i,
            type_: V4L2_BUF_TYPE_VIDEO_OUTPUT,
            memory: V4L2_MEMORY_MMAP,
            ..Default::default()
        };
        if unsafe { libc::ioctl(fd, VIDIOC_QUERYBUF, &mut buf as *mut V4l2Buffer) } < 0 {
            free_mmaps(fd, &mut bufs);
            return Err(format!("VIDIOC_QUERYBUF({}) failed: {}", i, std::io::Error::last_os_error()));
        }
        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                buf.length as usize,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                fd,
                buf.offset as libc::off_t,
            )
        };
        if ptr == libc::MAP_FAILED {
            free_mmaps(fd, &mut bufs);
            return Err(format!("mmap({}) failed: {}", i, std::io::Error::last_os_error()));
        }
        let mut mb = MmapBuf { ptr, len: buf.length as usize };
        let written = mb.write_frame(&initial);
        bufs.push(mb);

        buf.bytesused = written as u32;
        if unsafe { libc::ioctl(fd, VIDIOC_QBUF, &mut buf as *mut V4l2Buffer) } < 0 {
            free_mmaps(fd, &mut bufs);
            return Err(format!("initial VIDIOC_QBUF({}) failed: {}", i, std::io::Error::last_os_error()));
        }
    }

    let mut buf_type = V4L2_BUF_TYPE_VIDEO_OUTPUT;
    if unsafe { libc::ioctl(fd, VIDIOC_STREAMON, &mut buf_type as *mut u32) } < 0 {
        free_mmaps(fd, &mut bufs);
        return Err(format!("VIDIOC_STREAMON failed: {}", std::io::Error::last_os_error()));
    }

    info!("UVC MJPEG streaming started ({}x{}, {} bufs)", VCAM_WIDTH, VCAM_HEIGHT, bufs.len());
    Ok(bufs)
}

fn send_uvc_response(fd: c_int, mut resp: UvcRequestData) {
    let rc = unsafe { libc::ioctl(fd, UVCIOC_SEND_RESPONSE, &mut resp as *mut UvcRequestData) };
    if rc < 0 {
        debug!("UVCIOC_SEND_RESPONSE failed: {}", std::io::Error::last_os_error());
    }
}

fn run_uvc_device_loop(dev_path: &str) -> Result<(), String> {
    let c_path = CString::new(dev_path).map_err(|e| e.to_string())?;
    let raw_fd = unsafe { libc::open(c_path.as_ptr(), libc::O_RDWR | libc::O_NONBLOCK) };
    if raw_fd < 0 {
        return Err(format!("open failed: {}", std::io::Error::last_os_error()));
    }
    let fd_guard = FdGuard(raw_fd);
    let fd = fd_guard.0;

    for ev_type in [
        UVC_EVENT_CONNECT,
        UVC_EVENT_DISCONNECT,
        UVC_EVENT_STREAMON,
        UVC_EVENT_STREAMOFF,
        UVC_EVENT_SETUP,
        UVC_EVENT_DATA,
    ] {
        let mut sub = V4l2EventSubscription { type_: ev_type, ..Default::default() };
        if unsafe { libc::ioctl(fd, VIDIOC_SUBSCRIBE_EVENT, &mut sub as *mut V4l2EventSubscription) } < 0 {
            return Err(format!(
                "VIDIOC_SUBSCRIBE_EVENT(0x{:x}) failed: {}",
                ev_type,
                std::io::Error::last_os_error()
            ));
        }
    }

    let mut bufs: Vec<MmapBuf> = Vec::new();
    let mut streaming = false;
    let mut interval_100ns = SUPPORTED_INTERVALS_100NS[0];
    let (streaming_intf, max_payload) = read_uvc_configfs_info();
    warn!("UVC configfs: streaming_intf={}, max_payload={}", streaming_intf, max_payload);
    let mut pending_cs: u8 = 0;
    let mut last_push = Instant::now();

    loop {
        if !Path::new(dev_path).exists() {
            info!("UVC device {} disappeared", dev_path);
            break;
        }

        let events = if streaming {
            libc::POLLPRI | libc::POLLOUT
        } else {
            libc::POLLPRI
        };
        let mut pfd = libc::pollfd { fd, events, revents: 0 };
        let rc = unsafe { libc::poll(&mut pfd, 1, 100) };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            free_mmaps(fd, &mut bufs);
            return Err(format!("poll failed: {}", err));
        }
        if rc == 0 {
            continue;
        }

        if (pfd.revents & libc::POLLPRI) != 0 {
            let mut ev = V4l2Event::default();
            while unsafe { libc::ioctl(fd, VIDIOC_DQEVENT, &mut ev as *mut V4l2Event) } == 0 {
                match ev.type_ {
                    UVC_EVENT_CONNECT => info!("UVC host connected"),
                    UVC_EVENT_DISCONNECT => {
                        info!("UVC host disconnected");
                        if streaming {
                            free_mmaps(fd, &mut bufs);
                            streaming = false;
                        }
                    }
                    UVC_EVENT_STREAMON => {
                        warn!("UVC host requested STREAMON");
                        if !streaming {
                            match start_streaming(fd) {
                                Ok(new_bufs) => {
                                    bufs = new_bufs;
                                    streaming = true;
                                    last_push = Instant::now();
                                }
                                Err(e) => warn!("Failed to start UVC streaming: {}", e),
                            }
                        }
                    }
                    UVC_EVENT_STREAMOFF => {
                        warn!("UVC host requested STREAMOFF");
                        if streaming {
                            free_mmaps(fd, &mut bufs);
                            streaming = false;
                        }
                    }
                    UVC_EVENT_SETUP => {
                        let req_type = ev.u[0];
                        let req = ev.u[1];
                        let w_value = u16::from_le_bytes([ev.u[2], ev.u[3]]);
                        let w_index = u16::from_le_bytes([ev.u[4], ev.u[5]]);
                        let w_length = u16::from_le_bytes([ev.u[6], ev.u[7]]) as usize;
                        let entity = (w_index >> 8) as u8;
                        let intf = (w_index & 0xFF) as u8;
                        let cs = (w_value >> 8) as u8;

                        let resp = if (req_type & 0x60) == 0x20 && entity == 0 && intf == streaming_intf {
                            // Video Streaming interface (VS_PROBE_CONTROL / VS_COMMIT_CONTROL)
                            match req {
                                UVC_SET_CUR => {
                                    pending_cs = cs;
                                    UvcRequestData {
                                        length: w_length.min(34) as i32,
                                        data: [0u8; 60],
                                    }
                                }
                                UVC_GET_CUR | UVC_GET_MIN | UVC_GET_MAX | UVC_GET_DEF => {
                                    if cs == UVC_VS_PROBE_CONTROL || cs == UVC_VS_COMMIT_CONTROL {
                                        build_streaming_ctrl(interval_100ns, max_payload, w_length)
                                    } else {
                                        UvcRequestData { length: w_length.min(60) as i32, data: [0u8; 60] }
                                    }
                                }
                                UVC_GET_RES => UvcRequestData {
                                    length: w_length.min(34) as i32,
                                    data: [0u8; 60],
                                },
                                UVC_GET_LEN => {
                                    let mut r = UvcRequestData::default();
                                    let l = w_length.min(2);
                                    r.length = l as i32;
                                    let bytes = 34u16.to_le_bytes();
                                    r.data[..l].copy_from_slice(&bytes[..l]);
                                    r
                                }
                                UVC_GET_INFO => {
                                    let mut r = UvcRequestData::default();
                                    r.length = 1;
                                    r.data[0] = 0x03;
                                    r
                                }
                                _ => UvcRequestData { length: w_length.min(60) as i32, data: [0u8; 60] },
                            }
                        } else {
                            // Video Control interface / processing unit / camera terminal
                            match req {
                                UVC_GET_INFO => {
                                    let mut r = UvcRequestData::default();
                                    r.length = 1;
                                    r.data[0] = 0x03;
                                    r
                                }
                                UVC_GET_LEN => {
                                    let mut r = UvcRequestData::default();
                                    let l = w_length.min(2);
                                    r.length = l as i32;
                                    let bytes = 2u16.to_le_bytes();
                                    r.data[..l].copy_from_slice(&bytes[..l]);
                                    r
                                }
                                _ => UvcRequestData {
                                    length: w_length.min(60) as i32,
                                    data: [0u8; 60],
                                },
                            }
                        };
                        send_uvc_response(fd, resp);
                    }
                    UVC_EVENT_DATA => {
                        let data_len = i32::from_le_bytes([ev.u[0], ev.u[1], ev.u[2], ev.u[3]])
                            .max(0) as usize;
                        if (pending_cs == UVC_VS_PROBE_CONTROL || pending_cs == UVC_VS_COMMIT_CONTROL)
                            && data_len >= 8
                        {
                            let req_interval =
                                u32::from_le_bytes([ev.u[8], ev.u[9], ev.u[10], ev.u[11]]);
                            interval_100ns = clamp_interval_100ns(req_interval);
                        }
                        pending_cs = 0;
                    }
                    _ => {}
                }
            }
        }

        if streaming && (pfd.revents & libc::POLLOUT) != 0 {
            let mut buf = V4l2Buffer {
                type_: V4L2_BUF_TYPE_VIDEO_OUTPUT,
                memory: V4L2_MEMORY_MMAP,
                ..Default::default()
            };
            if unsafe { libc::ioctl(fd, VIDIOC_DQBUF, &mut buf as *mut V4l2Buffer) } == 0 {
                // Gentle pacing so idle placeholder frames don't spin the CPU
                let min_gap = Duration::from_nanos((interval_100ns as u64) * 100);
                if last_push.elapsed() < min_gap {
                    let sleep_for = min_gap.saturating_sub(last_push.elapsed()).min(Duration::from_millis(50));
                    std::thread::sleep(sleep_for);
                }
                let idx = buf.index as usize;
                let frame = current_jpeg_bytes();
                let bytesused = if let Some(mb) = bufs.get_mut(idx) {
                    mb.write_frame(&frame)
                } else {
                    0
                };
                buf.bytesused = bytesused as u32;
                buf.field = V4L2_FIELD_NONE;
                if unsafe { libc::ioctl(fd, VIDIOC_QBUF, &mut buf as *mut V4l2Buffer) } < 0 {
                    warn!("VIDIOC_QBUF failed: {}", std::io::Error::last_os_error());
                    free_mmaps(fd, &mut bufs);
                    streaming = false;
                } else {
                    last_push = Instant::now();
                }
            }
        }

        if (pfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0 {
            free_mmaps(fd, &mut bufs);
            streaming = false;
        }
    }

    free_mmaps(fd, &mut bufs);
    Ok(())
}
