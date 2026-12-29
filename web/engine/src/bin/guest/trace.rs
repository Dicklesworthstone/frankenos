//! What the machine did, one JSON object to a line on standard error, for the page to draw.
use fos_frame_api::trap::{LoadedImage, PageAccess};
use std::io::Write;
use std::sync::atomic::{AtomicU64, Ordering};

/// Instructions the processor has run since the machine was switched on.
static RAN: AtomicU64 = AtomicU64::new(0);
pub fn ran(more: u64) {
    RAN.fetch_add(more, Ordering::Relaxed);
}
/// Reports the count, at each moment that the machine comes to rest.
pub fn rest() {
    line(format_args!(
        r#"{{"on":"ran","count":{}}}"#,
        RAN.load(Ordering::Relaxed)
    ));
}

fn line(text: std::fmt::Arguments<'_>) {
    // One write for the whole line. Without a listener there is nobody to tell.
    let _ = std::io::stderr().write_all(format!("{text}\n").as_bytes());
}

pub fn text(kind: &str, value: &str) {
    let kind: String = kind
        .chars()
        .filter(|c| !matches!(c, '"' | '\\' | '\0'..='\x1F'))
        .collect();
    let value: String = value
        .chars()
        .filter(|c| !matches!(c, '"' | '\\' | '\0'..='\x1F'))
        .collect();
    line(format_args!(r#"{{"on":"{kind}","text":"{value}"}}"#));
}

pub fn start(id: u32) {
    line(format_args!(r#"{{"on":"start","id":{id}}}"#));
}
pub fn fork(parent: u32, id: u32) {
    line(format_args!(
        r#"{{"on":"fork","id":{id},"parent":{parent}}}"#
    ));
}
pub fn switch(id: u32) {
    line(format_args!(r#"{{"on":"switch","id":{id}}}"#));
}
pub fn gone(id: u32) {
    line(format_args!(r#"{{"on":"gone","id":{id}}}"#));
}

/// One system call, and the kernel's answer once it has one.
pub fn call(id: u32, (nr, args): (u64, [u64; 6]), result: Option<u64>) {
    let result = result.map_or("null".into(), |v| (v as i64).to_string());
    line(format_args!(
        r#"{{"on":"call","id":{id},"nr":{nr},"args":{:?},"result":{result}}}"#,
        args.map(|a| a as i64)
    ));
}

/// The program broke a rule of its memory: which instruction, which address, and what the kernel
/// lets it do there.
pub fn fault(id: u32, pc: u64, image: &LoadedImage, va: Option<u64>) {
    let at = va.unwrap_or(pc);
    let access = match image.access(at) {
        None => "---",
        Some(PageAccess::Read) => "r--",
        Some(PageAccess::ReadWrite) => "rw-",
        Some(PageAccess::ReadExecute) => "r-x",
    };
    line(format_args!(
        r#"{{"on":"fault","id":{id},"pc":{pc},"at":{at},"access":"{access}","undefined":{}}}"#,
        va.is_none()
    ));
}

pub fn disk_read(sector: usize, count: usize) {
    line(format_args!(
        r#"{{"on":"read","sector":{sector},"count":{count}}}"#
    ));
}
pub fn disk_write(sector: usize) {
    line(format_args!(r#"{{"on":"write","sector":{sector}}}"#));
}
pub fn disk_flush() {
    line(format_args!(r#"{{"on":"flush"}}"#));
}

/// A record of the audit log as it lies on the disk, for the page to check the chain of hashes.
pub fn audit(record: &[u8]) {
    let hex: String = record.iter().map(|b| format!("{b:02x}")).collect();
    line(format_args!(r#"{{"on":"audit","record":"{hex}"}}"#));
}

/// A packet that reached the wire.
pub fn sent(ip: &[u8], port: &[u8], payload: &[u8]) {
    let ([a, b, c, d], [p0, p1]) = (ip, port) else {
        return;
    };
    let text = String::from_utf8_lossy(payload);
    let text: String = text
        .chars()
        .filter(|c| !matches!(c, '"' | '\\' | '\0'..='\x1F'))
        .collect();
    let port = u16::from_be_bytes([*p0, *p1]);
    line(format_args!(
        r#"{{"on":"sent","to":"{a}.{b}.{c}.{d}:{port}","bytes":{},"text":"{text}"}}"#,
        payload.len()
    ));
}

/// Input has ended, so the machine is switched off.
pub fn end() -> ! {
    line(format_args!(r#"{{"on":"off"}}"#));
    std::process::exit(0)
}
