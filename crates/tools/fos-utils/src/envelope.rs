//! Appendix D robot JSON envelope builder for `fos-utils` (`RUN.02 G3`, `fos-rviv`).
#![forbid(unsafe_code)]

pub fn escape_json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

pub fn ok_envelope(
    command: &str,
    dry_run: bool,
    row_count: usize,
    truncated: bool,
    rows: &[String],
) -> String {
    let items: Vec<String> = rows.iter().map(|r| escape_json_str(r)).collect();
    format!(
        "{{\"command\":{},\"data\":{{\"row_count\":{row_count},\"rows\":[{}],\"truncated\":{truncated}}},\"dry_run\":{dry_run},\"ok\":true,\"schema_version\":\"1.0\"}}",
        escape_json_str(command),
        items.join(",")
    )
}

pub fn error_envelope(command: &str, code: &str, message: &str) -> String {
    format!(
        "{{\"command\":{},\"error\":{{\"code\":{},\"message\":{}}},\"ok\":false,\"schema_version\":\"1.0\"}}",
        escape_json_str(command),
        escape_json_str(code),
        escape_json_str(message)
    )
}
