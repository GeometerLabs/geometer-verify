//! Server-sent events, as much as the gateway needs: cut a byte stream into events, and read an event's name and data.
//! The gateway seals one frame per event, so the client receives whole events and a policy can hold one back.

/// Cuts incoming bytes into complete events (each ending in a blank line, `\n\n` or `\r\n\r\n`), keeping the
/// incomplete tail for the next push. An event is returned with its terminator, exactly as received, so
/// forwarding it changes nothing.
#[derive(Default)]
pub struct EventSplitter {
    buf: Vec<u8>,
}

impl EventSplitter {
    pub fn push(&mut self, bytes: &[u8]) -> Vec<Vec<u8>> {
        self.buf.extend_from_slice(bytes);
        let mut out = Vec::new();
        loop {
            let Some((end, _)) = find_terminator(&self.buf) else { break };
            out.push(self.buf.drain(..end).collect());
        }
        out
    }
    /// Bytes after the last complete event (a stream that ends mid-event).
    pub fn rest(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.buf)
    }
}

/// Index just after the first blank line, and the terminator's length.
fn find_terminator(b: &[u8]) -> Option<(usize, usize)> {
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'\n' {
            if b.get(i + 1) == Some(&b'\n') {
                return Some((i + 2, 2));
            }
            if b.get(i + 1) == Some(&b'\r') && b.get(i + 2) == Some(&b'\n') {
                return Some((i + 3, 3));
            }
        }
        i += 1;
    }
    None
}

/// One event's `event:` name and its `data:` lines joined with `\n` (the SSE rule). Comments and other fields are ignored.
pub fn parse_event(raw: &[u8]) -> (Option<String>, String) {
    let text = String::from_utf8_lossy(raw);
    let (mut name, mut data) = (None, Vec::new());
    for line in text.lines() {
        if let Some(v) = line.strip_prefix("data:") {
            data.push(v.strip_prefix(' ').unwrap_or(v).to_string());
        } else if let Some(v) = line.strip_prefix("event:") {
            name = Some(v.trim().to_string());
        }
    }
    (name, data.join("\n"))
}

/// An event with only a `data:` line.
pub fn data_event(json: &str) -> Vec<u8> {
    format!("data: {json}\n\n").into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn events_are_cut_at_blank_lines_across_pushes_and_returned_unchanged() {
        let mut s = EventSplitter::default();
        assert!(s.push(b"data: {\"a\":1}\n").is_empty());
        let e = s.push(b"\ndata: two\r\n\r\ndata: thr");
        assert_eq!(e, vec![b"data: {\"a\":1}\n\n".to_vec(), b"data: two\r\n\r\n".to_vec()]);
        assert_eq!(s.rest(), b"data: thr");
    }

    #[test]
    fn name_and_data_are_read() {
        assert_eq!(parse_event(b"event: response.completed\ndata: {\"x\":1}\n\n"), (Some("response.completed".into()), "{\"x\":1}".into()));
        assert_eq!(parse_event(b": comment\ndata: a\ndata: b\n\n"), (None, "a\nb".into()));
        assert_eq!(parse_event(b"data: [DONE]\n\n").1, "[DONE]");
    }
}
