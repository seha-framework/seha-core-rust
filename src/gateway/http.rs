//! A strict HTTP/1.1 server on std::net: bounded headers and bodies,
//! deadlines on every read, a fixed pool of worker threads.

use std::collections::BTreeMap;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{IpAddr, TcpListener, TcpStream};
use std::sync::mpsc::{Receiver, SyncSender, TrySendError, sync_channel};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use super::support::http_date;

pub const MAX_HEADER_BYTES: usize = 16 << 10;
const MAX_REQUESTS_PER_CONN: usize = 1000;

/// The body as read before the pipeline runs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Body {
    Bytes(Vec<u8>),
    /// Longer than the body limit; the rest is not read.
    TooLarge,
}

/// A parsed request. Header names are lower case.
#[derive(Debug, Clone)]
pub struct Request {
    pub method: String,
    /// The request target as sent: path, then an optional ?query.
    pub target: String,
    pub headers: Vec<(String, String)>,
    pub body: Body,
    pub peer: IpAddr,
}

impl Request {
    pub fn new(method: &str, target: &str, peer: IpAddr) -> Request {
        Request {
            method: method.to_string(),
            target: target.to_string(),
            headers: Vec::new(),
            body: Body::Bytes(Vec::new()),
            peer,
        }
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        let name = name.to_ascii_lowercase();
        self.headers
            .iter()
            .find(|(k, _)| *k == name)
            .map(|(_, v)| v.as_str())
    }

    pub fn header_values(&self, name: &str) -> Vec<&str> {
        let name = name.to_ascii_lowercase();
        self.headers
            .iter()
            .filter(|(k, _)| *k == name)
            .map(|(_, v)| v.as_str())
            .collect()
    }

    /// The still percent-encoded path.
    pub fn path(&self) -> &str {
        self.target.split('?').next().unwrap_or("")
    }

    pub fn raw_query(&self) -> &str {
        self.target.split_once('?').map_or("", |(_, q)| q)
    }

    /// Cookies of the request, in order.
    pub fn cookies(&self) -> Vec<(String, String)> {
        let mut out = Vec::new();
        for h in self.header_values("cookie") {
            for part in h.split(';') {
                if let Some((k, v)) = part.trim().split_once('=') {
                    let v = v.trim_matches('"');
                    if !k.is_empty() {
                        out.push((k.to_string(), v.to_string()));
                    }
                }
            }
        }
        out
    }

    pub fn cookie(&self, name: &str) -> Option<String> {
        self.cookies()
            .into_iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v)
    }
}

/// Canonical header name: "ratelimit-policy" → "Ratelimit-Policy".
pub fn canonical(name: &str) -> String {
    let mut up = true;
    name.chars()
        .map(|c| {
            let o = if up {
                c.to_ascii_uppercase()
            } else {
                c.to_ascii_lowercase()
            };
            up = c == '-';
            o
        })
        .collect()
}

#[derive(Debug, Clone, Default)]
pub struct Response {
    pub status: u16,
    /// Canonical name → values, written in sorted order.
    pub headers: BTreeMap<String, Vec<String>>,
    pub body: Vec<u8>,
}

impl Response {
    pub fn set(&mut self, name: &str, value: impl Into<String>) {
        self.headers.insert(canonical(name), vec![value.into()]);
    }

    pub fn add(&mut self, name: &str, value: impl Into<String>) {
        self.headers
            .entry(canonical(name))
            .or_default()
            .push(value.into());
    }

    pub fn get(&self, name: &str) -> Option<&str> {
        self.headers
            .get(&canonical(name))
            .and_then(|v| v.first())
            .map(String::as_str)
    }
}

fn reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        303 => "See Other",
        304 => "Not Modified",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        409 => "Conflict",
        413 => "Request Entity Too Large",
        415 => "Unsupported Media Type",
        422 => "Unprocessable Entity",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        503 => "Service Unavailable",
        505 => "HTTP Version Not Supported",
        _ => "Status",
    }
}

/// Why a request could not be read.
#[derive(Debug)]
pub enum ReadError {
    /// The connection closed or timed out before a request began.
    Closed,
    /// A protocol error: answer with this status and close.
    Bad(u16),
}

struct Deadline {
    end: Instant,
}

impl Deadline {
    fn check(&self) -> Result<(), ReadError> {
        if Instant::now() > self.end {
            Err(ReadError::Bad(408))
        } else {
            Ok(())
        }
    }
}

fn token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

fn read_line(r: &mut impl BufRead, budget: &mut usize, dl: &Deadline) -> Result<String, ReadError> {
    let mut line = Vec::new();
    loop {
        dl.check()?;
        let buf = r.fill_buf().map_err(|_| ReadError::Bad(408))?;
        if buf.is_empty() {
            return Err(ReadError::Bad(400));
        }
        let (take, done) = match buf.iter().position(|&b| b == b'\n') {
            Some(i) => (i + 1, true),
            None => (buf.len(), false),
        };
        if take > *budget {
            return Err(ReadError::Bad(431));
        }
        *budget -= take;
        line.extend_from_slice(&buf[..take]);
        r.consume(take);
        if done {
            break;
        }
    }
    line.pop();
    if line.last() == Some(&b'\r') {
        line.pop();
    }
    String::from_utf8(line).map_err(|_| ReadError::Bad(400))
}

/// Reads one request. idle bounds the wait for its first byte; the header
/// must then arrive within 5 s and the body within body_timeout.
pub fn read_request(
    r: &mut BufReader<TcpStream>,
    peer: IpAddr,
    idle: Duration,
    body_timeout: Duration,
    body_limit: u64,
) -> Result<(Request, bool), ReadError> {
    r.get_ref()
        .set_read_timeout(Some(idle))
        .map_err(|_| ReadError::Closed)?;
    match r.fill_buf() {
        Ok(b) if !b.is_empty() => {}
        _ => return Err(ReadError::Closed),
    }
    let dl = Deadline {
        end: Instant::now() + Duration::from_secs(5),
    };
    let _ = r.get_ref().set_read_timeout(Some(Duration::from_secs(5)));
    let mut budget = MAX_HEADER_BYTES;
    let mut line = read_line(r, &mut budget, &dl)?;
    if line.is_empty() {
        line = read_line(r, &mut budget, &dl)?;
    }
    let mut parts = line.split(' ');
    let (Some(method), Some(target), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(ReadError::Bad(400));
    };
    if !token(method)
        || !target.starts_with('/')
        || target.bytes().any(|b| b <= b' ' || b == 0x7f || b == b'#')
    {
        return Err(ReadError::Bad(400));
    }
    let http10 = match version {
        "HTTP/1.1" => false,
        "HTTP/1.0" => true,
        _ => return Err(ReadError::Bad(505)),
    };
    let mut headers = Vec::new();
    loop {
        let l = read_line(r, &mut budget, &dl)?;
        if l.is_empty() {
            break;
        }
        let Some((k, v)) = l.split_once(':') else {
            return Err(ReadError::Bad(400));
        };
        if !token(k) || v.bytes().any(|b| (b < b' ' && b != b'\t') || b == 0x7f) {
            return Err(ReadError::Bad(400));
        }
        headers.push((
            k.to_ascii_lowercase(),
            v.trim_matches([' ', '\t']).to_string(),
        ));
    }
    let mut req = Request {
        method: method.to_string(),
        target: target.to_string(),
        headers,
        body: Body::Bytes(Vec::new()),
        peer,
    };
    if !http10 && req.header_values("host").len() != 1 {
        return Err(ReadError::Bad(400));
    }
    let conn = req.header("connection").unwrap_or("").to_ascii_lowercase();
    let mut keep = if http10 {
        conn.split(',').any(|t| t.trim() == "keep-alive")
    } else {
        !conn.split(',').any(|t| t.trim() == "close")
    };
    let lengths = req.header_values("content-length");
    let te = req.header_values("transfer-encoding");
    let _ = r.get_ref().set_read_timeout(Some(body_timeout));
    let dl = Deadline {
        end: Instant::now() + body_timeout,
    };
    let continue_ = req
        .header("expect")
        .is_some_and(|e| e.eq_ignore_ascii_case("100-continue"));
    if !te.is_empty() {
        if !lengths.is_empty() || te.len() != 1 || !te[0].eq_ignore_ascii_case("chunked") || http10
        {
            return Err(ReadError::Bad(400));
        }
        if continue_ {
            let _ = r.get_mut().write_all(b"HTTP/1.1 100 Continue\r\n\r\n");
        }
        req.body = read_chunked(r, body_limit, &dl)?;
    } else if !lengths.is_empty() {
        let first = lengths[0];
        if lengths.iter().any(|l| *l != first)
            || first.is_empty()
            || first.len() > 18
            || !first.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(ReadError::Bad(400));
        }
        let n: u64 = first.parse().map_err(|_| ReadError::Bad(400))?;
        if n > body_limit {
            req.body = Body::TooLarge;
        } else {
            if continue_ && n > 0 {
                let _ = r.get_mut().write_all(b"HTTP/1.1 100 Continue\r\n\r\n");
            }
            let mut buf = vec![0u8; n as usize];
            let mut got = 0;
            while got < buf.len() {
                dl.check()?;
                match r.read(&mut buf[got..]) {
                    Ok(0) | Err(_) => return Err(ReadError::Bad(400)),
                    Ok(k) => got += k,
                }
            }
            req.body = Body::Bytes(buf);
        }
    }
    if req.body == Body::TooLarge {
        keep = false;
    }
    Ok((req, keep))
}

fn read_chunked(
    r: &mut BufReader<TcpStream>,
    limit: u64,
    dl: &Deadline,
) -> Result<Body, ReadError> {
    let mut out = Vec::new();
    let mut budget = MAX_HEADER_BYTES;
    loop {
        let line = read_line(r, &mut budget, dl)?;
        let size = line.split(';').next().unwrap_or("").trim();
        if size.is_empty() || size.len() > 15 {
            return Err(ReadError::Bad(400));
        }
        let n = u64::from_str_radix(size, 16).map_err(|_| ReadError::Bad(400))?;
        if n == 0 {
            loop {
                if read_line(r, &mut budget, dl)?.is_empty() {
                    return Ok(Body::Bytes(out));
                }
            }
        }
        if out.len() as u64 + n > limit {
            return Ok(Body::TooLarge);
        }
        let start = out.len();
        out.resize(start + n as usize, 0);
        let mut got = start;
        while got < out.len() {
            dl.check()?;
            match r.read(&mut out[got..]) {
                Ok(0) | Err(_) => return Err(ReadError::Bad(400)),
                Ok(k) => got += k,
            }
        }
        if !read_line(r, &mut budget, dl)?.is_empty() {
            return Err(ReadError::Bad(400));
        }
    }
}

/// Writes a response; HEAD and 204/304 carry no body.
pub fn write_response(
    w: &mut impl Write,
    resp: &Response,
    head: bool,
    keep: bool,
    now_secs: i64,
) -> io::Result<()> {
    let mut out = format!("HTTP/1.1 {} {}\r\n", resp.status, reason(resp.status));
    let mut headers = resp.headers.clone();
    let no_body = matches!(resp.status, 204 | 304) || (100..200).contains(&resp.status);
    if !no_body {
        headers.insert(
            "Content-Length".to_string(),
            vec![resp.body.len().to_string()],
        );
    }
    headers.insert("Date".to_string(), vec![http_date(now_secs)]);
    if !keep {
        headers.insert("Connection".to_string(), vec!["close".to_string()]);
    }
    for (k, vs) in &headers {
        for v in vs {
            let v: String = v.chars().filter(|c| *c != '\r' && *c != '\n').collect();
            out.push_str(&format!("{k}: {v}\r\n"));
        }
    }
    out.push_str("\r\n");
    let mut bytes = out.into_bytes();
    if !head && !no_body {
        bytes.extend_from_slice(&resp.body);
    }
    w.write_all(&bytes)?;
    w.flush()
}

/// A plain-text answer to a request that could not be parsed.
pub fn bad_request(status: u16) -> Response {
    let mut r = Response {
        status,
        ..Response::default()
    };
    r.set("Content-Type", "text/plain; charset=utf-8");
    r.body = format!("{} {}", status, reason(status)).into_bytes();
    r
}

/// Server limits.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    pub body_limit: u64,
    pub read_timeout: Duration,
    pub write_timeout: Duration,
    pub idle: Duration,
}

/// Serves connections with handle until the listener fails.
pub fn serve<F>(listener: TcpListener, workers: usize, limits: Limits, handle: F) -> io::Result<()>
where
    F: Fn(&Request) -> Response + Send + Sync + 'static,
{
    let handle = Arc::new(handle);
    let (tx, rx): (SyncSender<TcpStream>, Receiver<TcpStream>) = sync_channel(workers * 4);
    let rx = Arc::new(Mutex::new(rx));
    for _ in 0..workers {
        let rx = Arc::clone(&rx);
        let handle = Arc::clone(&handle);
        std::thread::spawn(move || {
            loop {
                let next = rx.lock().unwrap_or_else(|e| e.into_inner()).recv();
                let Ok(stream) = next else { return };
                let h = Arc::clone(&handle);
                // A panic in a handler ends this connection only.
                let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    connection(stream, limits, &*h)
                }));
            }
        });
    }
    let mut pause = Duration::ZERO;
    for stream in listener.incoming() {
        let stream = match stream {
            Ok(s) => {
                pause = Duration::ZERO;
                s
            }
            Err(_) => {
                // Accept fails again at once while the cause lasts (no file
                // descriptor left, for one): wait instead of spinning.
                pause = accept_pause(pause);
                std::thread::sleep(pause);
                continue;
            }
        };
        match tx.try_send(stream) {
            Ok(()) => {}
            Err(TrySendError::Full(s)) => {
                let mut s = s;
                let _ = write_response(&mut s, &bad_request(503), false, false, now_secs());
            }
            Err(TrySendError::Disconnected(_)) => {
                return Err(io::Error::other("workers stopped"));
            }
        }
    }
    Ok(())
}

/// The wait after a failed accept: 5 ms, doubled up to 1 s.
pub fn accept_pause(last: Duration) -> Duration {
    if last.is_zero() {
        Duration::from_millis(5)
    } else {
        (last * 2).min(Duration::from_secs(1))
    }
}

pub fn now_secs() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

fn connection(stream: TcpStream, limits: Limits, handle: &dyn Fn(&Request) -> Response) {
    let Ok(peer) = stream.peer_addr() else { return };
    let _ = stream.set_write_timeout(Some(limits.write_timeout));
    let _ = stream.set_nodelay(true);
    let Ok(mut writer) = stream.try_clone() else {
        return;
    };
    let mut reader = BufReader::with_capacity(8 << 10, stream);
    for n in 0..MAX_REQUESTS_PER_CONN {
        let idle = if n == 0 {
            Duration::from_secs(5)
        } else {
            limits.idle
        };
        match read_request(
            &mut reader,
            peer.ip(),
            idle,
            limits.read_timeout,
            limits.body_limit,
        ) {
            Ok((req, keep)) => {
                let keep = keep && n + 1 < MAX_REQUESTS_PER_CONN;
                let resp = handle(&req);
                let head = req.method == "HEAD";
                if write_response(&mut writer, &resp, head, keep, now_secs()).is_err() || !keep {
                    return;
                }
            }
            Err(ReadError::Closed) => return,
            Err(ReadError::Bad(status)) => {
                let _ = write_response(&mut writer, &bad_request(status), false, false, now_secs());
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        assert_eq!(canonical("ratelimit-policy"), "Ratelimit-Policy");
        assert_eq!(canonical("X-CONTENT-type"), "X-Content-Type");
    }

    #[test]
    fn writes() {
        let mut r = Response {
            status: 200,
            ..Default::default()
        };
        r.set("seha-trace", "T");
        r.body = b"{}".to_vec();
        let mut out = Vec::new();
        write_response(&mut out, &r, false, true, 0).unwrap();
        assert_eq!(
            String::from_utf8(out).unwrap(),
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nDate: Thu, 01 Jan 1970 00:00:00 GMT\r\nSeha-Trace: T\r\n\r\n{}"
        );
    }

    #[test]
    fn cookies() {
        let mut r = Request::new("GET", "/a?b=1", "127.0.0.1".parse().unwrap());
        r.headers.push(("cookie".into(), "a=1; b=\"2\"".into()));
        assert_eq!(r.cookie("b").as_deref(), Some("2"));
        assert_eq!((r.path(), r.raw_query()), ("/a", "b=1"));
    }
}
