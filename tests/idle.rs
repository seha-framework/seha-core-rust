use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::time::Duration;

use seha_core::gateway::http::{self, Limits, Response, accept_pause};

/// CPU time of this process, user and system, from ps.
fn cpu_time() -> Option<Duration> {
    let out = std::process::Command::new("ps")
        .args(["-o", "time=", "-p", &std::process::id().to_string()])
        .output()
        .ok()?;
    let text = String::from_utf8(out.stdout).ok()?;
    let mut secs = 0.0;
    for part in text.trim().split(':') {
        secs = secs * 60.0 + part.parse::<f64>().ok()?;
    }
    Some(Duration::from_secs_f64(secs))
}

#[test]
fn idle_server_is_quiet() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let limits = Limits {
        body_limit: 1 << 20,
        read_timeout: Duration::from_secs(10),
        write_timeout: Duration::from_secs(10),
        idle: Duration::from_secs(60),
    };
    std::thread::spawn(move || {
        http::serve(listener, 4, limits, |_| Response {
            status: 204,
            ..Response::default()
        })
    });
    let mut keep = TcpStream::connect(addr).unwrap();
    keep.write_all(b"GET / HTTP/1.1\r\nHost: x\r\n\r\n")
        .unwrap();
    let mut buf = [0u8; 1024];
    let _ = keep.read(&mut buf).unwrap();
    let mut half = TcpStream::connect(addr).unwrap();
    half.write_all(b"GET / HTTP/1.1\r\nHo").unwrap();
    let _silent = TcpStream::connect(addr).unwrap();

    std::thread::sleep(Duration::from_millis(200));
    let Some(before) = cpu_time() else { return };
    std::thread::sleep(Duration::from_secs(2));
    let used = cpu_time().unwrap() - before;
    assert!(
        used < Duration::from_millis(300),
        "idle server used {used:?} of CPU in 2 s"
    );
}

#[test]
fn accept_pause_grows_and_caps() {
    let mut p = Duration::ZERO;
    p = accept_pause(p);
    assert_eq!(p, Duration::from_millis(5));
    for _ in 0..20 {
        p = accept_pause(p);
    }
    assert_eq!(p, Duration::from_secs(1));
}
