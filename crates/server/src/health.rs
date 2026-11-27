//! A bounded kubelet readiness path independent of filesystem RPC admission.
use std::{
    io::{self, Read, Write},
    net::{TcpListener, TcpStream},
    thread,
    time::{Duration, Instant},
};

const MAX_HEADERS: usize = 4096;
const HEADER_DEADLINE: Duration = Duration::from_millis(500);

pub fn start(listen: &str) -> io::Result<()> {
    let listener = TcpListener::bind(listen)?;
    thread::Builder::new()
        .name("dtfs-health".into())
        .stack_size(128 * 1024)
        .spawn(move || {
            for connection in listener.incoming() {
                match connection {
                    Ok(stream) => {
                        let _ = serve(stream);
                    }
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
                    Err(error) => {
                        eprintln!("dtfs readiness listener stopped: {error}");
                        break;
                    }
                }
            }
        })?;
    Ok(())
}

fn serve(mut stream: TcpStream) -> io::Result<()> {
    let mut request = [0; MAX_HEADERS];
    let mut used = 0;
    let deadline = Instant::now() + HEADER_DEADLINE;
    let complete = loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if used == request.len() || remaining.is_zero() {
            break false;
        }
        stream.set_read_timeout(Some(remaining))?;
        let size = stream.read(&mut request[used..])?;
        if size == 0 {
            break false;
        }
        // Only new bytes and the preceding delimiter prefix can add a match.
        let start = used.saturating_sub(3);
        used += size;
        if request[start..used]
            .windows(4)
            .any(|window| window == b"\r\n\r\n")
        {
            break true;
        }
    };
    stream.set_write_timeout(Some(HEADER_DEADLINE))?;
    if !complete {
        return stream.write_all(
            b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        );
    }
    let line = request[..used]
        .split(|byte| *byte == b'\n')
        .next()
        .unwrap_or_default();
    if matches!(
        line,
        b"GET /healthz HTTP/1.1\r" | b"GET /healthz HTTP/1.0\r"
    ) {
        stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 14\r\nConnection: close\r\n\r\n{\"alive\":true}")
    } else {
        stream
            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(bytes: &[u8]) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let mut peer = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
        let (server, _) = listener.accept().unwrap();
        let responder = thread::spawn(move || serve(server).unwrap());
        peer.write_all(bytes).unwrap();
        peer.shutdown(std::net::Shutdown::Write).unwrap();
        peer.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
        let mut response = String::new();
        peer.read_to_string(&mut response).unwrap();
        responder.join().unwrap();
        response
    }

    #[test]
    fn health_has_fixed_framing_and_no_data_routes() {
        let response = request(b"GET /healthz HTTP/1.1\r\nHost: localhost\r\n\r\n");
        let (headers, body) = response.split_once("\r\n\r\n").unwrap();
        assert!(headers.starts_with("HTTP/1.1 200 OK"));
        assert!(headers.contains(&format!("Content-Length: {}\r\n", body.len())));
        assert_eq!(body, "{\"alive\":true}");
        assert!(request(b"POST /api/v1/rpc HTTP/1.1\r\n\r\n").starts_with("HTTP/1.1 404"));
        assert!(request(b"GET /healthz HTTP/1.1\r\n").starts_with("HTTP/1.1 400"));
    }
}
