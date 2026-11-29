use std::{
    fs,
    io::{self, Read, Write},
    net::{TcpListener, TcpStream},
    path::{Component, Path, PathBuf},
    sync::mpsc::{self, TryRecvError},
    thread,
    time::{Duration, Instant},
};

const ADDRESS: &str = "0.0.0.0:8080";
const MAX_REQUEST_BYTES: usize = 8192;

pub struct FileServer {
    listener: TcpListener,
    root: PathBuf,
}

pub fn start(root: PathBuf) -> io::Result<FileServer> {
    if !root.is_dir() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            "files directory does not exist",
        ));
    }
    let root = fs::canonicalize(root)?;
    let listener = TcpListener::bind(ADDRESS).map_err(|error| {
        io::Error::new(
            error.kind(),
            format!("could not start files server on {ADDRESS}: {error}"),
        )
    })?;
    listener.set_nonblocking(true)?;
    eprintln!(
        "files server listening at http://{ADDRESS}/ serving {:?}",
        root
    );
    Ok(FileServer { listener, root })
}

impl FileServer {
    pub fn run(
        &self,
        after_operation: Duration,
        operation: impl FnOnce() -> io::Result<String> + Send + 'static,
        on_complete: impl FnOnce(&io::Result<String>),
    ) -> io::Result<String> {
        let (sender, receiver) = mpsc::channel();
        thread::Builder::new()
            .name("camera-cifs-configure".into())
            .spawn(move || {
                let _ = sender.send(operation());
            })?;

        let result = loop {
            self.serve_pending()?;
            match receiver.try_recv() {
                Ok(result) => {
                    on_complete(&result);
                    break result;
                }
                Err(TryRecvError::Disconnected) => {
                    return Err(io::Error::other("camera configuration worker stopped"));
                }
                Err(TryRecvError::Empty) => thread::sleep(Duration::from_millis(50)),
            }
        };

        eprintln!(
            "files server will keep listening for {} seconds; press Ctrl+C to stop",
            after_operation.as_secs()
        );
        let deadline = Instant::now() + after_operation;
        while Instant::now() < deadline {
            self.serve_pending()?;
            thread::sleep(Duration::from_millis(50));
        }
        result
    }

    fn serve_pending(&self) -> io::Result<()> {
        loop {
            match self.listener.accept() {
                Ok((stream, _)) => serve(stream, &self.root),
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(()),
                Err(error) => return Err(error),
            }
        }
    }
}

fn serve(mut stream: TcpStream, root: &Path) {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    let mut request = Vec::with_capacity(512);
    let mut byte = [0; 1];
    while request.len() < MAX_REQUEST_BYTES {
        match stream.read(&mut byte) {
            Ok(0) => return,
            Ok(_) => request.push(byte[0]),
            Err(_) => return,
        }
        if request.ends_with(b"\r\n\r\n") {
            break;
        }
    }
    if request.len() >= MAX_REQUEST_BYTES && !request.ends_with(b"\r\n\r\n") {
        respond(
            &mut stream,
            431,
            "Request Header Fields Too Large",
            "text/plain",
            b"request too large\n",
            false,
        );
        return;
    }

    let Ok(request) = std::str::from_utf8(&request) else {
        respond(
            &mut stream,
            400,
            "Bad Request",
            "text/plain",
            b"bad request\n",
            false,
        );
        return;
    };
    let Some(line) = request.lines().next() else {
        respond(
            &mut stream,
            400,
            "Bad Request",
            "text/plain",
            b"bad request\n",
            false,
        );
        return;
    };
    let mut parts = line.split_ascii_whitespace();
    let (Some(method), Some(target), Some(version)) = (parts.next(), parts.next(), parts.next())
    else {
        respond(
            &mut stream,
            400,
            "Bad Request",
            "text/plain",
            b"bad request\n",
            false,
        );
        return;
    };
    let peer = stream
        .peer_addr()
        .map(|address| address.to_string())
        .unwrap_or_else(|_| "unknown".into());
    eprintln!("files server access: peer={peer} method={method} target={target:?}");
    if parts.next().is_some() || !matches!(version, "HTTP/1.0" | "HTTP/1.1") {
        respond(
            &mut stream,
            400,
            "Bad Request",
            "text/plain",
            b"bad request\n",
            false,
        );
        return;
    }
    let head_only = method == "HEAD";
    if method != "GET" && !head_only {
        respond(
            &mut stream,
            405,
            "Method Not Allowed",
            "text/plain",
            b"method not allowed\n",
            false,
        );
        return;
    }

    match resolve_file(root, target) {
        Ok(Some(path)) => match fs::read(&path) {
            Ok(body) => {
                let content_type = content_type(&path);
                respond(&mut stream, 200, "OK", content_type, &body, head_only);
            }
            Err(_) => respond(
                &mut stream,
                404,
                "Not Found",
                "text/plain",
                b"not found\n",
                head_only,
            ),
        },
        Ok(None) => respond(
            &mut stream,
            404,
            "Not Found",
            "text/plain",
            b"not found\n",
            head_only,
        ),
        Err(()) => respond(
            &mut stream,
            400,
            "Bad Request",
            "text/plain",
            b"bad request\n",
            head_only,
        ),
    }
}

fn resolve_file(root: &Path, target: &str) -> Result<Option<PathBuf>, ()> {
    let path = target.split('?').next().ok_or(())?;
    let path = percent_decode(path.strip_prefix('/').ok_or(())?)?;
    if path.contains('\\') || path.as_bytes().contains(&0) {
        return Err(());
    }
    let relative = Path::new(&path);
    if relative
        .components()
        .any(|part| !matches!(part, Component::Normal(_) | Component::CurDir))
    {
        return Err(());
    }
    let mut candidate = root.join(relative);
    if candidate.is_dir() {
        candidate.push("index.html");
    }
    let Ok(candidate) = fs::canonicalize(candidate) else {
        return Ok(None);
    };
    if !candidate.starts_with(root) || !candidate.is_file() {
        return Ok(None);
    }
    Ok(Some(candidate))
}

fn percent_decode(path: &str) -> Result<String, ()> {
    let bytes = path.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            let high = *bytes.get(index + 1).ok_or(())?;
            let low = *bytes.get(index + 2).ok_or(())?;
            decoded.push((hex(high).ok_or(())? << 4) | hex(low).ok_or(())?);
            index += 3;
        } else {
            decoded.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8(decoded).map_err(|_| ())
}

fn hex(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn content_type(path: &Path) -> &'static str {
    match path
        .extension()
        .and_then(|ext| ext.to_str())
        .unwrap_or("")
        .to_ascii_lowercase()
        .as_str()
    {
        "html" | "htm" => "text/html; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "csv" => "text/csv; charset=utf-8",
        "gif" => "image/gif",
        "ico" => "image/x-icon",
        "jpeg" | "jpg" => "image/jpeg",
        "js" => "text/javascript; charset=utf-8",
        "json" => "application/json",
        "pdf" => "application/pdf",
        "png" => "image/png",
        "svg" => "image/svg+xml",
        "txt" => "text/plain; charset=utf-8",
        "xml" => "application/xml",
        _ => "application/octet-stream",
    }
}

fn respond(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    content_type: &str,
    body: &[u8],
    head_only: bool,
) {
    let peer = stream
        .peer_addr()
        .map(|address| address.to_string())
        .unwrap_or_else(|_| "unknown".into());
    eprintln!(
        "files server response: peer={peer} status={status} bytes={}",
        body.len()
    );
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\nX-Content-Type-Options: nosniff\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(header.as_bytes());
    if !head_only {
        let _ = stream.write_all(body);
    }
}
