#[cfg(unix)]
use std::path::Path;
use std::sync::Arc;

use shared_types::ipc::{error_codes, RpcRequest, RpcResponse};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::sync::watch;

use crate::error::ServiceError;
use crate::service::GuardService;

/// Handle a single authenticated IPC connection using bounded newline-delimited JSON-RPC 2.0.
async fn serve_rpc_connection<S>(
    stream: S,
    service: Arc<GuardService>,
    max_frame_bytes: usize,
) where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (reader_half, mut writer_half) = tokio::io::split(stream);
    let mut reader = BufReader::new(reader_half);
    let mut buf = Vec::with_capacity(1024);

    loop {
        buf.clear();
        let read_result = read_bounded_line(&mut reader, &mut buf, max_frame_bytes).await;
        match read_result {
            Ok(BoundedLine::Eof) => break,
            Ok(BoundedLine::TooLarge) => {
                let err_resp = RpcResponse::failure(
                    None,
                    error_codes::INVALID_REQUEST,
                    "IPC request frame exceeds maximum allowed size",
                    None,
                );
                let _ = write_json_line(&mut writer_half, &err_resp).await;
                break;
            }
            Ok(BoundedLine::Line) => {
                let trimmed = std::str::from_utf8(&buf).map(str::trim);
                let response = match trimmed {
                    Ok("") => continue,
                    Ok(line) => match serde_json::from_str::<RpcRequest>(line) {
                        Ok(req) => service.handle_rpc_request(req).await,
                        Err(_) => RpcResponse::parse_error(
                            "malformed or non-compliant JSON-RPC 2.0 request",
                        ),
                    },
                    Err(_) => RpcResponse::parse_error("IPC request is not valid UTF-8"),
                };
                if write_json_line(&mut writer_half, &response).await.is_err() {
                    break;
                }
            }
            Err(_) => break,
        }
    }
}

enum BoundedLine {
    Eof,
    Line,
    TooLarge,
}

async fn read_bounded_line<R: AsyncBufReadExt + Unpin>(
    reader: &mut R,
    out: &mut Vec<u8>,
    max_bytes: usize,
) -> std::io::Result<BoundedLine> {
    loop {
        let available = reader.fill_buf().await?;
        if available.is_empty() {
            return if out.is_empty() {
                Ok(BoundedLine::Eof)
            } else {
                Ok(BoundedLine::Line)
            };
        }

        if let Some(pos) = available.iter().position(|&b| b == b'\n') {
            if out.len().saturating_add(pos + 1) > max_bytes {
                reader.consume(pos + 1);
                return Ok(BoundedLine::TooLarge);
            }
            out.extend_from_slice(&available[..=pos]);
            reader.consume(pos + 1);
            return Ok(BoundedLine::Line);
        }

        let len = available.len();
        if out.len().saturating_add(len) > max_bytes {
            reader.consume(len);
            return Ok(BoundedLine::TooLarge);
        }
        out.extend_from_slice(available);
        reader.consume(len);
    }
}

async fn write_json_line<W: AsyncWrite + Unpin>(
    writer: &mut W,
    response: &RpcResponse,
) -> std::io::Result<()> {
    let mut encoded = serde_json::to_vec(response)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    encoded.push(b'\n');
    writer.write_all(&encoded).await?;
    writer.flush().await
}

/// Run the local IPC server until `shutdown_rx` signals `true`.
///
/// - Unix/macOS: Unix Domain Socket with parent directory trust checks, strict permissions,
///   and kernel peer PID + executable allowlist verification on every connection.
/// - Windows: Named Pipe with explicit protected DACL (`SYSTEM` + `Administrators` +
///   `Authenticated Users`, remote clients rejected) and `GetNamedPipeClientProcessId` +
///   `QueryFullProcessImageNameW` peer allowlist verification.
pub async fn run_ipc_server(
    service: Arc<GuardService>,
    shutdown_rx: watch::Receiver<bool>,
) -> Result<(), ServiceError> {
    #[cfg(unix)]
    {
        unix_ipc::run_unix_server(service, shutdown_rx).await
    }

    #[cfg(windows)]
    {
        windows_ipc::run_windows_pipe_server(service, shutdown_rx).await
    }
}

#[cfg(unix)]
mod unix_ipc {
    use std::fs;
    use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
    use std::path::{Path, PathBuf};
    use std::sync::Arc;

    use tokio::net::UnixListener;
    use tokio::sync::watch;

    use crate::error::ServiceError;
    use crate::service::GuardService;

    /// Prepare a Unix Domain Socket listener after validating parent directory trust boundaries
    /// and safely removing only a stale socket (never unlinking symlinks or regular files).
    pub fn bind_unix_listener(
        socket_path: &Path,
        socket_mode: u32,
    ) -> Result<UnixListener, ServiceError> {
        if !socket_path.is_absolute() {
            return Err(ServiceError::SecurityBoundary {
                path: socket_path.to_path_buf(),
                reason: "Unix socket path must be absolute".into(),
            });
        }

        let parent = socket_path
            .parent()
            .ok_or_else(|| ServiceError::SecurityBoundary {
                path: socket_path.to_path_buf(),
                reason: "Unix socket path has no parent directory".into(),
            })?;

        verify_unix_socket_parent_trust(parent)?;

        // Never unlink arbitrary files or symlinks; only remove a stale Unix socket.
        match fs::symlink_metadata(socket_path) {
            Ok(meta) => {
                if meta.file_type().is_symlink() || !meta.file_type().is_socket() {
                    return Err(ServiceError::SecurityBoundary {
                        path: socket_path.to_path_buf(),
                        reason: "refusing to overwrite existing non-socket path".into(),
                    });
                }
                fs::remove_file(socket_path).map_err(|source| ServiceError::Io {
                    path: socket_path.to_path_buf(),
                    source,
                })?;
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(source) => {
                return Err(ServiceError::Io {
                    path: socket_path.to_path_buf(),
                    source,
                });
            }
        }

        let listener = UnixListener::bind(socket_path).map_err(|source| ServiceError::Io {
            path: socket_path.to_path_buf(),
            source,
        })?;

        fs::set_permissions(socket_path, fs::Permissions::from_mode(socket_mode & 0o777))
            .map_err(|source| ServiceError::Io {
                path: socket_path.to_path_buf(),
                source,
            })?;

        Ok(listener)
    }

    fn verify_unix_socket_parent_trust(parent: &Path) -> Result<(), ServiceError> {
        let meta = fs::symlink_metadata(parent).map_err(|source| ServiceError::Io {
            path: parent.to_path_buf(),
            source,
        })?;

        // On macOS, `/var/run` is a root-owned OS symlink to `/private/var/run`.
        // Reject all other symlink parents.
        let effective_parent: PathBuf = if meta.file_type().is_symlink() {
            #[cfg(target_os = "macos")]
            {
                if parent == Path::new("/var/run") && meta.uid() == 0 {
                    fs::canonicalize(parent).map_err(|source| ServiceError::Io {
                        path: parent.to_path_buf(),
                        source,
                    })?
                } else {
                    return Err(ServiceError::SecurityBoundary {
                        path: parent.to_path_buf(),
                        reason: "socket parent directory must not be a symlink".into(),
                    });
                }
            }
            #[cfg(not(target_os = "macos"))]
            {
                return Err(ServiceError::SecurityBoundary {
                    path: parent.to_path_buf(),
                    reason: "socket parent directory must not be a symlink".into(),
                });
            }
        } else {
            parent.to_path_buf()
        };

        let dir_meta = fs::symlink_metadata(&effective_parent).map_err(|source| ServiceError::Io {
            path: effective_parent.clone(),
            source,
        })?;
        if !dir_meta.is_dir() {
            return Err(ServiceError::SecurityBoundary {
                path: effective_parent,
                reason: "socket parent must be a directory".into(),
            });
        }

        let mode = dir_meta.permissions().mode() & 0o7777;
        if (mode & 0o022) != 0 {
            return Err(ServiceError::SecurityBoundary {
                path: effective_parent,
                reason: format!(
                    "socket parent directory must not be group- or world-writable (mode {mode:04o})"
                ),
            });
        }

        let owner = dir_meta.uid();
        let euid = unsafe { libc::geteuid() };
        if owner != euid && owner != 0 {
            return Err(ServiceError::SecurityBoundary {
                path: effective_parent,
                reason: format!(
                    "socket parent directory must be owned by current user ({euid}) or root (got {owner})"
                ),
            });
        }

        Ok(())
    }

    pub(super) async fn run_unix_server(
        service: Arc<GuardService>,
        shutdown_rx: watch::Receiver<bool>,
    ) -> Result<(), ServiceError> {
        let socket_path = PathBuf::from(&service.config().ipc.endpoint);
        let listener = bind_unix_listener(&socket_path, service.config().ipc.unix_socket_mode)?;
        super::serve_unix_listener(listener, service, shutdown_rx).await;
        let _ = fs::remove_file(&socket_path);
        Ok(())
    }
}

/// Bind and run a Unix IPC server from an already-bound listener (convenient for zero-race tests).
#[cfg(unix)]
pub use unix_ipc::bind_unix_listener;

#[cfg(unix)]
pub async fn serve_unix_listener(
    listener: tokio::net::UnixListener,
    service: Arc<GuardService>,
    mut shutdown_rx: watch::Receiver<bool>,
) {
    let max_frame_bytes = service.config().ipc.max_frame_bytes;
    loop {
        tokio::select! {
            changed = shutdown_rx.changed() => {
                if changed.is_err() || *shutdown_rx.borrow() {
                    break;
                }
            }
            accepted = listener.accept() => {
                let (mut stream, _) = match accepted {
                    Ok(pair) => pair,
                    Err(_) => continue,
                };
                let svc = Arc::clone(&service);
                tokio::spawn(async move {
                    let peer_check = crate::peer_auth::unix_peer_identity(&stream)
                        .and_then(|peer| crate::peer_auth::verify_peer_identity(&peer, &svc.config().peer_auth));
                    if let Err(err) = peer_check {
                        let resp = RpcResponse::failure(
                            None,
                            error_codes::UNAUTHORIZED_PEER,
                            err.to_string(),
                            None,
                        );
                        let _ = write_json_line(&mut stream, &resp).await;
                        let _ = stream.shutdown().await;
                        return;
                    }
                    serve_rpc_connection(stream, svc, max_frame_bytes).await;
                });
            }
        }
    }
}

#[cfg(windows)]
mod windows_ipc {
    use std::ffi::c_void;
    use std::os::windows::io::AsRawHandle;
    use std::ptr;
    use std::sync::Arc;

    use shared_types::ipc::{error_codes, RpcResponse};
    use tokio::io::AsyncWriteExt;
    use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
    use tokio::sync::watch;

    use crate::error::ServiceError;
    use crate::ipc::{serve_rpc_connection, write_json_line};
    use crate::peer_auth::{verify_peer_identity, windows_pipe_peer_identity};
    use crate::service::GuardService;

    const SDDL_REVISION_1: u32 = 1;

    /// Protected DACL allowing ONLY `NT AUTHORITY\SYSTEM` (GA), `BUILTIN\Administrators` (GA),
    /// and interactive `Authenticated Users` (GRGW) to connect to `\\.\pipe\claude-guard`.
    const NAMED_PIPE_SDDL: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GRGW;;;AU)";

    #[repr(C)]
    struct SecurityAttributes {
        n_length: u32,
        lp_security_descriptor: *mut c_void,
        b_inherit_handle: i32,
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
    }

    #[link(name = "advapi32")]
    extern "system" {
        fn ConvertStringSecurityDescriptorToSecurityDescriptorW(
            string_security_descriptor: *const u16,
            string_sd_revision: u32,
            security_descriptor: *mut *mut c_void,
            security_descriptor_size: *mut u32,
        ) -> i32;
    }

    fn create_secure_pipe_instance(
        pipe_name: &str,
        first_instance: bool,
    ) -> Result<NamedPipeServer, ServiceError> {
        let wide_sddl: Vec<u16> = NAMED_PIPE_SDDL
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect();
        let mut sd: *mut c_void = ptr::null_mut();
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide_sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut sd,
                ptr::null_mut(),
            )
        };
        if ok == 0 || sd.is_null() {
            return Err(ServiceError::Internal(
                "failed to create Windows Named Pipe security descriptor".into(),
            ));
        }

        let mut sa = SecurityAttributes {
            n_length: std::mem::size_of::<SecurityAttributes>() as u32,
            lp_security_descriptor: sd,
            b_inherit_handle: 0,
        };

        let mut opts = ServerOptions::new();
        opts.first_pipe_instance(first_instance)
            .reject_remote_clients(true);

        let created = unsafe {
            opts.create_with_security_attributes_raw(
                pipe_name,
                (&mut sa as *mut SecurityAttributes).cast::<c_void>(),
            )
        };

        unsafe {
            LocalFree(sd);
        }

        created.map_err(|source| ServiceError::Io {
            path: pipe_name.into(),
            source,
        })
    }

    pub(super) async fn run_windows_pipe_server(
        service: Arc<GuardService>,
        mut shutdown_rx: watch::Receiver<bool>,
    ) -> Result<(), ServiceError> {
        let pipe_name = service.config().ipc.endpoint.clone();
        let max_frame_bytes = service.config().ipc.max_frame_bytes;
        let mut server = create_secure_pipe_instance(&pipe_name, true)?;

        loop {
            tokio::select! {
                changed = shutdown_rx.changed() => {
                    if changed.is_err() || *shutdown_rx.borrow() {
                        break;
                    }
                }
                res = server.connect() => {
                    if res.is_err() {
                        server = create_secure_pipe_instance(&pipe_name, false)?;
                        continue;
                    }
                    let mut connected = server;
                    server = create_secure_pipe_instance(&pipe_name, false)?;

                    let svc = Arc::clone(&service);
                    tokio::spawn(async move {
                        let peer_check = windows_pipe_peer_identity(connected.as_raw_handle())
                            .and_then(|peer| verify_peer_identity(&peer, &svc.config().peer_auth));
                        if let Err(err) = peer_check {
                            let resp = RpcResponse::failure(
                                None,
                                error_codes::UNAUTHORIZED_PEER,
                                err.to_string(),
                                None,
                            );
                            let _ = write_json_line(&mut connected, &resp).await;
                            let _ = connected.shutdown().await;
                            return;
                        }
                        serve_rpc_connection(connected, svc, max_frame_bytes).await;
                    });
                }
            }
        }
        Ok(())
    }
}

/// Lightweight local Unix Domain Socket JSON-RPC 2.0 client (used by tests and UI integration).
#[cfg(unix)]
pub async fn send_unix_rpc(
    socket_path: &Path,
    request: &RpcRequest,
) -> Result<RpcResponse, ServiceError> {
    let mut stream = tokio::net::UnixStream::connect(socket_path)
        .await
        .map_err(|source| ServiceError::Io {
            path: socket_path.to_path_buf(),
            source,
        })?;

    let mut payload = serde_json::to_vec(request)
        .map_err(|_| ServiceError::Internal("failed serializing RPC request".into()))?;
    payload.push(b'\n');

    // Note: if peer auth fails immediately on connect, the server writes an UNAUTHORIZED_PEER
    // response and closes the socket; ignore BrokenPipe on write so we can read that response.
    let _ = stream.write_all(&payload).await;
    let _ = stream.flush().await;

    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    reader
        .read_line(&mut line)
        .await
        .map_err(|source| ServiceError::Io {
            path: socket_path.to_path_buf(),
            source,
        })?;

    serde_json::from_str::<RpcResponse>(line.trim())
        .map_err(|_| ServiceError::Internal("invalid JSON-RPC 2.0 response from IPC server".into()))
}
