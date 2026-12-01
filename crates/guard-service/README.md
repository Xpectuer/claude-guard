# `guard-service` (Reserved for Step 3)

This directory is reserved for the privileged background daemon (`claude-guard-service`) specified in `SPEC.md` Sections 2, 3, and 6:

- macOS `LaunchDaemon` / Windows Service lifecycle management
- Local IPC JSON-RPC 2.0 server with peer process authentication
- `mihomo` child process supervision, offline Geo DB SHA-256 verification, and `external-controller` secret isolation
- Environment inspection (`env.inspect`), system proxy mitigation, and exit-IP probing against the Singapore fixed exit
