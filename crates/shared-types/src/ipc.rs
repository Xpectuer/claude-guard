use std::fmt;

use serde::de::{self, MapAccess, Visitor};
use serde::ser::SerializeStruct;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use serde_json::{Map, Value};

use crate::teamkey::{redact_probe_url_host, DnsProfile};

/// JSON-RPC protocol version string.
pub const JSONRPC_VERSION: &str = "2.0";

/// Local IPC method names defined in SPEC Section 3.2.
pub mod methods {
    pub const SERVICE_STATUS: &str = "service.status";
    pub const TEAMKEY_IMPORT: &str = "teamkey.import";
    pub const TUNNEL_START: &str = "tunnel.start";
    pub const TUNNEL_STOP: &str = "tunnel.stop";
    pub const SUBSCRIPTION_APPLY: &str = "subscription.apply";
    pub const PROXIES_LIST: &str = "proxies.list";
    pub const PROXIES_SELECT: &str = "proxies.select";
    pub const ENV_INSPECT: &str = "env.inspect";
    pub const ENV_DISABLE_SYSTEM_PROXY: &str = "env.disable_system_proxy";
    pub const ENV_STOP_LEGACY_SINGBOX: &str = "env.stop_legacy_singbox";
    pub const DIAGNOSTICS_BUNDLE: &str = "diagnostics.bundle";
}

/// Standard JSON-RPC 2.0 and Claude Guard application error codes.
pub mod error_codes {
    pub const FLCLASH_REFUSED: i32 = -32008;
    pub const PARSE_ERROR: i32 = -32700;
    pub const INVALID_REQUEST: i32 = -32600;
    pub const METHOD_NOT_FOUND: i32 = -32601;
    pub const INVALID_PARAMS: i32 = -32602;
    pub const INTERNAL_ERROR: i32 = -32603;

    pub const UNAUTHORIZED_PEER: i32 = -32001;
    pub const INVALID_TEAMKEY: i32 = -32002;
    pub const FORBIDDEN_PROXY_TARGET: i32 = -32003;
    pub const CONFLICT_DETECTED: i32 = -32004;
    pub const CONFIG_COMPILE_FAILED: i32 = -32005;
    pub const MIHOMO_OPERATION_FAILED: i32 = -32006;
    pub const UNSUPPORTED_ON_PLATFORM: i32 = -32007;
}

/// Strictly pinned JSON-RPC 2.0 protocol version marker (`"2.0"` only).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct JsonRpcVersion;

impl Serialize for JsonRpcVersion {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(JSONRPC_VERSION)
    }
}

impl<'de> Deserialize<'de> for JsonRpcVersion {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let s = String::deserialize(deserializer)?;
        if s == JSONRPC_VERSION {
            Ok(JsonRpcVersion)
        } else {
            Err(de::Error::custom(format!(
                "unsupported jsonrpc version `{s}`; expected `{JSONRPC_VERSION}`"
            )))
        }
    }
}

/// JSON-RPC 2.0 non-null request/response identifier (integer or string).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum RpcId {
    Number(i64),
    String(String),
}

/// Structured JSON-RPC 2.0 `params` container (object only for Claude Guard IPC; rejects scalars/null/arrays).
#[derive(Clone, PartialEq, Eq, Default)]
pub struct RpcParams(pub Map<String, Value>);

impl fmt::Debug for RpcParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let keys: Vec<&str> = self.0.keys().map(String::as_str).collect();
        f.debug_struct("RpcParams").field("keys", &keys).finish()
    }
}

impl Serialize for RpcParams {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        Value::Object(self.0.clone()).serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for RpcParams {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let val = Value::deserialize(deserializer)?;
        match val {
            Value::Object(map) => Ok(RpcParams(map)),
            _ => Err(de::Error::custom(
                "JSON-RPC `params` must be a JSON object when provided",
            )),
        }
    }
}

/// Custom deserializer for `RpcRequest.params` that distinguishes an omitted `"params"` field
/// (handled by `#[serde(default)]` -> `None`) from an explicit `"params": null` (rejected).
fn deserialize_non_null_params<'de, D>(deserializer: D) -> Result<Option<RpcParams>, D::Error>
where
    D: Deserializer<'de>,
{
    RpcParams::deserialize(deserializer).map(Some)
}

/// JSON-RPC 2.0 request envelope for Claude Guard request/response local IPC.
///
/// Enforces:
/// - `jsonrpc` strictly equals `"2.0"`
/// - non-null integer or string `id` (notifications without `id` are rejected)
/// - non-empty `method`
/// - omitted `params` or structured object `params` (explicit `params: null`, arrays, and scalars are rejected)
/// - no unknown envelope fields
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RpcRequest {
    pub jsonrpc: JsonRpcVersion,
    pub id: RpcId,
    pub method: String,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_non_null_params"
    )]
    pub params: Option<RpcParams>,
}

impl RpcRequest {
    pub fn new(id: RpcId, method: impl Into<String>, params: Option<Map<String, Value>>) -> Self {
        Self {
            jsonrpc: JsonRpcVersion,
            id,
            method: method.into(),
            params: params.map(RpcParams),
        }
    }

    /// Construct an `RpcRequest` from any serializable parameter struct (must serialize to a JSON object).
    pub fn with_typed_params<T: Serialize>(
        id: RpcId,
        method: impl Into<String>,
        params: &T,
    ) -> Result<Self, serde_json::Error> {
        let val = serde_json::to_value(params)?;
        let obj = match val {
            Value::Object(map) => map,
            _ => {
                return Err(serde::ser::Error::custom(
                    "typed RPC params must serialize to a JSON object",
                ))
            }
        };
        Ok(Self::new(id, method, Some(obj)))
    }

    /// Validate envelope invariants and parse into a strongly-typed IPC call matching SPEC Section 3.2.
    pub fn parse_typed(&self) -> Result<TypedRpcCall, RpcError> {
        if self.method.trim().is_empty() {
            return Err(RpcError {
                code: error_codes::INVALID_REQUEST,
                message: "method must be non-empty".into(),
                data: None,
            });
        }

        let ensure_empty_params = || -> Result<(), RpcError> {
            if let Some(ref p) = self.params {
                if !p.0.is_empty() {
                    return Err(RpcError {
                        code: error_codes::INVALID_PARAMS,
                        message: "method does not accept parameters".into(),
                        data: None,
                    });
                }
            }
            Ok(())
        };

        let parse_required = |params: &Option<RpcParams>| -> Result<Value, RpcError> {
            match params {
                Some(p) => Ok(Value::Object(p.0.clone())),
                None => Err(RpcError {
                    code: error_codes::INVALID_PARAMS,
                    message: "missing required params object".into(),
                    data: None,
                }),
            }
        };

        let parse_optional = |params: &Option<RpcParams>| -> Value {
            match params {
                Some(p) => Value::Object(p.0.clone()),
                None => Value::Object(Map::new()),
            }
        };

        match self.method.as_str() {
            methods::SERVICE_STATUS => {
                if self.params.as_ref().is_some_and(|p| {
                    p.0.len() == 1 && p.0.get("observe_only") == Some(&Value::Bool(true))
                }) {
                    return Ok(TypedRpcCall::ServiceStatusObserveOnly);
                }
                ensure_empty_params()?;
                Ok(TypedRpcCall::ServiceStatus)
            }
            methods::TEAMKEY_IMPORT => {
                let v = parse_required(&self.params)?;
                let parsed: TeamKeyImportParams =
                    serde_json::from_value(v).map_err(|_| RpcError {
                        code: error_codes::INVALID_PARAMS,
                        message: "invalid params for teamkey.import".into(),
                        data: None,
                    })?;
                Ok(TypedRpcCall::TeamKeyImport(parsed))
            }
            methods::TUNNEL_START => {
                let v = parse_optional(&self.params);
                let parsed: TunnelStartParams =
                    serde_json::from_value(v).map_err(|_| RpcError {
                        code: error_codes::INVALID_PARAMS,
                        message: "invalid params for tunnel.start".into(),
                        data: None,
                    })?;
                Ok(TypedRpcCall::TunnelStart(parsed))
            }
            methods::TUNNEL_STOP => {
                let v = parse_optional(&self.params);
                let parsed: TunnelStopParams = serde_json::from_value(v).map_err(|_| RpcError {
                    code: error_codes::INVALID_PARAMS,
                    message: "invalid params for tunnel.stop".into(),
                    data: None,
                })?;
                Ok(TypedRpcCall::TunnelStop(parsed))
            }
            methods::SUBSCRIPTION_APPLY => {
                let v = parse_required(&self.params)?;
                let parsed: SubscriptionApplyParams =
                    serde_json::from_value(v).map_err(|_| RpcError {
                        code: error_codes::INVALID_PARAMS,
                        message: "invalid params for subscription.apply".into(),
                        data: None,
                    })?;
                Ok(TypedRpcCall::SubscriptionApply(parsed))
            }
            methods::PROXIES_LIST => {
                ensure_empty_params()?;
                Ok(TypedRpcCall::ProxiesList)
            }
            methods::PROXIES_SELECT => {
                let v = parse_required(&self.params)?;
                let parsed: ProxiesSelectParams =
                    serde_json::from_value(v).map_err(|_| RpcError {
                        code: error_codes::INVALID_PARAMS,
                        message: "invalid params for proxies.select".into(),
                        data: None,
                    })?;
                Ok(TypedRpcCall::ProxiesSelect(parsed))
            }
            methods::ENV_INSPECT => {
                if self.params.as_ref().is_some_and(|p| {
                    p.0.len() == 1 && p.0.get("observe_only") == Some(&Value::Bool(true))
                }) {
                    return Ok(TypedRpcCall::EnvInspectObserveOnly);
                }
                ensure_empty_params()?;
                Ok(TypedRpcCall::EnvInspect)
            }
            methods::ENV_DISABLE_SYSTEM_PROXY => {
                ensure_empty_params()?;
                Ok(TypedRpcCall::EnvDisableSystemProxy)
            }
            methods::ENV_STOP_LEGACY_SINGBOX => {
                ensure_empty_params()?;
                Ok(TypedRpcCall::EnvStopLegacySingbox)
            }
            methods::DIAGNOSTICS_BUNDLE => {
                ensure_empty_params()?;
                Ok(TypedRpcCall::DiagnosticsBundle)
            }
            _ => Err(RpcError {
                code: error_codes::METHOD_NOT_FOUND,
                message: "unknown IPC method".into(),
                data: None,
            }),
        }
    }
}

/// Strongly-typed parsed IPC method call for `guard-service` dispatch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TypedRpcCall {
    ServiceStatus,
    ServiceStatusObserveOnly,
    TeamKeyImport(TeamKeyImportParams),
    TunnelStart(TunnelStartParams),
    TunnelStop(TunnelStopParams),
    SubscriptionApply(SubscriptionApplyParams),
    ProxiesList,
    ProxiesSelect(ProxiesSelectParams),
    EnvInspect,
    EnvInspectObserveOnly,
    EnvDisableSystemProxy,
    EnvStopLegacySingbox,
    DiagnosticsBundle,
}

/// JSON-RPC 2.0 error object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RpcError {
    pub code: i32,
    pub message: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

/// Internal representation guaranteeing a JSON-RPC 2.0 response can never hold `id: null`
/// together with a `result` payload (illegal states are unrepresentable).
#[derive(Debug, Clone, PartialEq, Eq)]
enum RpcResponseInner {
    Success { id: RpcId, result: Value },
    Error { id: Option<RpcId>, error: RpcError },
}

/// JSON-RPC 2.0 response envelope.
///
/// Structurally enforces (both at construction time and during serialization/deserialization):
/// - `jsonrpc` is strictly `"2.0"`
/// - `result` and `error` are strictly mutually exclusive (never both present, never both absent)
/// - `id` is always serialized; `id: null` is permitted ONLY for error responses (such as parse/invalid-request errors)
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RpcResponse {
    jsonrpc: JsonRpcVersion,
    inner: RpcResponseInner,
}

impl RpcResponse {
    pub fn success(id: RpcId, result: Value) -> Self {
        Self {
            jsonrpc: JsonRpcVersion,
            inner: RpcResponseInner::Success { id, result },
        }
    }

    pub fn failure(
        id: Option<RpcId>,
        code: i32,
        message: impl Into<String>,
        data: Option<Value>,
    ) -> Self {
        Self {
            jsonrpc: JsonRpcVersion,
            inner: RpcResponseInner::Error {
                id,
                error: RpcError {
                    code,
                    message: message.into(),
                    data,
                },
            },
        }
    }

    /// Standard JSON-RPC 2.0 parse error response with `id: null`.
    pub fn parse_error(message: impl Into<String>) -> Self {
        Self::failure(None, error_codes::PARSE_ERROR, message, None)
    }

    /// Protocol version marker (`"2.0"`).
    pub fn jsonrpc(&self) -> JsonRpcVersion {
        self.jsonrpc
    }

    /// Request/response identifier (`None` only for error responses with `id: null`).
    pub fn id(&self) -> Option<&RpcId> {
        match &self.inner {
            RpcResponseInner::Success { id, .. } => Some(id),
            RpcResponseInner::Error { id, .. } => id.as_ref(),
        }
    }

    /// Access `result` if this is a success response.
    pub fn result(&self) -> Option<&Value> {
        match &self.inner {
            RpcResponseInner::Success { result, .. } => Some(result),
            RpcResponseInner::Error { .. } => None,
        }
    }

    /// Access `error` if this is an error response.
    pub fn error(&self) -> Option<&RpcError> {
        match &self.inner {
            RpcResponseInner::Success { .. } => None,
            RpcResponseInner::Error { error, .. } => Some(error),
        }
    }

    /// Returns `true` if this is a success response.
    pub fn is_success(&self) -> bool {
        matches!(self.inner, RpcResponseInner::Success { .. })
    }

    /// Returns `true` if this is an error response.
    pub fn is_error(&self) -> bool {
        matches!(self.inner, RpcResponseInner::Error { .. })
    }
}

impl Serialize for RpcResponse {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let mut s = serializer.serialize_struct("RpcResponse", 3)?;
        s.serialize_field("jsonrpc", &self.jsonrpc)?;
        match &self.inner {
            RpcResponseInner::Success { id, result } => {
                s.serialize_field("id", id)?;
                s.serialize_field("result", result)?;
            }
            RpcResponseInner::Error { id, error } => {
                s.serialize_field("id", id)?;
                s.serialize_field("error", error)?;
            }
        }
        s.end()
    }
}

impl<'de> Deserialize<'de> for RpcResponse {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct RpcResponseVisitor;

        impl<'de> Visitor<'de> for RpcResponseVisitor {
            type Value = RpcResponse;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a JSON-RPC 2.0 response object")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut jsonrpc: Option<JsonRpcVersion> = None;
                let mut id_seen = false;
                let mut id: Option<RpcId> = None;
                let mut result: Option<Value> = None;
                let mut error: Option<RpcError> = None;

                while let Some(key) = map.next_key::<String>()? {
                    match key.as_str() {
                        "jsonrpc" => {
                            if jsonrpc.is_some() {
                                return Err(de::Error::duplicate_field("jsonrpc"));
                            }
                            jsonrpc = Some(map.next_value()?);
                        }
                        "id" => {
                            if id_seen {
                                return Err(de::Error::duplicate_field("id"));
                            }
                            id_seen = true;
                            id = map.next_value()?;
                        }
                        "result" => {
                            if result.is_some() {
                                return Err(de::Error::duplicate_field("result"));
                            }
                            result = Some(map.next_value()?);
                        }
                        "error" => {
                            if error.is_some() {
                                return Err(de::Error::duplicate_field("error"));
                            }
                            error = Some(map.next_value()?);
                        }
                        other => {
                            return Err(de::Error::unknown_field(
                                other,
                                &["jsonrpc", "id", "result", "error"],
                            ));
                        }
                    }
                }

                let jsonrpc = jsonrpc.ok_or_else(|| de::Error::missing_field("jsonrpc"))?;
                if !id_seen {
                    return Err(de::Error::missing_field("id"));
                }

                let inner = match (result, error) {
                    (Some(_), Some(_)) => {
                        return Err(de::Error::custom(
                            "JSON-RPC response must not contain both `result` and `error`",
                        ));
                    }
                    (None, None) => {
                        return Err(de::Error::custom(
                            "JSON-RPC response must contain either `result` or `error`",
                        ));
                    }
                    (Some(res), None) => {
                        let non_null_id = id.ok_or_else(|| {
                            de::Error::custom("JSON-RPC success response must have a non-null `id`")
                        })?;
                        RpcResponseInner::Success {
                            id: non_null_id,
                            result: res,
                        }
                    }
                    (None, Some(err)) => RpcResponseInner::Error { id, error: err },
                };

                Ok(RpcResponse { jsonrpc, inner })
            }
        }

        deserializer.deserialize_map(RpcResponseVisitor)
    }
}

/// Runtime tunnel state machine states (SPEC Section 6.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ServiceState {
    Stopped,
    Precheck,
    Starting,
    Verifying,
    Ready,
    Alert,
}

/// Tri-state host environment detection result (Review P1-#2):
/// distinguishes verified `Disabled`, active `Enabled`, and unverified/error `Unknown` (fail-closed).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum DetectionState {
    Enabled,
    Disabled,
    #[default]
    Unknown,
}

/// Sanitized result of the latest failed initial exit verification round.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InitialProbeDiagnostic {
    pub retrying: bool,
    pub summary: String,
    pub detail: String,
}

/// Response for `service.status` (SPEC Section 3.2, Review P1-#2).
///
/// Intentionally omits `controller_addr` and `controller_secret` to enforce the
/// least-privilege boundary between UI and `guard-service`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceStatusResult {
    pub state: ServiceState,
    pub tun_up: bool,
    pub mihomo_pid: Option<u32>,
    pub active_member: Option<String>,
    pub expected_exit_ip: Option<String>,
    pub dns_profile: Option<DnsProfile>,
    pub probe_urls: Vec<String>,
    pub last_error: Option<String>,
    /// Kept separate from protection and handover diagnostics.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub initial_probe_diagnostic: Option<InitialProbeDiagnostic>,
    /// Whether the managed `mihomo` child process is currently alive (separate from TUN confirmation).
    #[serde(default)]
    pub process_alive: bool,
    /// Whether an active OS TUN/utun/Wintun interface was affirmatively observed alongside controller readiness.
    #[serde(default)]
    pub tun_interface_confirmed: bool,
    /// Monotonic session generation tied to the most recent exit-IP probe round.
    #[serde(default)]
    pub exit_probe_generation: u64,
    /// Whether the security alert is latched and managed launches are locked.
    #[serde(default)]
    pub killswitch_active: bool,
    /// Whether a running reject kernel has confirmed dual-stack TUN takeover.
    #[serde(default)]
    pub killswitch_network_blocking: bool,
    /// Whether a previous stop attempt failed to confirm child process exit (Review P1-#2).
    #[serde(default)]
    pub stop_unconfirmed: bool,
}

impl fmt::Debug for ServiceStatusResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let probe_hosts: Vec<String> = self
            .probe_urls
            .iter()
            .map(|u| redact_probe_url_host(u))
            .collect();
        f.debug_struct("ServiceStatusResult")
            .field("state", &self.state)
            .field("tun_up", &self.tun_up)
            .field("process_alive", &self.process_alive)
            .field("tun_interface_confirmed", &self.tun_interface_confirmed)
            .field("exit_probe_generation", &self.exit_probe_generation)
            .field("killswitch_active", &self.killswitch_active)
            .field(
                "killswitch_network_blocking",
                &self.killswitch_network_blocking,
            )
            .field("stop_unconfirmed", &self.stop_unconfirmed)
            .field("mihomo_pid", &self.mihomo_pid)
            .field("active_member", &self.active_member)
            .field("expected_exit_ip", &self.expected_exit_ip)
            .field("dns_profile", &self.dns_profile)
            .field("probe_hosts", &probe_hosts)
            .field("last_error", &self.last_error)
            .finish()
    }
}

/// Request params for `teamkey.import`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TeamKeyImportParams {
    pub raw_bytes_b64: String,
}

impl fmt::Debug for TeamKeyImportParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TeamKeyImportParams")
            .field(
                "raw_bytes_b64",
                &format!("<redacted {} bytes>", self.raw_bytes_b64.len()),
            )
            .finish()
    }
}

/// Response for `teamkey.import`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TeamKeyImportResult {
    pub ok: bool,
    pub member_name: String,
    pub expected_exit_ip: String,
    pub dns_profile: DnsProfile,
    pub issued_at: String,
}

/// Request params for `tunnel.start`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TunnelStartParams {
    #[serde(default)]
    pub personal_yaml_opt: Option<String>,
}

impl fmt::Debug for TunnelStartParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let redacted = self
            .personal_yaml_opt
            .as_ref()
            .map(|s| format!("<redacted {} bytes>", s.len()));
        f.debug_struct("TunnelStartParams")
            .field("personal_yaml_opt", &redacted)
            .finish()
    }
}

/// Response for `tunnel.start`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelStartResult {
    pub ok: bool,
    pub state: ServiceState,
    pub warnings: Vec<String>,
}

/// Request params for `tunnel.stop`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TunnelStopParams {
    #[serde(default)]
    pub force: bool,
}

/// Response for `tunnel.stop`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelStopResult {
    pub ok: bool,
    pub state: ServiceState,
}

/// Request params for `subscription.apply`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SubscriptionApplyParams {
    pub personal_yaml: String,
}

impl fmt::Debug for SubscriptionApplyParams {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SubscriptionApplyParams")
            .field(
                "personal_yaml",
                &format!("<redacted {} bytes>", self.personal_yaml.len()),
            )
            .finish()
    }
}

/// Response for `subscription.apply`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SubscriptionApplyResult {
    pub ok: bool,
    pub stripped_claude_rules_count: usize,
    pub warnings: Vec<String>,
}

/// A selectable personal proxy group returned by `proxies.list`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxyGroupInfo {
    pub name: String,
    #[serde(rename = "type")]
    pub group_type: String,
    pub now: String,
    pub all: Vec<String>,
}

/// Response for `proxies.list` (with `TEAM-CLAUDE-EXIT` filtered out server-side).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProxiesListResult {
    pub groups: Vec<ProxyGroupInfo>,
}

/// Request params for `proxies.select`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProxiesSelectParams {
    pub group: String,
    pub proxy: String,
}

/// Simple `{ "ok": bool }` response used by `proxies.select` and `env.disable_system_proxy`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OkResult {
    pub ok: bool,
}

/// Conflicting proxy/TUN process detected by `env.inspect`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConflictProcess {
    pub pid: u32,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Legacy `team-rollout` artifact or process detected by `env.inspect`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LegacyRolloutFinding {
    pub kind: String,
    pub location: String,
    pub description: String,
}

/// Response for `env.inspect` (Review P1-#2: includes tri-state detection semantics).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvInspectResult {
    pub system_proxy_enabled: bool,
    pub conflict_processes: Vec<ConflictProcess>,
    pub tun_interfaces: Vec<String>,
    pub legacy_rollout_findings: Vec<LegacyRolloutFinding>,
    /// Tri-state OS system proxy detection (`Enabled` / `Disabled` / `Unknown`).
    #[serde(default)]
    pub system_proxy_state: DetectionState,
    /// Tri-state conflict process detection (`Enabled` = conflict present, `Disabled` = verified clean, `Unknown` = scan failed).
    #[serde(default)]
    pub conflict_detection_state: DetectionState,
}

/// Response for `env.stop_legacy_singbox`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StopLegacySingboxResult {
    pub ok: bool,
    pub stopped_pids: Vec<u32>,
}

/// Individual diagnostic check entry in `diagnostics.bundle`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticCheck {
    pub name: String,
    pub ok: bool,
    pub detail: String,
}

/// Response for `diagnostics.bundle` (strictly redacted; never includes UUID, Reality keys, or personal subscription URLs).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticsBundleResult {
    pub summary_text: String,
    pub checks: Vec<DiagnosticCheck>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct FlClashRefusal {
    pub tun: bool,
    pub fake_ip: bool,
    pub unknown: bool,
    /// A complete stable enumeration contained a bound TUN-on read but no attributable DNS answer.
    pub unknown_after_verified_tun_on: bool,
}

impl FlClashRefusal {
    pub fn codes(&self) -> Vec<&'static str> {
        let mut codes = Vec::new();
        if self.tun {
            codes.push("TUN_ACTIVE");
        }
        if self.fake_ip {
            codes.push("FAKE_IP_ACTIVE");
        }
        if self.unknown {
            codes.push("MODE_UNKNOWN");
        }
        codes
    }
}

impl std::fmt::Display for FlClashRefusal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut messages = Vec::new();
        if self.tun {
            messages.push("请在 FlClash 中关闭 TUN，然后回到 Claude Guard 重试。");
        }
        if self.fake_ip {
            messages.push("请在 FlClash 中将 DNS 增强模式从 fake-ip 改为 redir-host，应用更改后回到 Claude Guard 重试。");
        }
        if self.unknown {
            messages.push("无法确认 FlClash 当前生效模式，请确认设置已应用后重试。");
        }
        write!(f, "{}", messages.join(" "))
    }
}
