use std::collections::HashMap;
use std::fmt;

use saphyr_parser::{Event, Parser};
use serde_yaml::Value;

/// Safety limits enforced at the YAML streaming-event layer BEFORE materializing `serde_yaml::Value`
/// (R-14) to prevent billion-laughs alias expansion bombs, single-anchor scalar byte amplification,
/// stack overflows, and OOM DoS without misclassifying valid Clash YAML constructs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct YamlSafetyLimits {
    /// Maximum raw input size in bytes.
    pub max_bytes: usize,
    /// Maximum YAML container nesting depth (sequences + mappings).
    pub max_nesting_depth: usize,
    /// Maximum number of YAML anchor definitions (`&name`).
    pub max_anchors: usize,
    /// Maximum number of YAML alias references (`*name`).
    pub max_aliases: usize,
    /// Maximum total YAML nodes (including expanded alias copies).
    pub max_nodes: usize,
    /// Maximum cumulative decoded scalar bytes (including expanded alias copies).
    pub max_decoded_scalar_bytes: usize,
}

impl Default for YamlSafetyLimits {
    fn default() -> Self {
        Self {
            max_bytes: 8 * 1024 * 1024,
            max_nesting_depth: 64,
            max_anchors: 16,
            max_aliases: 32,
            max_nodes: 250_000,
            max_decoded_scalar_bytes: 8 * 1024 * 1024,
        }
    }
}

/// Structured error separating hard security budget rejections from ordinary YAML syntax errors
/// so callers (such as `fetcher.rs`) NEVER fall back to re-parsing a budget-rejected document (R-14).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum YamlGuardError {
    /// Input exceeded a resource/amplification/nesting safety bound and MUST be rejected immediately.
    BudgetExceeded(String),
    /// Input is syntactically malformed YAML.
    SyntaxError(String),
}

impl fmt::Display for YamlGuardError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            YamlGuardError::BudgetExceeded(msg) => write!(f, "{msg}"),
            YamlGuardError::SyntaxError(msg) => write!(f, "{msg}"),
        }
    }
}

impl std::error::Error for YamlGuardError {}

/// Recorded stats for a completed anchor definition (N-10: includes `max_relative_depth`
/// so expanded alias depth is strictly bounded BEFORE `serde_yaml::Value` materialization).
#[derive(Debug, Clone, Copy)]
struct AnchorStats {
    nodes: usize,
    scalar_bytes: usize,
    max_relative_depth: usize,
}

/// Active anchor frame tracked while streaming a container decorated with `&anchor`.
struct ActiveAnchorFrame {
    anchor_id: usize,
    start_depth: usize,
    nodes: usize,
    scalar_bytes: usize,
    max_relative_depth: usize,
}

/// Validate untrusted YAML text at the true YAML 1.2 streaming-event level (`saphyr-parser`)
/// BEFORE `serde_yaml::Value` allocates anything, enforcing nesting depth (including expanded
/// alias container depth), total nodes, total decoded scalar bytes (including alias expansion),
/// anchor/alias caps, and forbidding nested/chained aliases (R-14, N-10).
pub fn precheck_yaml_safety(raw: &str, limits: YamlSafetyLimits) -> Result<(), YamlGuardError> {
    if raw.len() > limits.max_bytes {
        return Err(YamlGuardError::BudgetExceeded(format!(
            "YAML input exceeds maximum allowed size ({} bytes)",
            limits.max_bytes
        )));
    }

    let mut parser = Parser::new_from_str(raw);
    let mut depth: usize = 0;
    let mut anchor_count: usize = 0;
    let mut alias_count: usize = 0;
    let mut total_nodes: usize = 0;
    let mut total_scalar_bytes: usize = 0;

    let mut anchor_stats: HashMap<usize, AnchorStats> = HashMap::new();
    let mut active_anchors: Vec<ActiveAnchorFrame> = Vec::new();

    for item in &mut parser {
        let (event, _span) = item.map_err(|err| {
            let loc = err.marker();
            YamlGuardError::SyntaxError(format!(
                "YAML parse error at line {}, column {}",
                loc.line(),
                loc.col() + 1
            ))
        })?;

        match event {
            Event::SequenceStart(anchor_id, _tag) | Event::MappingStart(anchor_id, _tag) => {
                depth = depth.saturating_add(1);
                if depth > limits.max_nesting_depth {
                    return Err(YamlGuardError::BudgetExceeded(format!(
                        "YAML nesting depth exceeds maximum limit ({})",
                        limits.max_nesting_depth
                    )));
                }

                total_nodes = total_nodes.saturating_add(1);
                if total_nodes > limits.max_nodes {
                    return Err(YamlGuardError::BudgetExceeded(format!(
                        "YAML node count exceeds maximum limit ({})",
                        limits.max_nodes
                    )));
                }

                for frame in &mut active_anchors {
                    frame.nodes = frame.nodes.saturating_add(1);
                    let rel_depth = depth.saturating_sub(frame.start_depth).saturating_add(1);
                    if rel_depth > frame.max_relative_depth {
                        frame.max_relative_depth = rel_depth;
                    }
                }

                if anchor_id != 0 {
                    anchor_count = anchor_count.saturating_add(1);
                    if anchor_count > limits.max_anchors {
                        return Err(YamlGuardError::BudgetExceeded(format!(
                            "YAML anchor count exceeds maximum limit ({})",
                            limits.max_anchors
                        )));
                    }
                    active_anchors.push(ActiveAnchorFrame {
                        anchor_id,
                        start_depth: depth,
                        nodes: 1,
                        scalar_bytes: 0,
                        max_relative_depth: 1,
                    });
                }
            }
            Event::SequenceEnd | Event::MappingEnd => {
                if let Some(top) = active_anchors.last() {
                    if top.start_depth == depth {
                        let finished = active_anchors.pop().expect("checked last");
                        anchor_stats.insert(
                            finished.anchor_id,
                            AnchorStats {
                                nodes: finished.nodes,
                                scalar_bytes: finished.scalar_bytes,
                                max_relative_depth: finished.max_relative_depth,
                            },
                        );
                    }
                }
                depth = depth.saturating_sub(1);
            }
            Event::Scalar(val, _style, anchor_id, _tag) => {
                let scalar_len = val.len();
                total_nodes = total_nodes.saturating_add(1);
                total_scalar_bytes = total_scalar_bytes.saturating_add(scalar_len);

                if total_nodes > limits.max_nodes {
                    return Err(YamlGuardError::BudgetExceeded(format!(
                        "YAML node count exceeds maximum limit ({})",
                        limits.max_nodes
                    )));
                }
                if total_scalar_bytes > limits.max_decoded_scalar_bytes {
                    return Err(YamlGuardError::BudgetExceeded(format!(
                        "YAML decoded scalar bytes exceed maximum limit ({} bytes)",
                        limits.max_decoded_scalar_bytes
                    )));
                }

                for frame in &mut active_anchors {
                    frame.nodes = frame.nodes.saturating_add(1);
                    frame.scalar_bytes = frame.scalar_bytes.saturating_add(scalar_len);
                }

                if anchor_id != 0 {
                    anchor_count = anchor_count.saturating_add(1);
                    if anchor_count > limits.max_anchors {
                        return Err(YamlGuardError::BudgetExceeded(format!(
                            "YAML anchor count exceeds maximum limit ({})",
                            limits.max_anchors
                        )));
                    }
                    anchor_stats.insert(
                        anchor_id,
                        AnchorStats {
                            nodes: 1,
                            scalar_bytes: scalar_len,
                            max_relative_depth: 0,
                        },
                    );
                }
            }
            Event::Alias(target_id) => {
                // Forbid aliases inside any anchored value to make chained billion-laughs
                // amplification structurally impossible.
                if !active_anchors.is_empty() {
                    return Err(YamlGuardError::BudgetExceeded(
                        "nested or chained YAML aliases inside anchored values are forbidden"
                            .to_string(),
                    ));
                }

                alias_count = alias_count.saturating_add(1);
                if alias_count > limits.max_aliases {
                    return Err(YamlGuardError::BudgetExceeded(format!(
                        "YAML alias count exceeds maximum limit ({})",
                        limits.max_aliases
                    )));
                }

                // Account for the FULL expanded depth, nodes, and decoded scalar bytes of the
                // referenced anchor BEFORE `serde_yaml` materializes the alias copy! (R-14, N-10)
                let stats = anchor_stats.get(&target_id).copied().ok_or_else(|| {
                    YamlGuardError::SyntaxError(
                        "YAML alias references an unknown or forward anchor".to_string(),
                    )
                })?;

                let expanded_depth = depth.saturating_add(stats.max_relative_depth);
                if expanded_depth > limits.max_nesting_depth {
                    return Err(YamlGuardError::BudgetExceeded(format!(
                        "expanded YAML alias nesting depth ({expanded_depth}) exceeds maximum limit ({})",
                        limits.max_nesting_depth
                    )));
                }

                total_nodes = total_nodes.saturating_add(stats.nodes);
                total_scalar_bytes = total_scalar_bytes.saturating_add(stats.scalar_bytes);

                if total_nodes > limits.max_nodes {
                    return Err(YamlGuardError::BudgetExceeded(format!(
                        "expanded YAML node count exceeds maximum limit ({})",
                        limits.max_nodes
                    )));
                }
                if total_scalar_bytes > limits.max_decoded_scalar_bytes {
                    return Err(YamlGuardError::BudgetExceeded(format!(
                        "expanded YAML decoded scalar bytes exceed maximum limit ({} bytes)",
                        limits.max_decoded_scalar_bytes
                    )));
                }
            }
            Event::StreamStart
            | Event::StreamEnd
            | Event::DocumentStart(_)
            | Event::DocumentEnd
            | Event::Nothing => {}
        }
    }

    Ok(())
}

/// Stream-validate raw untrusted YAML against depth, node, scalar-byte, and alias amplification
/// budgets BEFORE materializing `serde_yaml::Value` (R-14).
pub fn parse_safe_yaml(raw: &str, limits: YamlSafetyLimits) -> Result<Value, YamlGuardError> {
    precheck_yaml_safety(raw, limits)?;

    serde_yaml::from_str(raw).map_err(|e| {
        if let Some(loc) = e.location() {
            YamlGuardError::SyntaxError(format!(
                "YAML parse error at line {}, column {}",
                loc.line(),
                loc.column()
            ))
        } else {
            YamlGuardError::SyntaxError("YAML parse error".to_string())
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_billion_laughs_chained_alias_bomb() {
        let bomb = r#"
a: &a ["lol", "lol", "lol", "lol", "lol", "lol", "lol", "lol"]
b: &b [*a, *a, *a, *a, *a, *a, *a, *a]
c: &c [*b, *b, *b, *b, *b, *b, *b, *b]
d: &d [*c, *c, *c, *c, *c, *c, *c, *c]
e: &e [*d, *d, *d, *d, *d, *d, *d, *d]
proxies: *e
"#;
        let err = parse_safe_yaml(bomb, YamlSafetyLimits::default()).unwrap_err();
        assert!(
            matches!(err, YamlGuardError::BudgetExceeded(ref m) if m.contains("nested or chained YAML aliases")),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn rejects_block_style_chained_alias_bomb() {
        let bomb = r#"
a: &a
  - one
  - two
b: &b
  - *a
  - *a
proxies: *b
"#;
        let err = parse_safe_yaml(bomb, YamlSafetyLimits::default()).unwrap_err();
        assert!(
            matches!(err, YamlGuardError::BudgetExceeded(ref m) if m.contains("nested or chained YAML aliases")),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn rejects_single_large_anchor_scalar_byte_amplification() {
        // One 256 KiB scalar anchor referenced only 5 times (well under max_aliases=32)
        // expands to 1.5 MiB > custom 512 KiB decoded-scalar-bytes budget -> MUST be rejected!
        let big_scalar = "A".repeat(256 * 1024);
        let yaml = format!(
            "big: &big \"{big_scalar}\"\nitems:\n  - *big\n  - *big\n  - *big\n  - *big\n  - *big\n"
        );
        let limits = YamlSafetyLimits {
            max_decoded_scalar_bytes: 512 * 1024,
            ..YamlSafetyLimits::default()
        };
        let err = parse_safe_yaml(&yaml, limits).unwrap_err();
        assert!(
            matches!(err, YamlGuardError::BudgetExceeded(ref m) if m.contains("scalar bytes")),
            "expected scalar-byte amplification rejection, got {err:?}"
        );
    }

    #[test]
    fn rejects_excessive_flat_alias_fanout() {
        let mut yaml = String::from("base: &base [1, 2, 3]\nitems:\n");
        for _ in 0..40 {
            yaml.push_str("  - *base\n");
        }
        let err = parse_safe_yaml(&yaml, YamlSafetyLimits::default()).unwrap_err();
        assert!(
            matches!(err, YamlGuardError::BudgetExceeded(ref m) if m.contains("alias count")),
            "unexpected error: {err:?}"
        );
    }

    #[test]
    fn rejects_deep_flow_and_block_nesting() {
        let deep_flow = format!("{}{}", "[".repeat(120), "]".repeat(120));
        let err1 = parse_safe_yaml(&deep_flow, YamlSafetyLimits::default()).unwrap_err();
        assert!(
            matches!(err1, YamlGuardError::BudgetExceeded(ref m) if m.contains("nesting depth")),
            "unexpected error: {err1:?}"
        );

        let mut deep_block = String::new();
        for i in 0..80 {
            deep_block.push_str(&format!("{}k{i}:\n", "  ".repeat(i)));
        }
        deep_block.push_str(&format!("{}leaf: 1\n", "  ".repeat(80)));
        let err2 = parse_safe_yaml(&deep_block, YamlSafetyLimits::default()).unwrap_err();
        assert!(
            matches!(err2, YamlGuardError::BudgetExceeded(ref m) if m.contains("nesting depth")),
            "unexpected error: {err2:?}"
        );
    }

    #[test]
    fn allows_complex_legitimate_clash_yaml_with_multiline_quotes_brackets_and_sibling_flow() {
        let legit = r#"
_tmpl: &tmpl { udp: true }
sibling_flow: [ *tmpl, { name: "ok" } ]
proxies:
  - name: "HK [Fast] {Pro}
      multiline double-quoted &not_anchor *not_alias"
    type: ss
    server: 198.51.100.10
    port: 8388
    cipher: aes-256-gcm
    password: 'single-quoted
      with &amp and *star and [[[[[brackets]]]]]'
    <<: *tmpl
proxy-providers:
  sub:
    type: http
    url: https://sub.example.test/download?a=1&b=2&c=*
rules:
  - DOMAIN-KEYWORD,foo[bar]{baz},DIRECT
  - DOMAIN-WILDCARD,*.example.com,DIRECT
  - PROCESS-NAME-WILDCARD,curl*,DIRECT
  - MATCH,DIRECT
"#;
        let parsed = parse_safe_yaml(legit, YamlSafetyLimits::default()).unwrap();
        assert!(parsed.is_mapping());
    }

    #[test]
    fn distinguishes_syntax_error_from_budget_exceeded() {
        let bad_syntax = "proxies:\n  - [unclosed\n";
        let err = parse_safe_yaml(bad_syntax, YamlSafetyLimits::default()).unwrap_err();
        assert!(
            matches!(err, YamlGuardError::SyntaxError(_)),
            "expected SyntaxError, got {err:?}"
        );
    }

    #[test]
    fn n10_enforces_expanded_alias_container_nesting_depth_boundaries() {
        // Anchor subtree has relative container depth = 30 (well under 64).
        let anchor_val = format!("{}1{}", "[".repeat(30), "]".repeat(30));

        // Reference at depth = 40 (root map = 1 + 39 nested sequences = 40) -> expanded depth = 70 > 64 -> MUST reject!
        let over_limit = format!(
            "a: &a {anchor_val}\nb: {}*a{}\n",
            "[".repeat(39),
            "]".repeat(39)
        );
        let err = precheck_yaml_safety(&over_limit, YamlSafetyLimits::default()).unwrap_err();
        assert!(
            matches!(err, YamlGuardError::BudgetExceeded(ref m) if m.contains("expanded YAML alias nesting depth")),
            "expected expanded alias depth rejection, got {err:?}"
        );

        // Reference at depth = 34 (root map = 1 + 33 nested sequences = 34) -> expanded depth = 64 <= 64 -> MUST accept!
        let at_limit = format!(
            "a: &a {anchor_val}\nb: {}*a{}\n",
            "[".repeat(33),
            "]".repeat(33)
        );
        assert!(
            precheck_yaml_safety(&at_limit, YamlSafetyLimits::default()).is_ok(),
            "expanded alias depth exactly equal to max_nesting_depth (64) must be allowed"
        );
        // Also verify serde_yaml materializes a normal shallow anchor reference cleanly.
        let normal = "a: &a [1, [2, 3]]\nb: [[*a]]\n";
        let parsed = parse_safe_yaml(normal, YamlSafetyLimits::default()).unwrap();
        assert!(parsed.is_mapping());
    }
}
