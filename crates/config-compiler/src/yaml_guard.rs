use serde_yaml::Value;

/// Safety limits enforced before and after parsing untrusted YAML inputs
/// (personal subscriptions and remote provider payloads) to prevent
/// billion-laughs alias expansion bombs, stack overflows, and OOM DoS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct YamlSafetyLimits {
    /// Maximum raw input size in bytes.
    pub max_bytes: usize,
    /// Maximum combined block + flow nesting depth.
    pub max_nesting_depth: usize,
    /// Maximum number of YAML anchor definitions (`&name`).
    pub max_anchors: usize,
    /// Maximum number of YAML alias references (`*name`).
    pub max_aliases: usize,
    /// Maximum total YAML nodes (mappings + sequences + scalars) after parsing.
    pub max_nodes: usize,
}

impl Default for YamlSafetyLimits {
    fn default() -> Self {
        Self {
            max_bytes: 8 * 1024 * 1024,
            max_nesting_depth: 64,
            max_anchors: 16,
            max_aliases: 32,
            max_nodes: 250_000,
        }
    }
}

/// Validate raw untrusted YAML text against alias bombs and excessive nesting,
/// parse it with `serde_yaml`, and verify post-parse depth and node-count bounds
/// iteratively (without recursion).
pub fn parse_safe_yaml(raw: &str, limits: YamlSafetyLimits) -> Result<Value, String> {
    precheck_yaml_safety(raw, limits)?;

    let parsed: Value = serde_yaml::from_str(raw).map_err(|e| {
        if let Some(loc) = e.location() {
            format!(
                "YAML parse error at line {}, column {}",
                loc.line(),
                loc.column()
            )
        } else {
            "YAML parse error".to_string()
        }
    })?;

    verify_parsed_value_bounds(&parsed, limits)?;
    Ok(parsed)
}

/// Fast O(n) pre-parse scanner rejecting oversized inputs, excessive flow/block nesting,
/// excessive anchor/alias counts, and chained/nested aliases (billion-laughs amplification).
pub fn precheck_yaml_safety(raw: &str, limits: YamlSafetyLimits) -> Result<(), String> {
    if raw.len() > limits.max_bytes {
        return Err(format!(
            "YAML input exceeds maximum allowed size ({} bytes)",
            limits.max_bytes
        ));
    }

    let mut flow_depth: usize = 0;
    let mut indent_stack: Vec<usize> = Vec::new();
    let mut anchor_count: usize = 0;
    let mut alias_count: usize = 0;

    // Active anchor scope: (block_indent, flow_depth_at_anchor).
    // Any alias appearing within an active anchor's scope is rejected to prevent
    // exponential chained-alias ("billion laughs") expansion.
    let mut active_anchor_scope: Option<(usize, usize)> = None;

    // If inside a YAML block scalar (`|` or `>`), store the parent line indentation.
    let mut block_scalar_parent_indent: Option<usize> = None;

    for raw_line in raw.lines() {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let indent = line.bytes().take_while(|&b| b == b' ').count();
        let trimmed = &line[indent..];

        // Skip blank lines and comment-only lines.
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        // Skip lines belonging to a block scalar (`|` / `>`).
        if let Some(parent_indent) = block_scalar_parent_indent {
            if indent > parent_indent {
                continue;
            }
            block_scalar_parent_indent = None;
        }

        // Update block indentation stack when outside flow collections.
        if flow_depth == 0 {
            while let Some(&top) = indent_stack.last() {
                if indent <= top {
                    indent_stack.pop();
                } else {
                    break;
                }
            }
            indent_stack.push(indent);

            if indent_stack.len() > limits.max_nesting_depth {
                return Err(format!(
                    "YAML block nesting depth exceeds maximum limit ({})",
                    limits.max_nesting_depth
                ));
            }

            // Close active anchor scope once indentation returns to or left of anchor's block indent.
            if let Some((anchor_indent, anchor_flow_depth)) = active_anchor_scope {
                if anchor_flow_depth == 0 && indent <= anchor_indent {
                    active_anchor_scope = None;
                }
            }
        }

        let bytes = trimmed.as_bytes();
        let mut i = 0usize;
        let mut in_single = false;
        let mut in_double = false;
        let mut escaped = false;
        let mut last_non_ws_byte: Option<u8> = None;

        while i < bytes.len() {
            let b = bytes[i];

            if in_single {
                if b == b'\'' {
                    if i + 1 < bytes.len() && bytes[i + 1] == b'\'' {
                        i += 2;
                        continue;
                    }
                    in_single = false;
                }
                i += 1;
                continue;
            }

            if in_double {
                if escaped {
                    escaped = false;
                } else if b == b'\\' {
                    escaped = true;
                } else if b == b'"' {
                    in_double = false;
                }
                i += 1;
                continue;
            }

            // Comment outside quotes: `#` at start of token (beginning of line or after whitespace).
            if b == b'#' && (i == 0 || bytes[i - 1].is_ascii_whitespace()) {
                break;
            }

            if b == b'\'' {
                in_single = true;
                last_non_ws_byte = Some(b);
                i += 1;
                continue;
            }

            if b == b'"' {
                in_double = true;
                escaped = false;
                last_non_ws_byte = Some(b);
                i += 1;
                continue;
            }

            if b == b'[' || b == b'{' {
                flow_depth += 1;
                let effective_depth = indent_stack.len().saturating_add(flow_depth);
                if effective_depth > limits.max_nesting_depth {
                    return Err(format!(
                        "YAML nesting depth exceeds maximum limit ({})",
                        limits.max_nesting_depth
                    ));
                }
                last_non_ws_byte = Some(b);
                i += 1;
                continue;
            }

            if b == b']' || b == b'}' {
                flow_depth = flow_depth.saturating_sub(1);
                if let Some((_, anchor_flow_depth)) = active_anchor_scope {
                    if anchor_flow_depth > 0 && flow_depth < anchor_flow_depth {
                        active_anchor_scope = None;
                    }
                }
                last_non_ws_byte = Some(b);
                i += 1;
                continue;
            }

            // Detect YAML anchors (`&name`) and aliases (`*name`) at valid YAML token boundaries.
            if (b == b'&' || b == b'*')
                && is_yaml_node_start(bytes, i, flow_depth)
                && i + 1 < bytes.len()
                && is_yaml_anchor_char(bytes[i + 1])
            {
                if b == b'&' {
                    anchor_count += 1;
                    if anchor_count > limits.max_anchors {
                        return Err(format!(
                            "YAML anchor count exceeds maximum limit ({})",
                            limits.max_anchors
                        ));
                    }
                    active_anchor_scope = Some((indent, flow_depth));
                } else {
                    if active_anchor_scope.is_some() {
                        return Err(
                            "nested or chained YAML aliases inside anchored values are forbidden"
                                .to_string(),
                        );
                    }
                    alias_count += 1;
                    if alias_count > limits.max_aliases {
                        return Err(format!(
                            "YAML alias count exceeds maximum limit ({})",
                            limits.max_aliases
                        ));
                    }
                }
                // Consume anchor/alias name token.
                i += 1;
                while i < bytes.len() && is_yaml_anchor_char(bytes[i]) {
                    i += 1;
                }
                last_non_ws_byte = Some(b'a');
                continue;
            }

            if !b.is_ascii_whitespace() {
                last_non_ws_byte = Some(b);
            }
            i += 1;
        }

        // Detect block scalar indicator (`|` or `>`, optionally with chomping/indent modifiers)
        // at the end of a non-flow mapping/sequence entry line.
        if flow_depth == 0 && ends_with_block_scalar_header(trimmed, last_non_ws_byte) {
            block_scalar_parent_indent = Some(indent);
        }
    }

    Ok(())
}

fn is_yaml_node_start(bytes: &[u8], idx: usize, flow_depth: usize) -> bool {
    if idx == 0 {
        return true;
    }
    let prev = bytes[idx - 1];
    if prev.is_ascii_whitespace() {
        return true;
    }
    if flow_depth > 0 && matches!(prev, b'[' | b'{' | b',' | b':') {
        return true;
    }
    false
}

fn is_yaml_anchor_char(b: u8) -> bool {
    !b.is_ascii_whitespace() && !matches!(b, b',' | b'[' | b']' | b'{' | b'}')
}

fn ends_with_block_scalar_header(trimmed: &str, last_non_ws: Option<u8>) -> bool {
    let Some(last) = last_non_ws else {
        return false;
    };
    if !matches!(last, b'|' | b'>' | b'+' | b'-' | b'1'..=b'9') {
        return false;
    }
    // Strip trailing comment if preceded by whitespace.
    let without_comment = trimmed
        .split(" #")
        .next()
        .unwrap_or(trimmed)
        .trim_end();
    let Some(last_token) = without_comment.split_whitespace().last() else {
        return false;
    };
    let mut chars = last_token.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    if first != '|' && first != '>' {
        return false;
    }
    chars.all(|c| matches!(c, '+' | '-' | '1'..='9'))
}

fn verify_parsed_value_bounds(root: &Value, limits: YamlSafetyLimits) -> Result<(), String> {
    let mut stack: Vec<(&Value, usize)> = vec![(root, 1)];
    let mut nodes: usize = 0;

    while let Some((val, depth)) = stack.pop() {
        if depth > limits.max_nesting_depth {
            return Err(format!(
                "parsed YAML nesting depth exceeds maximum limit ({})",
                limits.max_nesting_depth
            ));
        }
        nodes += 1;
        if nodes > limits.max_nodes {
            return Err(format!(
                "parsed YAML node count exceeds maximum limit ({})",
                limits.max_nodes
            ));
        }

        match val {
            Value::Sequence(seq) => {
                for item in seq {
                    stack.push((item, depth + 1));
                }
            }
            Value::Mapping(map) => {
                for (k, v) in map {
                    stack.push((k, depth + 1));
                    stack.push((v, depth + 1));
                }
            }
            Value::Tagged(tagged) => {
                stack.push((&tagged.value, depth + 1));
            }
            _ => {}
        }
    }

    Ok(())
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
            err.contains("nested or chained YAML aliases"),
            "unexpected error: {err}"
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
            err.contains("nested or chained YAML aliases"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn rejects_excessive_flat_alias_fanout() {
        let mut yaml = String::from("base: &base [1, 2, 3]\nitems:\n");
        for _ in 0..40 {
            yaml.push_str("  - *base\n");
        }
        let err = parse_safe_yaml(&yaml, YamlSafetyLimits::default()).unwrap_err();
        assert!(err.contains("alias count"), "unexpected error: {err}");
    }

    #[test]
    fn rejects_deep_flow_and_block_nesting() {
        let deep_flow = format!("{}{}", "[".repeat(120), "]".repeat(120));
        let err1 = parse_safe_yaml(&deep_flow, YamlSafetyLimits::default()).unwrap_err();
        assert!(err1.contains("nesting depth"), "unexpected error: {err1}");

        let mut deep_block = String::new();
        for i in 0..80 {
            deep_block.push_str(&format!("{}k{i}:\n", "  ".repeat(i)));
        }
        deep_block.push_str(&format!("{}leaf: 1\n", "  ".repeat(80)));
        let err2 = parse_safe_yaml(&deep_block, YamlSafetyLimits::default()).unwrap_err();
        assert!(err2.contains("nesting depth"), "unexpected error: {err2}");
    }

    #[test]
    fn allows_legitimate_clash_subscription_with_urls_wildcards_and_simple_anchor() {
        let legit = r#"
_tmpl: &tmpl
  udp: true
proxies:
  - name: "HK *Fast* & Stable"
    type: ss
    server: 198.51.100.10
    port: 8388
    cipher: aes-256-gcm
    password: "pass&word*123"
    <<: *tmpl
proxy-providers:
  sub:
    type: http
    url: https://sub.example.test/download?a=1&b=2&c=*
rules:
  - DOMAIN-WILDCARD,*.example.com,DIRECT
  - PROCESS-NAME-WILDCARD,curl*,DIRECT
  - MATCH,DIRECT
"#;
        let parsed = parse_safe_yaml(legit, YamlSafetyLimits::default()).unwrap();
        assert!(parsed.is_mapping());
    }
}
