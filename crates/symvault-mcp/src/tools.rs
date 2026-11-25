use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::sync::OnceLock;

const CATALOG_JSON: &str = include_str!("tool_catalog.json");

/// Runtime inputs that affect the Go registry's list-time filtering. Runtime
/// capabilities are injected by the caller so listing never probes a keychain,
/// vault, GUI, or command runner.
#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct ToolListConfig {
    pub tier: Option<String>,
    pub expose_value_tools: Option<bool>,
    pub execute_api_available: bool,
    pub secure_input_available: bool,
    pub request_credential_available: bool,
    pub generate_totp_available: bool,
    /// Explicit operator restriction. Empty retains the ordinary registry.
    #[serde(default)]
    pub allowed_tools: Vec<String>,
}

impl Default for ToolListConfig {
    fn default() -> Self {
        Self {
            tier: None,
            expose_value_tools: None,
            execute_api_available: false,
            secure_input_available: false,
            request_credential_available: false,
            // Go shows this tool without profile context.
            generate_totp_available: true,
            allowed_tools: Vec::new(),
        }
    }
}

impl ToolListConfig {
    pub fn for_tier(
        tier: impl Into<String>,
        execute_api_available: bool,
        secure_input_available: bool,
        generate_totp_available: bool,
    ) -> Self {
        let tier = tier.into();
        let expose_value_tools = (tier == "admin").then_some(true).or(Some(false));
        Self {
            tier: Some(tier),
            expose_value_tools,
            execute_api_available,
            secure_input_available,
            request_credential_available: secure_input_available,
            generate_totp_available,
            allowed_tools: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
struct ToolDefinition {
    name: String,
    description: String,
    #[serde(rename = "inputSchema")]
    input_schema: Value,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    deprecated: Option<bool>,
    #[serde(rename = "aliasFor", default, skip_serializing_if = "Option::is_none")]
    alias_for: Option<String>,
    #[serde(
        rename = "readOnlyHint",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    read_only_hint: Option<bool>,
    #[serde(
        rename = "destructiveHint",
        default,
        skip_serializing_if = "Option::is_none"
    )]
    destructive_hint: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    capabilities: Option<Value>,
}

#[derive(Serialize)]
struct SearchResultSpec {
    name: String,
    description: String,
    #[serde(rename = "input_schema")]
    input_schema: Value,
    risk_level: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    cli_alternative: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    tier_required: Option<String>,
}

static CATALOG: OnceLock<Result<Vec<ToolDefinition>, String>> = OnceLock::new();

fn catalog() -> Result<&'static [ToolDefinition], String> {
    CATALOG
        .get_or_init(|| {
            serde_json::from_str::<Vec<ToolDefinition>>(CATALOG_JSON).map_err(|err| err.to_string())
        })
        .as_deref()
        .map_err(Clone::clone)
}

/// The catalog as tool-registry hash material (all definitions).
pub(crate) fn hash_defs() -> Result<Vec<crate::toolhash::ToolHashDef>, String> {
    Ok(catalog()?
        .iter()
        .map(|definition| crate::toolhash::ToolHashDef {
            name: definition.name.clone(),
            description: definition.description.clone(),
            input_schema: definition.input_schema.clone(),
            read_only_hint: definition.read_only_hint.unwrap_or(false),
            destructive_hint: definition.destructive_hint.unwrap_or(false),
        })
        .collect())
}

pub(crate) fn contains_tool(name: &str) -> Result<bool, String> {
    Ok(catalog()?.iter().any(|definition| definition.name == name))
}

pub(crate) fn is_tool_allowed_by_token(allowed: &[String], name: &str) -> Result<bool, String> {
    if allowed.iter().any(|entry| entry == "*") || allowed.iter().any(|entry| entry == name) {
        return Ok(true);
    }
    let Some(definition) = catalog()?.iter().find(|definition| definition.name == name) else {
        return Ok(false);
    };
    let canonical = definition.alias_for.as_deref().unwrap_or(name);
    if allowed.iter().any(|entry| entry == canonical) {
        return Ok(true);
    }
    Ok(catalog()?.iter().any(|candidate| {
        candidate.alias_for.as_deref() == Some(canonical)
            && allowed.iter().any(|entry| entry == &candidate.name)
    }))
}

/// Return catalog discovery results using the same static registry view as Go.
/// Search intentionally includes tools that are unavailable in the current
/// runtime: callers need their risk and CLI alternative to choose a fallback.
pub(crate) fn search_tools(intent: &str, return_mode: &str) -> Result<String, String> {
    let needle = symvault_core::go_to_lower(intent);
    let matched = catalog()?
        .iter()
        .filter(|definition| definition.deprecated != Some(true))
        .filter(|definition| {
            symvault_core::go_to_lower(&definition.name).contains(&needle)
                || symvault_core::go_to_lower(&definition.description).contains(&needle)
        })
        .collect::<Vec<_>>();
    if return_mode == "names" {
        let names = matched
            .into_iter()
            .map(|definition| definition.name.clone())
            .collect::<Vec<_>>();
        return symvault_gojson::to_string(&names).map_err(|error| error.to_string());
    }
    let specs = matched
        .into_iter()
        .map(|definition| SearchResultSpec {
            name: definition.name.clone(),
            description: definition.description.clone(),
            input_schema: definition.input_schema.clone(),
            risk_level: risk_level(&definition.name).0.to_owned(),
            cli_alternative: cli_alternative(&definition.name).map(str::to_owned),
            tier_required: Some(risk_level(&definition.name).1.to_owned()),
        })
        .collect::<Vec<_>>();
    symvault_gojson::to_string(&specs).map_err(|error| error.to_string())
}

fn risk_level(name: &str) -> (&'static str, &'static str) {
    let level = match name {
        "set_auth_method"
        | "autotype"
        | "copy_to_clipboard"
        | "execute_with_secret"
        | "get_entry_value"
        | "run_command"
        | "approve_share"
        | "revoke_share"
        | "generate_totp"
        | "secret_unseal" => "high",
        "prepare_payment"
        | "delete_entry"
        | "symaira_delete"
        | "execute_api_request"
        | "request_credential"
        | "secure_input"
        | "set_entry_field" => "critical",
        "get_entry" | "get_entry_metadata" | "request_share" | "generate_template" => "medium",
        _ => "low",
    };
    let tier = match level {
        "medium" => "standard",
        "high" | "critical" => "admin",
        _ => "any",
    };
    (level, tier)
}

fn cli_alternative(name: &str) -> Option<&'static str> {
    match name {
        "list_entries" => Some("symvault list [prefix]"),
        "get_entry" | "get_entry_value" | "get_entry_metadata" => Some("symvault get <path>"),
        "find_entries" => Some("symvault find <query>"),
        "set_entry_field" => Some("symvault set <path>.<field> --value <value>"),
        "delete_entry" => Some("symvault delete <path>"),
        "generate_password" => Some("symvault generate --length N --symbols"),
        "generate_totp" => Some("symvault get <path> --totp"),
        "copy_to_clipboard" => Some("symvault get <path>.password --clip"),
        "autotype" => Some("symvault get <path>.password --autotype"),
        "health" => Some("symvault mcp --stdio (health is automatic)"),
        "run_command" => Some("symvault run --env KEY=path.field -- <command>"),
        _ => None,
    }
}

pub(crate) fn blocked_by_tier(tier: Option<&str>, name: &str) -> bool {
    match tier {
        Some("read-only") => matches!(
            name,
            "set_entry_field"
                | "delete_entry"
                | "run_command"
                | "execute_with_secret"
                | "execute_api_request"
                | "secure_input"
                | "request_credential"
                | "copy_to_clipboard"
                | "autotype"
                | "prepare_payment"
        ),
        Some("standard") => matches!(
            name,
            "delete_entry" | "run_command" | "execute_with_secret" | "execute_api_request"
        ),
        _ => false,
    }
}

fn available(def: &ToolDefinition, config: &ToolListConfig) -> bool {
    unavailability(def, config).is_none()
}

fn unavailability(def: &ToolDefinition, config: &ToolListConfig) -> Option<(&'static str, String)> {
    if !config.allowed_tools.is_empty() && !config.allowed_tools.contains(&def.name) {
        return Some((
            "blocked_by_agent",
            format!("tool {:?} is not allowed", def.name),
        ));
    }
    if (def.name == "execute_api_request" && !config.execute_api_available)
        || (def.name == "secure_input" && !config.secure_input_available)
        || (def.name == "request_credential" && !config.request_credential_available)
        || (def.name == "generate_totp" && !config.generate_totp_available)
    {
        return Some((
            "not_available",
            "mcp.Tool is not available in the current environment".into(),
        ));
    }
    if blocked_by_tier(config.tier.as_deref(), &def.name) {
        let required = if config.tier.as_deref() == Some("read-only") {
            "standard"
        } else {
            "admin"
        };
        return Some((
            "blocked_by_agent",
            format!("Tool {:?} requires tier {required:?}", def.name),
        ));
    }
    if def.name == "get_entry_value" && !expose_value_tools(config) {
        return Some((
            "blocked_by_agent",
            "Tool \"get_entry_value\" requires tier \"standard\"".into(),
        ));
    }
    None
}

/// Registry metadata for whoami, independent of the installed handler set.
/// Listing and metadata use the same profile filter and preserve catalog order.
pub(crate) fn profile_metadata(config: &ToolListConfig) -> Result<Value, String> {
    let mut available_tools = Vec::new();
    let mut unavailable = Vec::new();
    for def in catalog()?.iter().filter(|def| def.deprecated != Some(true)) {
        if let Some((code, reason)) = unavailability(def, config) {
            unavailable.push(serde_json::json!({"name":def.name, "code":code, "reason":reason}));
        } else {
            available_tools.push(def.name.clone());
        }
    }
    Ok(serde_json::json!({"available":available_tools,"unavailable":unavailable}))
}

fn expose_value_tools(config: &ToolListConfig) -> bool {
    config
        .expose_value_tools
        .unwrap_or(matches!(config.tier.as_deref(), None | Some("admin")))
}

const LEAN_TOOL_SET: &[&str] = &[
    "symaira_whoami",
    "symaira_search",
    "health",
    "find_entries",
    "get_entry",
    "get_entry_metadata",
    "request_credential",
    "set_entry_field",
    "generate_password",
    "symaira_audit_self",
];

/// Drops `include_value` from a `get_entry` schema for profiles that hide the
/// value tools.
///
/// The embedded catalog is the Go registry byte for byte, including the stale
/// `include_value` description ("returns the full entry with secret values"),
/// because descriptions and schemas are part of the TOOLHASH-001 registry hash
/// (`crate::toolhash`). No dispatch path honours the flag — every `get_entry`
/// route resolves to `get_entry_metadata` — so the text cannot make a call
/// return a value. ADR 0038 ("Deferred") owns correcting the wording with a new
/// registry anchor when S7 reworks the value tools.
fn without_include_value(mut schema: Value) -> Value {
    if let Some(properties) = schema.get_mut("properties").and_then(Value::as_object_mut) {
        properties.remove("include_value");
    }
    schema
}

pub(crate) fn list_tools(config: &ToolListConfig, include_all: bool) -> Result<Value, String> {
    let catalog = catalog()?;
    let tools = catalog
        .iter()
        .filter(|def| available(def, config))
        .filter(|def| include_all || LEAN_TOOL_SET.contains(&def.name.as_str()))
        .map(|def| {
            let mut value = serde_json::to_value(def).expect("tool catalog is serializable");
            if config.expose_value_tools == Some(false)
                && def.name == "get_entry"
                && let Some(schema) = value.get_mut("inputSchema")
            {
                *schema = without_include_value(schema.take());
            }
            value
        })
        .collect::<Vec<_>>();
    Ok(Value::Array(tools))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_has_the_go_registry_size() {
        assert_eq!(catalog().unwrap().len(), 35);
    }

    #[test]
    fn no_tool_exposes_the_config_surface() {
        // Design §5.9.2 (T-K9): the MCP surface has no config tool, so it cannot
        // reveal a `symvault://` reference of `config.yaml`.
        let names = catalog()
            .unwrap()
            .iter()
            .map(|tool| tool.name.clone())
            .collect::<Vec<_>>();
        assert!(
            !names.iter().any(|name| name.contains("config")),
            "an MCP tool exposes the config surface: {names:?}"
        );
    }

    #[test]
    fn standard_filter_preserves_the_go_alias_quirk() {
        let config = ToolListConfig::for_tier("standard", true, true, true);
        let tools = list_tools(&config, true).unwrap();
        let names = tools
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|tool| tool.get("name").and_then(Value::as_str))
            .collect::<Vec<_>>();
        assert!(!names.contains(&"delete_entry"));
        assert!(names.contains(&"symaira_delete"));
    }

    #[test]
    fn tier_defaults_hide_value_tools_without_an_explicit_flag() {
        let config = ToolListConfig {
            tier: Some("standard".to_string()),
            ..ToolListConfig::default()
        };
        let tools = list_tools(&config, true).unwrap();
        assert!(
            !tools
                .as_array()
                .unwrap()
                .iter()
                .any(|tool| tool["name"] == "get_entry_value")
        );
    }

    #[test]
    fn custom_tier_defaults_hide_value_tools_without_an_explicit_flag() {
        let config = ToolListConfig {
            tier: Some("custom".to_string()),
            ..ToolListConfig::default()
        };
        let tools = list_tools(&config, true).unwrap();
        assert!(
            !tools
                .as_array()
                .unwrap()
                .iter()
                .any(|tool| tool["name"] == "get_entry_value")
        );
    }

    #[test]
    fn secure_input_tools_can_be_filtered_independently_by_profile_allowlist() {
        let config = ToolListConfig {
            tier: Some("admin".into()),
            secure_input_available: true,
            request_credential_available: false,
            ..ToolListConfig::default()
        };
        let tools = list_tools(&config, true).unwrap();
        let names = tools
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|tool| tool.get("name").and_then(Value::as_str))
            .collect::<Vec<_>>();
        assert!(names.contains(&"secure_input"));
        assert!(!names.contains(&"request_credential"));
    }
}
