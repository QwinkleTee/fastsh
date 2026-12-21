//! Rewrites MCP tool input schemas into the plain JSON Schema subset that
//! Gemini/Vertex function declarations accept (issue #209).

use rmcp::model::Tool;
use serde_json::{Map, Value};
use std::sync::Arc;

pub(crate) fn sanitize_tools(tools: Vec<Tool>) -> Vec<Tool> {
    tools
        .into_iter()
        .map(|mut tool| {
            let mut schema = (*tool.input_schema).clone();
            let defs = match schema.remove("$defs") {
                Some(Value::Object(defs)) => defs,
                _ => Map::new(),
            };
            let mut schema = Value::Object(schema);
            walk(&mut schema, &defs, &mut Vec::new());
            if let Value::Object(schema) = schema {
                tool.input_schema = Arc::new(schema);
            }
            tool
        })
        .collect()
}

/// Rewrites one schema node, then descends only into `properties` and `items` (the only
/// schema-holding keywords the current tools use), so property names such as `format` or `type` are never mistaken for keywords.
fn walk(node: &mut Value, defs: &Map<String, Value>, stack: &mut Vec<String>) {
    let Some(obj) = node.as_object_mut() else {
        return;
    };
    obj.remove("$schema");
    let ref_name = obj
        .get("$ref")
        .and_then(Value::as_str)
        .and_then(|r| r.strip_prefix("#/$defs/"))
        .map(str::to_owned);
    // shortcut: a recursive $ref stays unresolved (current types are not recursive), inline it
    // with a depth cap when a recursive type appears.
    if let Some(name) = ref_name.filter(|n| !stack.contains(n)) {
        if let Some(Value::Object(def)) = defs.get(&name) {
            obj.remove("$ref");
            let mut merged = def.clone();
            merged.extend(std::mem::take(obj)); // siblings of $ref win
            *node = Value::Object(merged);
            stack.push(name);
            walk(node, defs, stack);
            stack.pop();
            return;
        }
    }
    if let Some(Value::Array(types)) = obj.get("type") {
        let others: Vec<&Value> = types.iter().filter(|t| *t != "null").collect();
        if types.len() == 2 && others.len() == 1 {
            let only = others[0].clone();
            obj.insert("type".into(), only);
        }
    }
    if matches!(obj.get("format").and_then(Value::as_str), Some("uint" | "uint64")) {
        obj.remove("format");
    }
    if let Some(Value::Object(map)) = obj.get_mut("properties") {
        map.values_mut().for_each(|c| walk(c, defs, stack));
    }
    if let Some(child) = obj.get_mut("items") {
        walk(child, defs, stack);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json, Value};
    use std::sync::Arc;

    /// Panics if any rejected construct is found anywhere in `v`.
    /// Property names never collide: `format`/`type` as property names hold objects.
    fn assert_clean(v: &Value, ctx: &str) {
        match v {
            Value::Object(o) => {
                for k in ["$schema", "$defs", "$ref"] {
                    assert!(!o.contains_key(k), "{ctx}: found {k}");
                }
                assert!(!matches!(o.get("type"), Some(Value::Array(_))), "{ctx}: type array");
                let f = o.get("format").and_then(Value::as_str);
                assert!(!matches!(f, Some("uint" | "uint64")), "{ctx}: format {f:?}");
                o.values().for_each(|c| assert_clean(c, ctx));
            }
            Value::Array(a) => a.iter().for_each(|c| assert_clean(c, ctx)),
            _ => {}
        }
    }

    #[test]
    fn real_tools_are_gemini_safe() {
        let tools = sanitize_tools(crate::FastshMcp::new(None).tool_router.list_all());
        assert!(!tools.is_empty());
        for t in &tools {
            assert_clean(&Value::Object((*t.input_schema).clone()), &t.name);
        }
        let batch = tools
            .iter()
            .find(|t| t.input_schema["properties"].get("jobs").is_some())
            .expect("batch tool");
        let items = &batch.input_schema["properties"]["jobs"]["items"];
        assert!(items.is_object());
        assert!(items["required"].as_array().unwrap().contains(&json!("cmd")));
        for p in ["cmd", "id", "after", "timeout_ms"] {
            assert!(items["properties"].get(p).is_some(), "jobs.items.{p}");
        }
        let run = tools.iter().find(|t| t.name == "run").expect("run tool");
        assert_eq!(run.input_schema["properties"]["max_output_bytes"]["type"], "integer");
    }

    #[test]
    fn keyword_rules_spare_property_names() {
        let schema = json!({
            "$schema": "x",
            "$defs": {"D": {"type": ["string", "null"], "description": "def"}},
            "type": "object",
            "properties": {
                "format": {"$ref": "#/$defs/D", "description": "own"},
                "type": {"type": ["integer", "null"], "format": "uint"},
                "multi": {"type": ["string", "integer"], "format": "int32"}
            }
        });
        let mut tool = Tool::default();
        tool.input_schema = Arc::new(schema.as_object().unwrap().clone());
        let out = sanitize_tools(vec![tool]).remove(0);
        assert_eq!(
            Value::Object((*out.input_schema).clone()),
            json!({
                "type": "object",
                "properties": {
                    "format": {"type": "string", "description": "own"},
                    "type": {"type": "integer"},
                    "multi": {"type": ["string", "integer"], "format": "int32"}
                }
            })
        );
    }
}
