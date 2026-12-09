use std::fmt::Write as _;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};

use deno_task_shell::{ExecuteResult, ShellCommand, ShellCommandContext, ShellPipeReader, ShellPipeWriter};
use futures::future::LocalBoxFuture;
use futures::FutureExt;
use grep_matcher::Matcher;
use grep_regex::RegexMatcherBuilder;
use serde_json::{Map, Number, Value};

use crate::args::{FlagSpec, ParseOptions, PosixArgParser};
use crate::shell::search::{WalkConfig, WorkspaceWalk};
use crate::shell::{arg_strings, canonicalize_clean, format_path_display, ExecCtx, PathAccess};
use crate::workspace_cache;

const MAX_JQ_DEPTH: usize = 128;
const MAX_OUTLINE_FILE_BYTES: u64 = 2 * 1024 * 1024;

// ============================================================================
// Built-in: `jq` (pure Rust on serde_json)
// ============================================================================

pub struct JqCommand {
    pub(crate) ctx: ExecCtx,
}

impl ShellCommand for JqCommand {
    fn execute(&self, context: ShellCommandContext) -> LocalBoxFuture<'static, ExecuteResult> {
        self.ctx.stats.used_builtin.store(true, Ordering::Relaxed);
        let ctx = self.ctx.clone();
        async move {
            let args = arg_strings(&context.args);
            let cwd = context.state.cwd().clone();
            let stdin = context.stdin;
            let mut stdout = context.stdout;
            let mut stderr = context.stderr;
            let code = tokio::task::spawn_blocking(move || {
                run_jq_sync(&args, &cwd, &ctx, stdin, &mut stdout, &mut stderr)
            })
            .await
            .unwrap_or(2);
            ExecuteResult::from_exit_code(code)
        }
        .boxed_local()
    }
}

const JQ_SPECS: &[FlagSpec] = &[
    FlagSpec::flag("raw_output", Some('r'), Some("raw-output")),
    FlagSpec::flag("compact_output", Some('c'), Some("compact-output")),
    FlagSpec::flag("null_input", Some('n'), Some("null-input")),
    FlagSpec::flag("slurp", Some('s'), Some("slurp")),
    FlagSpec::flag("exit_status", Some('e'), Some("exit-status")),
    FlagSpec::flag("monochrome", Some('M'), Some("monochrome-output")),
    FlagSpec::flag("sort_keys", Some('S'), Some("sort-keys")),
    FlagSpec::flag("help", Some('h'), Some("help")),
];

pub(crate) fn run_jq_sync(
    args: &[String],
    cwd: &Path,
    ctx: &ExecCtx,
    stdin: ShellPipeReader,
    stdout: &mut ShellPipeWriter,
    stderr: &mut ShellPipeWriter,
) -> i32 {
    let parsed = match PosixArgParser::parse("jq", JQ_SPECS, args, ParseOptions::default()) {
        Ok(p) => p,
        Err(e) => {
            let _ = stderr.write_line(&e);
            return 2;
        }
    };
    if parsed.has("help") {
        let usage = PosixArgParser::format_usage(
            "jq",
            "[OPTIONS] [FILTER] [FILE...]",
            "Filter and transform JSON inputs.",
            JQ_SPECS,
        );
        let _ = stdout.write_all(usage.as_bytes());
        return 0;
    }
    let raw_out = parsed.has("raw_output");
    let compact = parsed.has("compact_output");
    let null_input = parsed.has("null_input");
    let slurp = parsed.has("slurp");
    let exit_status = parsed.has("exit_status");
    let sort_keys = parsed.has("sort_keys");
    let pos = parsed.into_positionals();
    let expr_str = pos.first().cloned().unwrap_or_else(|| ".".to_string());
    let files = if pos.len() > 1 { pos[1..].to_vec() } else { Vec::new() };
    let ast = match parse_jq_expr(&expr_str) {
        Ok(a) => a,
        Err(e) => {
            let _ = stderr.write_line(&e);
            return 3;
        }
    };

    let roots = if null_input {
        vec![Value::Null]
    } else {
        let targets = if files.is_empty() {
            vec!["-".to_string()]
        } else {
            files
        };

        let mut inputs: Vec<Value> = Vec::new();
        for t in targets {
            if ctx.stats.abort_flag.load(Ordering::Relaxed) {
                return 124;
            }
            let raw_bytes = if t == "-" {
                let mut b = Vec::new();
                if let Err(e) = stdin.clone().pipe_to(&mut b) {
                    let _ = stderr.write_line(&format!("jq: {e}"));
                    return 2;
                }
                b
            } else {
                let full = match ctx.resolve_path(cwd, &t, PathAccess::Read) {
                    Ok(p) => p,
                    Err(msg) => {
                        let _ = stderr.write_line(&msg);
                        return 1;
                    }
                };
                match workspace_cache::global().read_file_verified(&full) {
                    Ok(b) => (*b).clone(),
                    Err(e) => {
                        let _ = stderr.write_line(&format!("jq: {t}: {e}"));
                        return 2;
                    }
                }
            };
            let raw_text = String::from_utf8_lossy(&raw_bytes);
            let text = raw_text.strip_prefix('\u{feff}').unwrap_or(&raw_text);
            let de = serde_json::Deserializer::from_str(text).into_iter::<Value>();
            for item in de {
                if ctx.stats.abort_flag.load(Ordering::Relaxed) {
                    return 124;
                }
                match item {
                    Ok(v) => inputs.push(v),
                    Err(e) => {
                        let _ = stderr.write_line(&format!("jq: JSON parse error: {e}"));
                        return 4;
                    }
                }
            }
        }

        if slurp { vec![Value::Array(inputs)] } else { inputs }
    };
    let mut results = Vec::new();
    for root in roots {
        if ctx.stats.abort_flag.load(Ordering::Relaxed) {
            return 124;
        }
        match eval_jq(&ast, &root, &ctx.stats.abort_flag) {
            Ok(mut vals) => results.append(&mut vals),
            Err(e) => {
                if ctx.stats.abort_flag.load(Ordering::Relaxed) {
                    return 124;
                }
                let _ = stderr.write_line(&e);
                return 5;
            }
        }
    }

    if sort_keys {
        results.iter_mut().for_each(jq_sort_keys_deep);
    }
    let mut out = String::new();
    let mut last_truthy = false;
    for v in &results {
        if ctx.stats.abort_flag.load(Ordering::Relaxed) {
            return 124;
        }
        last_truthy = !matches!(v, Value::Null | Value::Bool(false));
        if raw_out {
            if let Value::String(s) = v {
                out.push_str(s);
                out.push('\n');
                continue;
            }
        }
        let s = if compact {
            serde_json::to_string(v).unwrap_or_default()
        } else {
            serde_json::to_string_pretty(v).unwrap_or_default()
        };
        out.push_str(&s);
        out.push('\n');
    }
    if !out.is_empty() {
        let _ = stdout.write_all(out.as_bytes());
    }
    if exit_status && (!last_truthy || results.is_empty()) {
        1
    } else {
        0
    }
}

#[derive(Clone, Debug)]
enum JqExpr {
    Identity,
    Empty,
    Literal(Value),
    Pipe(Box<JqExpr>, Box<JqExpr>),
    Comma(Box<JqExpr>, Box<JqExpr>),
    Field(String, bool),
    /// `base[idx]`: `idx` is evaluated against the input of the whole term
    /// (not against `base`'s output), matching jq's `.xs[.xs | length - 1]`.
    Index(Box<JqExpr>, Box<JqExpr>, bool),
    /// `base[start:end]`, bounds evaluated against the term's input like `Index`.
    Slice(Box<JqExpr>, Option<Box<JqExpr>>, Option<Box<JqExpr>>, bool),
    Iter(bool),
    Builtin(String, Option<Box<JqExpr>>),
    BinOp(String, Box<JqExpr>, Box<JqExpr>),
    Neg(Box<JqExpr>),
    ArrayCtor(Option<Box<JqExpr>>),
    ObjCtor(Vec<(JqKey, JqExpr)>),
}

#[derive(Clone, Debug)]
enum JqKey {
    Static(String),
    Dynamic(JqExpr),
}

#[derive(Clone, Debug, PartialEq)]
enum JqTokKind {
    Dot,
    Ident(String),
    Int(i64),
    UInt(u64),
    Float(f64),
    Str(String),
    Pipe,
    Comma,
    Colon,
    Question,
    LParen,
    RParen,
    LBrack,
    RBrack,
    LBrace,
    RBrace,
    Eq,
    Ne,
    Le,
    Ge,
    Lt,
    Gt,
    Plus,
    Minus,
    Star,
    Slash,
    Alt,
    Percent,
}

#[derive(Clone, Debug)]
struct JqTok {
    kind: JqTokKind,
    ws_before: bool,
}

fn tokenize_jq(src: &str) -> Result<Vec<JqTok>, String> {
    let mut toks = Vec::new();
    let bytes = src.as_bytes();
    let mut i = 0;
    let mut ws_before = true;

    while i < bytes.len() {
        let ch = src[i..].chars().next().unwrap();
        if ch.is_whitespace() {
            ws_before = true;
            i += ch.len_utf8();
            continue;
        }
        if ch == '#' {
            ws_before = true;
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }

        let cur_ws = ws_before;
        ws_before = false;

        if ch == '"' {
            let start = i;
            i += 1;
            let mut esc = false;
            let mut closed = false;
            while i < bytes.len() {
                let c = src[i..].chars().next().unwrap();
                i += c.len_utf8();
                if esc {
                    esc = false;
                } else if c == '\\' {
                    esc = true;
                } else if c == '"' {
                    closed = true;
                    break;
                }
            }
            if !closed {
                return Err("jq: unterminated string literal".into());
            }
            let s = serde_json::from_str::<String>(&src[start..i])
                .map_err(|e| format!("jq: invalid string literal: {e}"))?;
            toks.push(JqTok {
                kind: JqTokKind::Str(s),
                ws_before: cur_ws,
            });
            continue;
        }

        if ch.is_ascii_digit() || (ch == '.' && bytes.get(i + 1).is_some_and(|b| b.is_ascii_digit())) {
            let start = i;
            let mut is_float = false;
            if ch == '.' {
                is_float = true;
                i += 1;
            }
            while i < bytes.len() && bytes[i].is_ascii_digit() {
                i += 1;
            }
            if i < bytes.len() && bytes[i] == b'.' && bytes.get(i + 1).is_some_and(|b| b.is_ascii_digit()) {
                is_float = true;
                i += 1;
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
            }
            if i < bytes.len() && (bytes[i] == b'e' || bytes[i] == b'E') {
                is_float = true;
                i += 1;
                if i < bytes.len() && (bytes[i] == b'+' || bytes[i] == b'-') {
                    i += 1;
                }
                if i >= bytes.len() || !bytes[i].is_ascii_digit() {
                    return Err(format!("jq: invalid number literal '{}'", &src[start..i]));
                }
                while i < bytes.len() && bytes[i].is_ascii_digit() {
                    i += 1;
                }
            }
            let num_str = &src[start..i];
            let kind = if is_float {
                let f = num_str
                    .parse::<f64>()
                    .map_err(|_| format!("jq: invalid number '{num_str}'"))?;
                if !f.is_finite() {
                    return Err(format!("jq: non-finite number '{num_str}'"));
                }
                JqTokKind::Float(f)
            } else if let Ok(v) = num_str.parse::<i64>() {
                JqTokKind::Int(v)
            } else if let Ok(v) = num_str.parse::<u64>() {
                JqTokKind::UInt(v)
            } else {
                let f = num_str
                    .parse::<f64>()
                    .map_err(|_| format!("jq: invalid number '{num_str}'"))?;
                if !f.is_finite() {
                    return Err(format!("jq: non-finite number '{num_str}'"));
                }
                JqTokKind::Float(f)
            };
            toks.push(JqTok {
                kind,
                ws_before: cur_ws,
            });
            continue;
        }

        if ch.is_ascii_alphabetic() || ch == '_' {
            let start = i;
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            toks.push(JqTok {
                kind: JqTokKind::Ident(src[start..i].to_string()),
                ws_before: cur_ws,
            });
            continue;
        }

        let two = src.get(i..i + 2).unwrap_or("");
        let kind = match two {
            "//" => {
                i += 2;
                JqTokKind::Alt
            }
            "==" => {
                i += 2;
                JqTokKind::Eq
            }
            "!=" => {
                i += 2;
                JqTokKind::Ne
            }
            "<=" => {
                i += 2;
                JqTokKind::Le
            }
            ">=" => {
                i += 2;
                JqTokKind::Ge
            }
            _ => {
                i += ch.len_utf8();
                match ch {
                    '.' => JqTokKind::Dot,
                    '|' => JqTokKind::Pipe,
                    ',' => JqTokKind::Comma,
                    ':' => JqTokKind::Colon,
                    '?' => JqTokKind::Question,
                    '(' => JqTokKind::LParen,
                    ')' => JqTokKind::RParen,
                    '[' => JqTokKind::LBrack,
                    ']' => JqTokKind::RBrack,
                    '{' => JqTokKind::LBrace,
                    '}' => JqTokKind::RBrace,
                    '<' => JqTokKind::Lt,
                    '>' => JqTokKind::Gt,
                    '+' => JqTokKind::Plus,
                    '-' => JqTokKind::Minus,
                    '*' => JqTokKind::Star,
                    '/' => JqTokKind::Slash,
                    '%' => JqTokKind::Percent,
                    other => return Err(format!("jq: unexpected character '{other}'")),
                }
            }
        };
        toks.push(JqTok {
            kind,
            ws_before: cur_ws,
        });
    }
    Ok(toks)
}

struct JqParser {
    toks: Vec<JqTok>,
    pos: usize,
}

impl JqParser {
    fn peek(&self) -> Option<&JqTok> {
        self.toks.get(self.pos)
    }

    fn next(&mut self) -> Option<JqTok> {
        let t = self.toks.get(self.pos).cloned();
        if t.is_some() {
            self.pos += 1;
        }
        t
    }

    fn eat(&mut self, expected: &JqTokKind) -> bool {
        if self.peek().is_some_and(|t| &t.kind == expected) {
            self.pos += 1;
            true
        } else {
            false
        }
    }

    fn expect(&mut self, expected: &JqTokKind, msg: &str) -> Result<(), String> {
        if self.eat(expected) {
            Ok(())
        } else {
            Err(msg.to_string())
        }
    }

    fn parse_expr(&mut self, min_bp: u8, allow_comma: bool, depth: usize) -> Result<JqExpr, String> {
        if depth > MAX_JQ_DEPTH {
            return Err("jq: filter nesting exceeds maximum depth".into());
        }
        let mut lhs = self.parse_prefix(depth)?;

        while let Some(tok) = self.peek() {
            let (l_bp, r_bp, op_name): (u8, u8, &str) = match &tok.kind {
                JqTokKind::Pipe => (1, 2, "|"),
                JqTokKind::Comma if allow_comma => (3, 4, ","),
                JqTokKind::Alt => (6, 5, "//"),
                JqTokKind::Ident(id) if id == "or" => (7, 8, "or"),
                JqTokKind::Ident(id) if id == "and" => (9, 10, "and"),
                JqTokKind::Eq => (11, 12, "=="),
                JqTokKind::Ne => (11, 12, "!="),
                JqTokKind::Lt => (11, 12, "<"),
                JqTokKind::Le => (11, 12, "<="),
                JqTokKind::Gt => (11, 12, ">"),
                JqTokKind::Ge => (11, 12, ">="),
                JqTokKind::Plus => (13, 14, "+"),
                JqTokKind::Minus => (13, 14, "-"),
                JqTokKind::Star => (15, 16, "*"),
                JqTokKind::Slash => (15, 16, "/"),
                JqTokKind::Percent => (15, 16, "%"),
                _ => break,
            };
            if l_bp < min_bp {
                break;
            }
            self.pos += 1;
            let rhs = self.parse_expr(r_bp, allow_comma, depth + 1)?;
            lhs = match op_name {
                "|" => JqExpr::Pipe(Box::new(lhs), Box::new(rhs)),
                "," => JqExpr::Comma(Box::new(lhs), Box::new(rhs)),
                other => JqExpr::BinOp(other.to_string(), Box::new(lhs), Box::new(rhs)),
            };
        }
        Ok(lhs)
    }

    fn parse_prefix(&mut self, depth: usize) -> Result<JqExpr, String> {
        if depth > MAX_JQ_DEPTH {
            return Err("jq: filter nesting exceeds maximum depth".into());
        }
        let tok = self.next().ok_or_else(|| "jq: unexpected end of filter".to_string())?;
        let mut expr = match tok.kind {
            JqTokKind::Dot => {
                if let Some(next_tok) = self.peek() {
                    if !next_tok.ws_before {
                        match &next_tok.kind {
                            JqTokKind::Ident(name) => {
                                let name = name.clone();
                                self.pos += 1;
                                let opt = self.eat(&JqTokKind::Question);
                                JqExpr::Field(name, opt)
                            }
                            JqTokKind::Str(name) => {
                                let name = name.clone();
                                self.pos += 1;
                                let opt = self.eat(&JqTokKind::Question);
                                JqExpr::Field(name, opt)
                            }
                            _ => JqExpr::Identity,
                        }
                    } else {
                        JqExpr::Identity
                    }
                } else {
                    JqExpr::Identity
                }
            }
            JqTokKind::Minus => {
                let rhs = self.parse_expr(17, true, depth + 1)?;
                match rhs {
                    JqExpr::Literal(Value::Number(ref n)) => {
                        if n.as_u64() == Some((i64::MAX as u64) + 1) {
                            JqExpr::Literal(Value::Number(Number::from(i64::MIN)))
                        } else if let Some(iv) = n.as_i64().and_then(|x| x.checked_neg()) {
                            JqExpr::Literal(Value::Number(Number::from(iv)))
                        } else if let Some(fv) = n.as_f64().and_then(|x| Number::from_f64(-x)) {
                            JqExpr::Literal(Value::Number(fv))
                        } else {
                            JqExpr::Neg(Box::new(rhs))
                        }
                    }
                    other => JqExpr::Neg(Box::new(other)),
                }
            }
            JqTokKind::LParen => {
                let inner = self.parse_expr(0, true, depth + 1)?;
                self.expect(&JqTokKind::RParen, "jq: unmatched '('")?;
                inner
            }
            JqTokKind::LBrack => {
                if self.eat(&JqTokKind::RBrack) {
                    JqExpr::ArrayCtor(None)
                } else {
                    let inner = self.parse_expr(0, true, depth + 1)?;
                    self.expect(&JqTokKind::RBrack, "jq: unmatched '['")?;
                    JqExpr::ArrayCtor(Some(Box::new(inner)))
                }
            }
            JqTokKind::LBrace => {
                let mut entries = Vec::new();
                if !self.eat(&JqTokKind::RBrace) {
                    loop {
                        let key_tok = self.next().ok_or_else(|| "jq: unmatched '{'".to_string())?;
                        let entry = match key_tok.kind {
                            JqTokKind::LParen => {
                                let k_expr = self.parse_expr(0, true, depth + 1)?;
                                self.expect(&JqTokKind::RParen, "jq: unmatched '(' in object key")?;
                                self.expect(&JqTokKind::Colon, "jq: expected ':' after dynamic object key")?;
                                let v_expr = self.parse_expr(0, false, depth + 1)?;
                                (JqKey::Dynamic(k_expr), v_expr)
                            }
                            JqTokKind::Ident(name) | JqTokKind::Str(name) => {
                                if self.eat(&JqTokKind::Colon) {
                                    let v_expr = self.parse_expr(0, false, depth + 1)?;
                                    (JqKey::Static(name), v_expr)
                                } else {
                                    (JqKey::Static(name.clone()), JqExpr::Field(name, false))
                                }
                            }
                            _ => return Err("jq: expected object key".into()),
                        };
                        entries.push(entry);
                        if self.eat(&JqTokKind::Comma) {
                            continue;
                        }
                        self.expect(&JqTokKind::RBrace, "jq: expected '}' or ',' in object")?;
                        break;
                    }
                }
                JqExpr::ObjCtor(entries)
            }
            JqTokKind::Int(i) => JqExpr::Literal(Value::Number(Number::from(i))),
            JqTokKind::UInt(u) => JqExpr::Literal(Value::Number(Number::from(u))),
            JqTokKind::Float(f) => {
                let num = Number::from_f64(f).ok_or_else(|| "jq: invalid float".to_string())?;
                JqExpr::Literal(Value::Number(num))
            }
            JqTokKind::Str(s) => JqExpr::Literal(Value::String(s)),
            JqTokKind::Ident(name) => match name.as_str() {
                "null" => JqExpr::Literal(Value::Null),
                "true" => JqExpr::Literal(Value::Bool(true)),
                "false" => JqExpr::Literal(Value::Bool(false)),
                "empty" => JqExpr::Empty,
                "length" | "keys" | "keys_unsorted" | "values" | "type" | "reverse" | "unique"
                | "add" | "min" | "max" | "flatten" | "to_entries" | "from_entries"
                | "tonumber" | "tostring" | "not" | "sort" | "floor" | "ceil" | "round"
                | "sqrt" | "ascii_downcase" | "ascii_upcase" | "todate" | "fromdate" => {
                    JqExpr::Builtin(name, None)
                }
                "select" | "map" | "sort_by" | "group_by" | "has" | "contains"
                | "startswith" | "endswith" | "test" => {
                    self.expect(&JqTokKind::LParen, &format!("jq: '{name}' requires '(...)' argument"))?;
                    let arg = self.parse_expr(0, true, depth + 1)?;
                    self.expect(&JqTokKind::RParen, &format!("jq: unmatched '(' in '{name}'"))?;
                    JqExpr::Builtin(name, Some(Box::new(arg)))
                }
                other => return Err(format!("jq: unsupported filter '{other}'")),
            },
            _ => return Err("jq: syntax error in filter".into()),
        };

        // Postfix chaining: `[...]`, `.field`, `.field?`, `[]?`
        while let Some(next_tok) = self.peek() {
            match &next_tok.kind {
                JqTokKind::LBrack => {
                    self.pos += 1;
                    if self.eat(&JqTokKind::RBrack) {
                        let opt = self.eat(&JqTokKind::Question);
                        let stage = JqExpr::Iter(opt);
                        expr = if matches!(expr, JqExpr::Identity) {
                            stage
                        } else {
                            JqExpr::Pipe(Box::new(expr), Box::new(stage))
                        };
                        continue;
                    }
                    // Index/slice expressions see the term's input, not `expr`'s
                    // output, so the base stays attached to the node.
                    let start_e = if self.peek().is_some_and(|t| t.kind == JqTokKind::Colon) {
                        None
                    } else {
                        Some(Box::new(self.parse_expr(0, true, depth + 1)?))
                    };
                    let base = Box::new(expr);
                    expr = if self.eat(&JqTokKind::Colon) {
                        let end_e = if self.peek().is_some_and(|t| t.kind == JqTokKind::RBrack) {
                            None
                        } else {
                            Some(Box::new(self.parse_expr(0, true, depth + 1)?))
                        };
                        self.expect(&JqTokKind::RBrack, "jq: unmatched '['")?;
                        let opt = self.eat(&JqTokKind::Question);
                        JqExpr::Slice(base, start_e, end_e, opt)
                    } else {
                        let Some(idx_e) = start_e else {
                            return Err("jq: syntax error in index".into());
                        };
                        self.expect(&JqTokKind::RBrack, "jq: unmatched '['")?;
                        let opt = self.eat(&JqTokKind::Question);
                        JqExpr::Index(base, idx_e, opt)
                    };
                }
                JqTokKind::Dot if !next_tok.ws_before => {
                    self.pos += 1;
                    let field_tok = self.next().ok_or_else(|| "jq: trailing '.' in path".to_string())?;
                    if field_tok.ws_before {
                        return Err("jq: unexpected whitespace after '.'".into());
                    }
                    let name = match field_tok.kind {
                        JqTokKind::Ident(n) | JqTokKind::Str(n) => n,
                        _ => return Err("jq: expected field name after '.'".into()),
                    };
                    let opt = self.eat(&JqTokKind::Question);
                    let stage = JqExpr::Field(name, opt);
                    expr = if matches!(expr, JqExpr::Identity) {
                        stage
                    } else {
                        JqExpr::Pipe(Box::new(expr), Box::new(stage))
                    };
                }
                _ => break,
            }
        }
        Ok(expr)
    }
}

/// Pre-execution check used by the compatibility layer.
pub(crate) fn jq_filter_supported(raw: &str) -> Result<(), String> {
    parse_jq_expr(raw).map(|_| ())
}

fn parse_jq_expr(raw: &str) -> Result<JqExpr, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("jq: empty filter".into());
    }
    let toks = tokenize_jq(trimmed)?;
    if toks.is_empty() {
        return Err("jq: empty filter".into());
    }
    let mut parser = JqParser { toks, pos: 0 };
    let expr = parser.parse_expr(0, true, 0)?;
    if parser.pos < parser.toks.len() {
        return Err("jq: unexpected trailing tokens in filter".into());
    }
    Ok(expr)
}

fn jq_truthy(v: &Value) -> bool {
    !matches!(v, Value::Null | Value::Bool(false))
}

fn jq_num_to_i128(n: &Number) -> Option<i128> {
    if let Some(i) = n.as_i64() {
        Some(i as i128)
    } else {
        n.as_u64().map(|u| u as i128)
    }
}

fn jq_i128_to_number(v: i128) -> Value {
    if let Ok(i) = i64::try_from(v) {
        Value::Number(Number::from(i))
    } else if let Ok(u) = u64::try_from(v) {
        Value::Number(Number::from(u))
    } else {
        Number::from_f64(v as f64)
            .map(Value::Number)
            .unwrap_or(Value::Null)
    }
}

fn jq_cmp_int_f64(iv: i128, f: f64) -> std::cmp::Ordering {
    if f.is_nan() {
        return std::cmp::Ordering::Greater;
    }
    if f.is_infinite() {
        return if f.is_sign_positive() {
            std::cmp::Ordering::Less
        } else {
            std::cmp::Ordering::Greater
        };
    }
    // Exact integer range of i128 covered by f64 bounds [-2^63, 2^64)
    if f < -9223372036854775808.0 {
        return std::cmp::Ordering::Greater;
    }
    if f >= 18446744073709551616.0 {
        return std::cmp::Ordering::Less;
    }
    let fl = f.floor() as i128;
    if f.fract() == 0.0 {
        iv.cmp(&fl)
    } else if iv <= fl {
        std::cmp::Ordering::Less
    } else {
        std::cmp::Ordering::Greater
    }
}

fn jq_num_cmp(x: &Number, y: &Number) -> std::cmp::Ordering {
    match (jq_num_to_i128(x), jq_num_to_i128(y)) {
        (Some(ix), Some(iy)) => ix.cmp(&iy),
        (Some(ix), None) => jq_cmp_int_f64(ix, y.as_f64().unwrap_or(0.0)),
        (None, Some(iy)) => jq_cmp_int_f64(iy, x.as_f64().unwrap_or(0.0)).reverse(),
        (None, None) => x
            .as_f64()
            .unwrap_or(0.0)
            .total_cmp(&y.as_f64().unwrap_or(0.0)),
    }
}

fn jq_num_eq(x: &Number, y: &Number) -> bool {
    match (jq_num_to_i128(x), jq_num_to_i128(y)) {
        (Some(ix), Some(iy)) => ix == iy,
        (Some(ix), None) => {
            let f = y.as_f64().unwrap_or(f64::NAN);
            !f.is_nan() && jq_cmp_int_f64(ix, f) == std::cmp::Ordering::Equal
        }
        (None, Some(iy)) => {
            let f = x.as_f64().unwrap_or(f64::NAN);
            !f.is_nan() && jq_cmp_int_f64(iy, f) == std::cmp::Ordering::Equal
        }
        (None, None) => x.as_f64().unwrap_or(f64::NAN) == y.as_f64().unwrap_or(f64::NAN),
    }
}

/// Convert an arithmetic f64 result to JSON the way jq prints it: integral
/// values inside the 64-bit range become integers (`1.5 + 1.5` -> `3`).
fn jq_f64_to_value(f: f64) -> Value {
    if f.is_finite() && f.fract() == 0.0 {
        if (-9223372036854775808.0..9223372036854775808.0).contains(&f) {
            return Value::Number(Number::from(f as i64));
        }
        if (0.0..18446744073709551616.0).contains(&f) {
            return Value::Number(Number::from(f as u64));
        }
    }
    Number::from_f64(f).map(Value::Number).unwrap_or(Value::Null)
}

/// jq type rank: null < false < true < numbers < strings < arrays < objects.
fn jq_kind_rank(v: &Value) -> u8 {
    match v {
        Value::Null => 0,
        Value::Bool(false) => 1,
        Value::Bool(true) => 2,
        Value::Number(_) => 3,
        Value::String(_) => 4,
        Value::Array(_) => 5,
        Value::Object(_) => 6,
    }
}

/// Total ordering used by jq for `sort`, `<`, `min`, `group_by`, ...
fn jq_val_cmp(a: &Value, b: &Value) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    let (ra, rb) = (jq_kind_rank(a), jq_kind_rank(b));
    if ra != rb {
        return ra.cmp(&rb);
    }
    match (a, b) {
        (Value::Number(x), Value::Number(y)) => jq_num_cmp(x, y),
        (Value::String(x), Value::String(y)) => x.cmp(y),
        (Value::Array(x), Value::Array(y)) => {
            for (p, q) in x.iter().zip(y.iter()) {
                let c = jq_val_cmp(p, q);
                if c != Ordering::Equal {
                    return c;
                }
            }
            x.len().cmp(&y.len())
        }
        (Value::Object(x), Value::Object(y)) => {
            // jq compares the sorted key sets first, then values key by key.
            let mut kx: Vec<&String> = x.keys().collect();
            let mut ky: Vec<&String> = y.keys().collect();
            kx.sort();
            ky.sort();
            let c = kx.cmp(&ky);
            if c != Ordering::Equal {
                return c;
            }
            for k in kx {
                let c = jq_val_cmp(&x[k.as_str()], &y[k.as_str()]);
                if c != Ordering::Equal {
                    return c;
                }
            }
            Ordering::Equal
        }
        _ => Ordering::Equal,
    }
}

/// `acc += item` with jq `+` semantics, appending in place for strings,
/// arrays and objects so `add` stays linear.
fn jq_add_assign(acc: &mut Value, item: &Value) -> Result<(), String> {
    match (&mut *acc, item) {
        (_, Value::Null) => {}
        (Value::Null, x) => *acc = x.clone(),
        (Value::String(a), Value::String(b)) => a.push_str(b),
        (Value::Array(a), Value::Array(b)) => a.extend(b.iter().cloned()),
        (Value::Object(a), Value::Object(b)) => {
            for (k, v) in b {
                a.insert(k.clone(), v.clone());
            }
        }
        _ => *acc = jq_eval_binop("+", acc, item)?,
    }
    Ok(())
}

/// Recursively sort object keys (`jq -S`).
fn jq_sort_keys_deep(v: &mut Value) {
    match v {
        Value::Array(a) => a.iter_mut().for_each(jq_sort_keys_deep),
        Value::Object(m) => {
            let mut entries: Vec<(String, Value)> = std::mem::take(m).into_iter().collect();
            entries.sort_by(|a, b| a.0.cmp(&b.0));
            for (k, mut val) in entries {
                jq_sort_keys_deep(&mut val);
                m.insert(k, val);
            }
        }
        _ => {}
    }
}

const JQ_DATE_FMT: &str = "%Y-%m-%dT%H:%M:%SZ";
/// Keep timestamps within +/- ~31 million years so the civil math stays exact.
const JQ_MAX_EPOCH_SECS: f64 = 1e15;

/// Days since 1970-01-01 for a proleptic Gregorian date (H. Hinnant).
fn jq_days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = i64::from((m + 9) % 12);
    let doy = (153 * mp + 2) / 5 + i64::from(d) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

/// Inverse of `jq_days_from_civil`: (year, month 1-12, day 1-31).
fn jq_civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = if z >= 0 { z } else { z - 146096 } / 146097;
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y, m, d)
}

/// `todate`: epoch seconds -> `YYYY-MM-DDTHH:MM:SSZ` (fraction truncated, as jq's gmtime).
fn jq_todate(v: &Value) -> Result<Value, String> {
    let Value::Number(n) = v else {
        return Err("jq: strftime/1 requires parsed datetime inputs".into());
    };
    let secs = match n.as_i64() {
        Some(i) if (i as f64).abs() <= JQ_MAX_EPOCH_SECS => i,
        Some(_) => return Err("jq: todate: timestamp out of range".into()),
        None => {
            let f = n.as_f64().unwrap_or(f64::NAN);
            if !f.is_finite() || f.abs() > JQ_MAX_EPOCH_SECS {
                return Err("jq: todate: timestamp out of range".into());
            }
            f.trunc() as i64
        }
    };
    let (y, mo, d) = jq_civil_from_days(secs.div_euclid(86400));
    let rem = secs.rem_euclid(86400);
    Ok(Value::String(format!(
        "{y:04}-{mo:02}-{d:02}T{:02}:{:02}:{:02}Z",
        rem / 3600,
        rem % 3600 / 60,
        rem % 60
    )))
}

/// `fromdate`: `YYYY-MM-DDTHH:MM:SSZ` -> epoch seconds.
fn jq_fromdate(v: &Value) -> Result<Value, String> {
    let Value::String(s) = v else {
        return Err("jq: strptime/1 requires string inputs and arguments".into());
    };
    let bad = || format!("jq: date \"{s}\" does not match format \"{JQ_DATE_FMT}\"");
    fn field(part: &str, max_digits: usize) -> Option<i64> {
        if part.is_empty() || part.len() > max_digits || !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        part.parse().ok()
    }
    let (date, time) = s.split_once('T').ok_or_else(bad)?;
    let time = time.strip_suffix('Z').ok_or_else(bad)?;
    let dp: Vec<&str> = date.split('-').collect();
    let tp: Vec<&str> = time.split(':').collect();
    if dp.len() != 3 || tp.len() != 3 {
        return Err(bad());
    }
    let (Some(y), Some(mo), Some(d)) = (field(dp[0], 6), field(dp[1], 2), field(dp[2], 2)) else {
        return Err(bad());
    };
    let (Some(h), Some(mi), Some(sec)) = (field(tp[0], 2), field(tp[1], 2), field(tp[2], 2)) else {
        return Err(bad());
    };
    if !(1..=12).contains(&mo) || !(1..=31).contains(&d) || h > 23 || mi > 59 || sec > 60 {
        return Err(bad());
    }
    let days = jq_days_from_civil(y, mo as u32, d as u32);
    Ok(Value::Number(Number::from(days * 86400 + h * 3600 + mi * 60 + sec)))
}

/// Push `container[key]` with jq indexing rules (fractional array indices floor).
fn jq_index_one(container: &Value, key: &Value, opt: bool, out: &mut Vec<Value>) -> Result<(), String> {
    match (container, key) {
        (Value::Array(arr), Value::Number(n)) => {
            let idx = match n.as_i64() {
                Some(i) => i as f64,
                None => n.as_f64().map(f64::floor).unwrap_or(f64::NAN),
            };
            let len = arr.len() as f64;
            let norm = if idx < 0.0 { len + idx } else { idx };
            if norm >= 0.0 && norm < len {
                out.push(arr[norm as usize].clone());
            } else {
                out.push(Value::Null);
            }
        }
        (Value::Object(m), Value::String(s)) => out.push(m.get(s).cloned().unwrap_or(Value::Null)),
        (Value::Null, _) => out.push(Value::Null),
        _ if opt => {}
        _ => {
            return Err(format!(
                "jq: cannot index {} with {}",
                jq_type_name(container),
                jq_type_name(key)
            ));
        }
    }
    Ok(())
}

fn jq_eq(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Null, Value::Null) => true,
        (Value::Bool(x), Value::Bool(y)) => x == y,
        (Value::Number(x), Value::Number(y)) => jq_num_eq(x, y),
        (Value::String(x), Value::String(y)) => x == y,
        (Value::Array(ax), Value::Array(ay)) => {
            ax.len() == ay.len() && ax.iter().zip(ay.iter()).all(|(x, y)| jq_eq(x, y))
        }
        (Value::Object(ox), Value::Object(oy)) => {
            ox.len() == oy.len()
                && ox
                    .iter()
                    .all(|(k, vx)| oy.get(k).is_some_and(|vy| jq_eq(vx, vy)))
        }
        _ => false,
    }
}

fn jq_contains(hay: &Value, needle: &Value) -> bool {
    match (hay, needle) {
        (Value::String(h), Value::String(n)) => h.contains(n.as_str()),
        (Value::Array(ha), Value::Array(na)) => na
            .iter()
            .all(|n_elem| ha.iter().any(|h_elem| jq_contains(h_elem, n_elem))),
        (Value::Object(ho), Value::Object(no)) => no
            .iter()
            .all(|(k, nv)| ho.get(k).is_some_and(|hv| jq_contains(hv, nv))),
        _ => jq_eq(hay, needle),
    }
}

fn jq_eval_binop(op: &str, lv: &Value, rv: &Value) -> Result<Value, String> {
    match op {
        "==" => Ok(Value::Bool(jq_eq(lv, rv))),
        "!=" => Ok(Value::Bool(!jq_eq(lv, rv))),
        "<" => Ok(Value::Bool(jq_val_cmp(lv, rv) == std::cmp::Ordering::Less)),
        "<=" => Ok(Value::Bool(jq_val_cmp(lv, rv) != std::cmp::Ordering::Greater)),
        ">" => Ok(Value::Bool(jq_val_cmp(lv, rv) == std::cmp::Ordering::Greater)),
        ">=" => Ok(Value::Bool(jq_val_cmp(lv, rv) != std::cmp::Ordering::Less)),
        "+" => match (lv, rv) {
            (Value::Number(a), Value::Number(b)) => {
                if let (Some(ia), Some(ib)) = (jq_num_to_i128(a), jq_num_to_i128(b)) {
                    if let Some(s) = ia.checked_add(ib) {
                        return Ok(jq_i128_to_number(s));
                    }
                }
                Ok(jq_f64_to_value(a.as_f64().unwrap_or(0.0) + b.as_f64().unwrap_or(0.0)))
            }
            (Value::String(a), Value::String(b)) => Ok(Value::String(format!("{a}{b}"))),
            (Value::Array(a), Value::Array(b)) => {
                let mut c = a.clone();
                c.extend(b.clone());
                Ok(Value::Array(c))
            }
            (Value::Object(a), Value::Object(b)) => {
                let mut c = a.clone();
                for (k, v) in b {
                    c.insert(k.clone(), v.clone());
                }
                Ok(Value::Object(c))
            }
            (Value::Null, x) | (x, Value::Null) => Ok(x.clone()),
            _ => Err(format!(
                "jq: {} and {} cannot be added",
                jq_type_name(lv),
                jq_type_name(rv)
            )),
        },
        "-" => match (lv, rv) {
            (Value::Number(a), Value::Number(b)) => {
                if let (Some(ia), Some(ib)) = (jq_num_to_i128(a), jq_num_to_i128(b)) {
                    if let Some(s) = ia.checked_sub(ib) {
                        return Ok(jq_i128_to_number(s));
                    }
                }
                Ok(jq_f64_to_value(a.as_f64().unwrap_or(0.0) - b.as_f64().unwrap_or(0.0)))
            }
            (Value::Array(a), Value::Array(b)) => Ok(Value::Array(
                a.iter()
                    .filter(|x| !b.iter().any(|y| jq_eq(x, y)))
                    .cloned()
                    .collect(),
            )),
            _ => Err(format!(
                "jq: {} and {} cannot be subtracted",
                jq_type_name(lv),
                jq_type_name(rv)
            )),
        },
        "*" => match (lv, rv) {
            (Value::Number(a), Value::Number(b)) => {
                if let (Some(ia), Some(ib)) = (jq_num_to_i128(a), jq_num_to_i128(b)) {
                    if let Some(s) = ia.checked_mul(ib) {
                        return Ok(jq_i128_to_number(s));
                    }
                }
                Ok(jq_f64_to_value(a.as_f64().unwrap_or(0.0) * b.as_f64().unwrap_or(0.0)))
            }
            (Value::String(s), Value::Number(n)) | (Value::Number(n), Value::String(s)) => {
                let count = n.as_i64().unwrap_or(0);
                if count <= 0 {
                    Ok(Value::Null)
                } else {
                    let reps = (count as usize).min(1_000_000);
                    Ok(Value::String(s.repeat(reps)))
                }
            }
            _ => Err(format!(
                "jq: {} and {} cannot be multiplied",
                jq_type_name(lv),
                jq_type_name(rv)
            )),
        },
        "/" => match (lv, rv) {
            (Value::Number(a), Value::Number(b)) => {
                let d = b.as_f64().unwrap_or(0.0);
                if d == 0.0 {
                    return Err("jq: division by zero".into());
                }
                if let (Some(ia), Some(ib)) = (jq_num_to_i128(a), jq_num_to_i128(b)) {
                    if ib != 0 && ia % ib == 0 {
                        if let Some(q) = ia.checked_div(ib) {
                            return Ok(jq_i128_to_number(q));
                        }
                    }
                }
                Ok(jq_f64_to_value(a.as_f64().unwrap_or(0.0) / d))
            }
            _ => Err(format!(
                "jq: {} and {} cannot be divided",
                jq_type_name(lv),
                jq_type_name(rv)
            )),
        },
        "%" => match (lv, rv) {
            (Value::Number(a), Value::Number(b)) => {
                let ia = a
                    .as_i64()
                    .or_else(|| a.as_f64().map(|f| f as i64))
                    .unwrap_or(0);
                let ib = b
                    .as_i64()
                    .or_else(|| b.as_f64().map(|f| f as i64))
                    .unwrap_or(0);
                if ib == 0 {
                    return Err("jq: modulo by zero".into());
                }
                Ok(Value::Number(Number::from(ia.wrapping_rem(ib))))
            }
            _ => Err(format!(
                "jq: {} and {} cannot be modulo'd",
                jq_type_name(lv),
                jq_type_name(rv)
            )),
        },
        _ => Err(format!("jq: unsupported operator '{op}'")),
    }
}

fn eval_jq(expr: &JqExpr, input: &Value, abort: &AtomicBool) -> Result<Vec<Value>, String> {
    eval_jq_depth(expr, input, 0, abort)
}

fn eval_jq_depth(
    expr: &JqExpr,
    input: &Value,
    depth: usize,
    abort: &AtomicBool,
) -> Result<Vec<Value>, String> {
    if abort.load(Ordering::Relaxed) {
        return Err("jq: aborted".into());
    }
    if depth > MAX_JQ_DEPTH {
        return Err("jq: evaluation exceeded maximum recursion depth".into());
    }
    match expr {
        JqExpr::Identity => Ok(vec![input.clone()]),
        JqExpr::Empty => Ok(Vec::new()),
        JqExpr::Literal(v) => Ok(vec![v.clone()]),
        JqExpr::Neg(sub) => {
            let vals = eval_jq_depth(sub, input, depth + 1, abort)?;
            let mut out = Vec::with_capacity(vals.len());
            for v in vals {
                match v {
                    Value::Number(n) => {
                        if n.as_u64() == Some((i64::MAX as u64) + 1) {
                            out.push(Value::Number(Number::from(i64::MIN)));
                        } else if let Some(iv) = n.as_i64().and_then(|x| x.checked_neg()) {
                            out.push(Value::Number(Number::from(iv)));
                        } else {
                            out.push(jq_f64_to_value(-n.as_f64().unwrap_or(f64::NAN)));
                        }
                    }
                    other => {
                        return Err(format!("jq: {} cannot be negated", jq_type_name(&other)));
                    }
                }
            }
            Ok(out)
        }
        JqExpr::Pipe(l, r) => {
            let mid = eval_jq_depth(l, input, depth + 1, abort)?;
            let mut out = Vec::new();
            for m in mid {
                if abort.load(Ordering::Relaxed) {
                    return Err("jq: aborted".into());
                }
                out.append(&mut eval_jq_depth(r, &m, depth + 1, abort)?);
            }
            Ok(out)
        }
        JqExpr::Comma(l, r) => {
            let mut out = eval_jq_depth(l, input, depth + 1, abort)?;
            out.append(&mut eval_jq_depth(r, input, depth + 1, abort)?);
            Ok(out)
        }
        JqExpr::Field(name, opt) => match input {
            Value::Object(m) => Ok(vec![m.get(name).cloned().unwrap_or(Value::Null)]),
            Value::Null => Ok(vec![Value::Null]),
            _ if *opt => Ok(Vec::new()),
            _ => Err(format!(
                "jq: cannot index {} with string \"{name}\"",
                jq_type_name(input)
            )),
        },
        JqExpr::Index(base, idx_expr, opt) => {
            // jq evaluates the subscript first (outer loop), against the
            // term's input, then the base term (inner loop).
            let idxs = eval_jq_depth(idx_expr, input, depth + 1, abort)?;
            let base_vals;
            let bases: &[Value] = if matches!(**base, JqExpr::Identity) {
                std::slice::from_ref(input)
            } else {
                base_vals = eval_jq_depth(base, input, depth + 1, abort)?;
                &base_vals
            };
            let mut out = Vec::with_capacity(idxs.len() * bases.len());
            for k in &idxs {
                for b in bases {
                    jq_index_one(b, k, *opt, &mut out)?;
                }
            }
            Ok(out)
        }
        JqExpr::Slice(base, s_expr, e_expr, opt) => {
            let s = match s_expr {
                Some(se) => {
                    let vals = eval_jq_depth(se, input, depth + 1, abort)?;
                    let Some(v) = vals.into_iter().next() else {
                        return Ok(Vec::new());
                    };
                    match v {
                        Value::Null => None,
                        Value::Number(n) => Some(n.as_f64().unwrap_or(0.0)),
                        _ if *opt => return Ok(Vec::new()),
                        _ => return Err("jq: slice bounds must be numbers".into()),
                    }
                }
                None => None,
            };
            let e = match e_expr {
                Some(ee) => {
                    let vals = eval_jq_depth(ee, input, depth + 1, abort)?;
                    let Some(v) = vals.into_iter().next() else {
                        return Ok(Vec::new());
                    };
                    match v {
                        Value::Null => None,
                        Value::Number(n) => Some(n.as_f64().unwrap_or(0.0)),
                        _ if *opt => return Ok(Vec::new()),
                        _ => return Err("jq: slice bounds must be numbers".into()),
                    }
                }
                None => None,
            };
            // Resolve bounds like jq: negative counts from the end, the start
            // floors and the end ceils, both clamped to [0, len].
            let bounds = |len: usize| -> (usize, usize) {
                let lf = len as f64;
                let clamp = |x: f64| {
                    let x = if x < 0.0 { lf + x } else { x };
                    x.clamp(0.0, lf)
                };
                let a = s.map(|x| clamp(x).floor()).unwrap_or(0.0) as usize;
                let b = e.map(|x| clamp(x).ceil()).unwrap_or(lf) as usize;
                (a, b)
            };
            let base_vals;
            let bases: &[Value] = if matches!(**base, JqExpr::Identity) {
                std::slice::from_ref(input)
            } else {
                base_vals = eval_jq_depth(base, input, depth + 1, abort)?;
                &base_vals
            };
            let mut out = Vec::with_capacity(bases.len());
            for b_val in bases {
                match b_val {
                    Value::Array(arr) => {
                        let (a, b) = bounds(arr.len());
                        out.push(Value::Array(if a < b { arr[a..b].to_vec() } else { Vec::new() }));
                    }
                    Value::String(st) => {
                        let chars: Vec<char> = st.chars().collect();
                        let (a, b) = bounds(chars.len());
                        let sub: String = if a < b { chars[a..b].iter().collect() } else { String::new() };
                        out.push(Value::String(sub));
                    }
                    Value::Null => out.push(Value::Null),
                    _ if *opt => {}
                    _ => return Err(format!("jq: cannot slice {}", jq_type_name(b_val))),
                }
            }
            Ok(out)
        }
        JqExpr::Iter(opt) => match input {
            Value::Array(arr) => Ok(arr.clone()),
            Value::Object(m) => Ok(m.values().cloned().collect()),
            _ if *opt => Ok(Vec::new()),
            _ => Err(format!("jq: cannot iterate over {}", jq_type_name(input))),
        },
        JqExpr::ArrayCtor(inner) => {
            let Some(sub) = inner else {
                return Ok(vec![Value::Array(Vec::new())]);
            };
            Ok(vec![Value::Array(eval_jq_depth(sub, input, depth + 1, abort)?)])
        }
        JqExpr::ObjCtor(fields) => {
            let mut objs: Vec<Map<String, Value>> = vec![Map::new()];
            for (k, v_expr) in fields {
                let key_strs: Vec<String> = match k {
                    JqKey::Static(s) => vec![s.clone()],
                    JqKey::Dynamic(ke) => {
                        let kvals = eval_jq_depth(ke, input, depth + 1, abort)?;
                        let mut ks = Vec::with_capacity(kvals.len());
                        for kv in kvals {
                            match kv {
                                Value::String(s) => ks.push(s),
                                other => {
                                    return Err(format!(
                                        "jq: cannot use {} as object key",
                                        jq_type_name(&other)
                                    ));
                                }
                            }
                        }
                        ks
                    }
                };
                let vals = eval_jq_depth(v_expr, input, depth + 1, abort)?;
                let mut next_objs = Vec::with_capacity(objs.len() * key_strs.len() * vals.len());
                for base in &objs {
                    for ks in &key_strs {
                        for val in &vals {
                            let mut cloned = base.clone();
                            cloned.insert(ks.clone(), val.clone());
                            next_objs.push(cloned);
                        }
                    }
                }
                objs = next_objs;
            }
            Ok(objs.into_iter().map(Value::Object).collect())
        }
        JqExpr::BinOp(op, l, r) => {
            if op == "//" {
                let l_vals = eval_jq_depth(l, input, depth + 1, abort)?;
                let truthy: Vec<Value> = l_vals.into_iter().filter(jq_truthy).collect();
                if !truthy.is_empty() {
                    return Ok(truthy);
                }
                return eval_jq_depth(r, input, depth + 1, abort);
            }
            if op == "and" {
                let l_vals = eval_jq_depth(l, input, depth + 1, abort)?;
                let mut out = Vec::new();
                for lv in l_vals {
                    if !jq_truthy(&lv) {
                        out.push(Value::Bool(false));
                    } else {
                        for rv in eval_jq_depth(r, input, depth + 1, abort)? {
                            out.push(Value::Bool(jq_truthy(&rv)));
                        }
                    }
                }
                return Ok(out);
            }
            if op == "or" {
                let l_vals = eval_jq_depth(l, input, depth + 1, abort)?;
                let mut out = Vec::new();
                for lv in l_vals {
                    if jq_truthy(&lv) {
                        out.push(Value::Bool(true));
                    } else {
                        for rv in eval_jq_depth(r, input, depth + 1, abort)? {
                            out.push(Value::Bool(jq_truthy(&rv)));
                        }
                    }
                }
                return Ok(out);
            }
            let l_vals = eval_jq_depth(l, input, depth + 1, abort)?;
            let r_vals = eval_jq_depth(r, input, depth + 1, abort)?;
            let mut out = Vec::with_capacity(l_vals.len() * r_vals.len());
            for lv in &l_vals {
                for rv in &r_vals {
                    out.push(jq_eval_binop(op, lv, rv)?);
                }
            }
            Ok(out)
        }
        JqExpr::Builtin(name, arg) => match name.as_str() {
            "length" => {
                let n = match input {
                    Value::String(s) => s.chars().count(),
                    Value::Array(a) => a.len(),
                    Value::Object(m) => m.len(),
                    Value::Null => 0,
                    Value::Number(n) => {
                        return Ok(vec![Value::Number(n.clone())]);
                    }
                    _ => return Err(format!("jq: {} has no length", jq_type_name(input))),
                };
                Ok(vec![Value::Number(Number::from(n))])
            }
            "keys" => match input {
                Value::Object(m) => {
                    let mut ks: Vec<String> = m.keys().cloned().collect();
                    ks.sort();
                    Ok(vec![Value::Array(ks.into_iter().map(Value::String).collect())])
                }
                Value::Array(a) => Ok(vec![Value::Array(
                    (0..a.len()).map(|i| Value::Number(Number::from(i))).collect(),
                )]),
                _ => Err("jq: keys requires array or object".into()),
            },
            "keys_unsorted" => match input {
                Value::Object(m) => {
                    Ok(vec![Value::Array(m.keys().cloned().map(Value::String).collect())])
                }
                Value::Array(a) => Ok(vec![Value::Array(
                    (0..a.len()).map(|i| Value::Number(Number::from(i))).collect(),
                )]),
                _ => Err("jq: keys_unsorted requires array or object".into()),
            },
            "values" => Ok(if input.is_null() { Vec::new() } else { vec![input.clone()] }),
            "type" => Ok(vec![Value::String(jq_type_name(input).into())]),
            "not" => Ok(vec![Value::Bool(!jq_truthy(input))]),
            "tostring" => Ok(vec![Value::String(match input {
                Value::String(s) => s.clone(),
                _ => serde_json::to_string(input).unwrap_or_default(),
            })]),
            "tonumber" => match input {
                Value::Number(_) => Ok(vec![input.clone()]),
                Value::String(s) => {
                    let t = s.trim();
                    if let Ok(iv) = t.parse::<i64>() {
                        Ok(vec![Value::Number(Number::from(iv))])
                    } else if let Ok(uv) = t.parse::<u64>() {
                        Ok(vec![Value::Number(Number::from(uv))])
                    } else if let Some(num) = t.parse::<f64>().ok().and_then(Number::from_f64) {
                        Ok(vec![Value::Number(num)])
                    } else {
                        Err(format!("jq: cannot convert '{s}' to number"))
                    }
                }
                _ => Err("jq: tonumber failed".into()),
            },
            "reverse" => match input {
                Value::Array(a) => {
                    let mut r = a.clone();
                    r.reverse();
                    Ok(vec![Value::Array(r)])
                }
                _ => Ok(vec![input.clone()]),
            },
            "sort" => match input {
                Value::Array(a) => {
                    let mut r = a.clone();
                    r.sort_by(jq_val_cmp);
                    Ok(vec![Value::Array(r)])
                }
                _ => Ok(vec![input.clone()]),
            },
            "unique" => match input {
                Value::Array(a) => {
                    let mut r = a.clone();
                    r.sort_by(jq_val_cmp);
                    r.dedup_by(|x, y| jq_val_cmp(x, y) == std::cmp::Ordering::Equal);
                    Ok(vec![Value::Array(r)])
                }
                _ => Ok(vec![input.clone()]),
            },
            "flatten" => match input {
                Value::Array(a) => {
                    let mut out = Vec::new();
                    for item in a {
                        if let Value::Array(sub) = item {
                            out.extend(sub.clone());
                        } else {
                            out.push(item.clone());
                        }
                    }
                    Ok(vec![Value::Array(out)])
                }
                _ => Ok(vec![input.clone()]),
            },
            "add" => {
                // jq: `reduce .[] as $x (null; . + $x)` -- arrays and object values.
                let items: Box<dyn Iterator<Item = &Value>> = match input {
                    Value::Array(a) => Box::new(a.iter()),
                    Value::Object(m) => Box::new(m.values()),
                    _ => return Err(format!("jq: cannot iterate over {}", jq_type_name(input))),
                };
                let mut acc = Value::Null;
                for item in items {
                    jq_add_assign(&mut acc, item)?;
                }
                Ok(vec![acc])
            }
            "floor" | "ceil" | "round" | "sqrt" => {
                let Value::Number(n) = input else {
                    return Err(format!(
                        "jq: {} ({}) number required",
                        jq_type_name(input),
                        serde_json::to_string(input).unwrap_or_default()
                    ));
                };
                if name != "sqrt" && jq_num_to_i128(n).is_some() {
                    return Ok(vec![input.clone()]);
                }
                let f = n.as_f64().unwrap_or(f64::NAN);
                let r = match name.as_str() {
                    "floor" => f.floor(),
                    "ceil" => f.ceil(),
                    "round" => f.round(),
                    _ => f.sqrt(),
                };
                Ok(vec![jq_f64_to_value(r)])
            }
            "ascii_downcase" | "ascii_upcase" => match input {
                Value::String(s) => Ok(vec![Value::String(if name == "ascii_downcase" {
                    s.to_ascii_lowercase()
                } else {
                    s.to_ascii_uppercase()
                })]),
                _ => Err(format!("jq: {name} input must be a string")),
            },
            "todate" => Ok(vec![jq_todate(input)?]),
            "fromdate" => Ok(vec![jq_fromdate(input)?]),
            "min" => match input {
                Value::Array(a) => Ok(vec![a
                    .iter()
                    .min_by(|x, y| jq_val_cmp(x, y))
                    .cloned()
                    .unwrap_or(Value::Null)]),
                _ => Ok(vec![Value::Null]),
            },
            "max" => match input {
                Value::Array(a) => Ok(vec![a
                    .iter()
                    .max_by(|x, y| jq_val_cmp(x, y))
                    .cloned()
                    .unwrap_or(Value::Null)]),
                _ => Ok(vec![Value::Null]),
            },
            "to_entries" => match input {
                Value::Object(m) => {
                    let items = m
                        .iter()
                        .map(|(k, v)| {
                            let mut obj = Map::new();
                            obj.insert("key".into(), Value::String(k.clone()));
                            obj.insert("value".into(), v.clone());
                            Value::Object(obj)
                        })
                        .collect();
                    Ok(vec![Value::Array(items)])
                }
                _ => Err("jq: to_entries requires object".into()),
            },
            "from_entries" => match input {
                Value::Array(a) => {
                    let mut m = Map::new();
                    for item in a {
                        if let Value::Object(obj) = item {
                            let k = obj
                                .get("key")
                                .or_else(|| obj.get("name"))
                                .and_then(|v| v.as_str())
                                .unwrap_or("");
                            let v = obj.get("value").cloned().unwrap_or(Value::Null);
                            m.insert(k.to_string(), v);
                        }
                    }
                    Ok(vec![Value::Object(m)])
                }
                _ => Err("jq: from_entries requires array".into()),
            },
            "select" => {
                let Some(cond) = arg else {
                    return Ok(vec![input.clone()]);
                };
                let conds = eval_jq_depth(cond, input, depth + 1, abort)?;
                let mut out = Vec::new();
                for v in conds {
                    if jq_truthy(&v) {
                        out.push(input.clone());
                    }
                }
                Ok(out)
            }
            "map" => {
                let Some(sub) = arg else {
                    return Ok(vec![input.clone()]);
                };
                let Value::Array(arr) = input else {
                    return Err("jq: map requires array".into());
                };
                let mut out = Vec::new();
                for item in arr {
                    if abort.load(Ordering::Relaxed) {
                        return Err("jq: aborted".into());
                    }
                    out.append(&mut eval_jq_depth(sub, item, depth + 1, abort)?);
                }
                Ok(vec![Value::Array(out)])
            }
            "sort_by" => {
                let Some(sub) = arg else {
                    return Ok(vec![input.clone()]);
                };
                let Value::Array(arr) = input else {
                    return Err("jq: sort_by requires array".into());
                };
                let keyed = jq_keyed_sorted(sub, arr, depth, abort)?;
                Ok(vec![Value::Array(keyed.into_iter().map(|p| p.1).collect())])
            }
            "group_by" => {
                let Some(sub) = arg else {
                    return Ok(vec![input.clone()]);
                };
                let Value::Array(arr) = input else {
                    return Err("jq: group_by requires array".into());
                };
                let keyed = jq_keyed_sorted(sub, arr, depth, abort)?;
                let mut groups: Vec<Value> = Vec::new();
                let mut last_key: Option<Value> = None;
                for (k, item) in keyed {
                    let same = last_key
                        .as_ref()
                        .is_some_and(|lk| jq_val_cmp(lk, &k) == std::cmp::Ordering::Equal);
                    match groups.last_mut() {
                        Some(Value::Array(g)) if same => g.push(item),
                        _ => {
                            groups.push(Value::Array(vec![item]));
                            last_key = Some(k);
                        }
                    }
                }
                Ok(vec![Value::Array(groups)])
            }
            "has" => {
                let Some(sub) = arg else {
                    return Ok(vec![Value::Bool(false)]);
                };
                let ks = eval_jq_depth(sub, input, depth + 1, abort)?;
                let mut out = Vec::with_capacity(ks.len());
                for k in ks {
                    let res = match (input, &k) {
                        (Value::Object(m), Value::String(s)) => m.contains_key(s),
                        (Value::Array(a), Value::Number(n)) => n
                            .as_u64()
                            .and_then(|u| usize::try_from(u).ok())
                            .is_some_and(|idx| idx < a.len()),
                        _ => false,
                    };
                    out.push(Value::Bool(res));
                }
                Ok(out)
            }
            "contains" | "startswith" | "endswith" | "test" => {
                let Some(sub) = arg else {
                    return Ok(vec![Value::Bool(false)]);
                };
                let needles = eval_jq_depth(sub, input, depth + 1, abort)?;
                let mut out = Vec::with_capacity(needles.len());
                for needle in needles {
                    if name == "contains" {
                        out.push(Value::Bool(jq_contains(input, &needle)));
                        continue;
                    }
                    let hay = input.as_str().unwrap_or("");
                    let nd = needle.as_str().unwrap_or("");
                    let ok = match name.as_str() {
                        "startswith" => hay.starts_with(nd),
                        "endswith" => hay.ends_with(nd),
                        "test" => RegexMatcherBuilder::new()
                            .build(nd)
                            .ok()
                            .and_then(|rm| rm.is_match(hay.as_bytes()).ok())
                            .unwrap_or(false),
                        _ => false,
                    };
                    out.push(Value::Bool(ok));
                }
                Ok(out)
            }
            _ => Err(format!("jq: unsupported function '{name}'")),
        },
    }
}

/// Pair each element with its jq sort key `[f]` (all outputs of `f`, so
/// `sort_by(.a, .b)` sorts by both) and stable-sort by that key.
fn jq_keyed_sorted(
    f: &JqExpr,
    arr: &[Value],
    depth: usize,
    abort: &AtomicBool,
) -> Result<Vec<(Value, Value)>, String> {
    let mut keyed: Vec<(Value, Value)> = Vec::with_capacity(arr.len());
    for item in arr {
        if abort.load(Ordering::Relaxed) {
            return Err("jq: aborted".into());
        }
        let k = Value::Array(eval_jq_depth(f, item, depth + 1, abort)?);
        keyed.push((k, item.clone()));
    }
    keyed.sort_by(|a, b| jq_val_cmp(&a.0, &b.0));
    Ok(keyed)
}

fn jq_type_name(v: &Value) -> &'static str {
    match v {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

// ============================================================================
// Built-in: `outline` (multi-language structural code skeleton)
// ============================================================================

pub struct OutlineCommand {
    pub(crate) ctx: ExecCtx,
}

impl ShellCommand for OutlineCommand {
    fn execute(&self, context: ShellCommandContext) -> LocalBoxFuture<'static, ExecuteResult> {
        self.ctx.stats.used_builtin.store(true, Ordering::Relaxed);
        let ctx = self.ctx.clone();
        async move {
            let args = arg_strings(&context.args);
            let cwd = context.state.cwd().clone();
            let mut stdout = context.stdout;
            let mut stderr = context.stderr;
            let code = tokio::task::spawn_blocking(move || {
                let (c, out, err) = run_outline_sync(&args, &cwd, &ctx);
                if !out.is_empty() {
                    let _ = stdout.write_all(out.as_bytes());
                }
                if !err.is_empty() {
                    let _ = stderr.write_all(err.as_bytes());
                }
                c
            })
            .await
            .unwrap_or(1);
            ExecuteResult::from_exit_code(code)
        }
        .boxed_local()
    }
}

fn strip_rust_visibility(s: &str) -> &str {
    if let Some(after) = s.strip_prefix("pub(") {
        if let Some(close) = after.find(')') {
            return after[close + 1..].trim_start();
        }
    }
    if let Some(after) = s.strip_prefix("pub") {
        if after.starts_with(char::is_whitespace) {
            return after.trim_start();
        }
    }
    s
}

pub(crate) fn is_outline_line(ext: &str, line: &str) -> bool {
    let trimmed = line.trim_start();
    if trimmed.is_empty() || trimmed.starts_with("//") || trimmed.starts_with('#') || trimmed.starts_with("--") {
        return false;
    }
    let indent = line.len() - trimmed.len();
    match ext {
        "rs" => {
            if indent > 4 {
                return false;
            }
            let after_vis = strip_rust_visibility(trimmed);
            !after_vis.starts_with("use ")
                && (after_vis.starts_with("fn ")
                    || after_vis.starts_with("async fn ")
                    || after_vis.starts_with("unsafe fn ")
                    || after_vis.starts_with("const fn ")
                    || after_vis.starts_with("async unsafe fn ")
                    || after_vis.starts_with("const unsafe fn ")
                    || after_vis.starts_with("extern ")
                    || after_vis.starts_with("struct ")
                    || after_vis.starts_with("enum ")
                    || after_vis.starts_with("trait ")
                    || after_vis.starts_with("unsafe trait ")
                    || after_vis.starts_with("impl ")
                    || after_vis.starts_with("impl<")
                    || after_vis.starts_with("unsafe impl ")
                    || after_vis.starts_with("unsafe impl<")
                    || after_vis.starts_with("mod ")
                    || after_vis.starts_with("const ")
                    || after_vis.starts_with("static ")
                    || after_vis.starts_with("type ")
                    || after_vis.starts_with("macro_rules! "))
        }
        "py" | "pyi" => {
            indent <= 4
                && (trimmed.starts_with("def ")
                    || trimmed.starts_with("async def ")
                    || trimmed.starts_with("class "))
        }
        "ts" | "tsx" | "js" | "jsx" | "mjs" | "cjs" => {
            indent <= 4
                && (trimmed.starts_with("export ")
                    || trimmed.starts_with("function ")
                    || trimmed.starts_with("async function ")
                    || trimmed.starts_with("class ")
                    || trimmed.starts_with("interface ")
                    || trimmed.starts_with("type ")
                    || trimmed.starts_with("enum ")
                    || trimmed.starts_with("const ") && trimmed.contains("=>"))
        }
        "luau" | "lua" => {
            indent <= 4
                && (trimmed.starts_with("local function ")
                    || trimmed.starts_with("function ")
                    || trimmed.starts_with("export type ")
                    || trimmed.starts_with("type "))
        }
        "go" => {
            indent == 0 && (trimmed.starts_with("func ") || trimmed.starts_with("type "))
        }
        "c" | "cpp" | "cc" | "h" | "hpp" => {
            indent == 0
                && (trimmed.starts_with("class ")
                    || trimmed.starts_with("struct ")
                    || trimmed.starts_with("enum ")
                    || trimmed.starts_with("namespace ")
                    || (!trimmed.starts_with('#') && trimmed.contains('(') && (trimmed.ends_with('{') || trimmed.ends_with(')'))))
        }
        _ => {
            indent == 0
                && (trimmed.starts_with("fn ")
                    || trimmed.starts_with("def ")
                    || trimmed.starts_with("class ")
                    || trimmed.starts_with("function ")
                    || trimmed.starts_with("struct "))
        }
    }
}

pub(crate) fn looks_like_code_symbol(line: &str) -> bool {
    is_outline_line("rs", line)
        || is_outline_line("py", line)
        || is_outline_line("ts", line)
        || is_outline_line("go", line)
        || is_outline_line("luau", line)
}

const OUTLINE_SPECS: &[FlagSpec] = &[
    FlagSpec::usize_range("max_lines", Some('n'), Some("max-lines"), 0, usize::MAX),
    FlagSpec::flag("help", Some('h'), Some("help")),
];

pub(crate) fn run_outline_sync(
    args: &[String],
    cwd: &Path,
    ctx: &ExecCtx,
) -> (i32, String, String) {
    let parsed = match PosixArgParser::parse("outline", OUTLINE_SPECS, args, ParseOptions::default()) {
        Ok(p) => p,
        Err(e) => return (1, String::new(), format!("{e}\n")),
    };
    if parsed.has("help") {
        return (
            0,
            PosixArgParser::format_usage(
                "outline",
                "[OPTIONS] [PATH...]",
                "Print structural code outlines for source files or directories.",
                OUTLINE_SPECS,
            ),
            String::new(),
        );
    }
    let max_lines: usize = parsed.last_usize("max_lines").unwrap_or(200);
    let mut targets = parsed.into_positionals();
    if targets.is_empty() {
        targets.push(".".to_string());
    }

    let mut files = Vec::new();
    let mut skipped_ignored = 0usize;
    for t in &targets {
        if ctx.stats.abort_flag.load(Ordering::Relaxed) {
            return (124, String::new(), String::new());
        }
        let full = match ctx.resolve_path(cwd, t, PathAccess::Read) {
            Ok(p) => p,
            Err(msg) => return (1, String::new(), format!("{msg}\n")),
        };
        if full.is_file() {
            files.push((full, false));
        } else if full.is_dir() {
            let walk_root = canonicalize_clean(&full).unwrap_or_else(|_| full.clone());
            let roots = [walk_root];
            let walk_cfg = WalkConfig {
                roots: &roots,
                cwd,
                standard_filters: true,
                hidden: false,
                no_ignore: false,
                max_depth: None,
                globs: &[],
                types: &[],
            };
            let outcome = match WorkspaceWalk::collect_files(&walk_cfg, ctx, true, false) {
                Ok(o) => o,
                Err(msg) => return (1, String::new(), format!("outline: {msg}\n")),
            };
            if outcome.aborted {
                return (124, String::new(), String::new());
            }
            skipped_ignored += outcome.skipped_ignored;
            for f in outcome.files {
                files.push((f.abs_path, f.watched));
            }
        } else {
            return (1, String::new(), format!("outline: {t}: not found\n"));
        }
    }
    if skipped_ignored > 0 {
        if let Ok(mut h) = ctx.stats.hint.lock() {
            *h = Some(format!("{skipped_ignored} hidden/ignored skipped"));
        }
    }
    files.sort();

    let mut out = String::new();
    let mut emitted = 0usize;
    let mut truncated = false;
    let cache = workspace_cache::global();
    'files: for (file, watched) in files {
        if ctx.stats.abort_flag.load(Ordering::Relaxed) {
            return (124, out, String::new());
        }
        if max_lines > 0 && emitted >= max_lines {
            truncated = true;
            break;
        }
        let bytes = if let Some(b) = watched.then(|| cache.get_cached_bytes(&file)).flatten() {
            if b.len() as u64 > MAX_OUTLINE_FILE_BYTES {
                continue;
            }
            b
        } else {
            if std::fs::metadata(&file).is_ok_and(|m| m.len() > MAX_OUTLINE_FILE_BYTES) {
                continue;
            }
            let Ok(b) = (if watched {
                cache.read_file_for_watched_walk(&file)
            } else {
                cache.read_file_verified(&file)
            }) else {
                continue;
            };
            b
        };
        let ext = file
            .extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_ascii_lowercase())
            .unwrap_or_default();
        if memchr::memchr(0, &bytes[..bytes.len().min(8192)]).is_some() {
            continue;
        }
        let text_cow = String::from_utf8_lossy(&bytes);
        let text = text_cow.strip_prefix('\u{feff}').unwrap_or(&text_cow);
        let disp = format_path_display(cwd, &file);
        for (idx, line) in text.lines().enumerate() {
            if ctx.stats.abort_flag.load(Ordering::Relaxed) {
                return (124, out, String::new());
            }
            if is_outline_line(&ext, line) {
                let sig = line.trim_end().trim_end_matches('{').trim_end();
                let _ = writeln!(out, "{disp}:{}: {sig}", idx + 1);
                emitted += 1;
                if max_lines > 0 && emitted >= max_lines {
                    truncated = true;
                    break 'files;
                }
            }
        }
    }
    if truncated {
        let _ = writeln!(out, "... [truncated at {max_lines} outline lines — pass --max-lines 0 for all]");
    }
    (0, out, String::new())
}

// ============================================================================
// Built-in: `slice` (multi-file ranged line viewer in 1 call)
// ============================================================================

pub struct SliceCommand {
    pub(crate) ctx: ExecCtx,
}

impl ShellCommand for SliceCommand {
    fn execute(&self, context: ShellCommandContext) -> LocalBoxFuture<'static, ExecuteResult> {
        self.ctx.stats.used_builtin.store(true, Ordering::Relaxed);
        let ctx = self.ctx.clone();
        async move {
            let args = arg_strings(&context.args);
            let cwd = context.state.cwd().clone();
            let mut stdout = context.stdout;
            let mut stderr = context.stderr;
            let code = tokio::task::spawn_blocking(move || {
                let (c, out, err) = run_slice_sync(&args, &cwd, &ctx);
                if !out.is_empty() {
                    let _ = stdout.write_all(out.as_bytes());
                }
                if !err.is_empty() {
                    let _ = stderr.write_all(err.as_bytes());
                }
                c
            })
            .await
            .unwrap_or(1);
            ExecuteResult::from_exit_code(code)
        }
        .boxed_local()
    }
}

fn parse_slice_spec(spec: &str, default_ctx: usize) -> Option<(&str, usize, usize)> {
    // Handles Windows paths like `C:/foo/bar.rs:10-20` by scanning from the right!
    let colon = spec.rfind(':')?;
    let path_part = &spec[..colon];
    let range_part = &spec[colon + 1..];
    if range_part.is_empty() || path_part.is_empty() {
        return None;
    }
    if let Some((a, b)) = range_part.split_once('-') {
        let s = a.trim().parse::<usize>().ok()?.max(1);
        let e = if b.trim().is_empty() {
            s.saturating_add(50)
        } else {
            b.trim().parse::<usize>().ok()?.max(s)
        };
        Some((path_part, s, e))
    } else {
        let center = range_part.trim().parse::<usize>().ok()?.max(1);
        Some((
            path_part,
            center.saturating_sub(default_ctx).max(1),
            center.saturating_add(default_ctx),
        ))
    }
}

const SLICE_SPECS: &[FlagSpec] = &[
    FlagSpec::usize_range("context", Some('C'), Some("context"), 0, usize::MAX),
    FlagSpec::flag("no_line_number", Some('N'), Some("no-line-number")),
    FlagSpec::flag("help", Some('h'), Some("help")),
];

pub(crate) fn run_slice_sync(
    args: &[String],
    cwd: &Path,
    ctx: &ExecCtx,
) -> (i32, String, String) {
    let parsed = match PosixArgParser::parse("slice", SLICE_SPECS, args, ParseOptions::default()) {
        Ok(p) => p,
        Err(e) => return (1, String::new(), format!("{e}\n")),
    };
    if parsed.has("help") {
        return (
            0,
            PosixArgParser::format_usage(
                "slice",
                "[OPTIONS] <file:start-end | file:line> [...]",
                "View line ranges from one or more files.",
                SLICE_SPECS,
            ),
            String::new(),
        );
    }
    let context = parsed.last_usize("context").unwrap_or(10);
    let show_nums = !parsed.has("no_line_number");
    let specs = parsed.into_positionals();

    if specs.is_empty() {
        return (
            1,
            String::new(),
            "slice: usage: slice <file:start-end | file:line> [...]\n".to_string(),
        );
    }

    let mut out = String::new();
    let mut err = String::new();
    let mut code = 0;
    for (idx, raw) in specs.iter().enumerate() {
        let Some((file_str, start_l, end_l)) = parse_slice_spec(raw, context) else {
            err.push_str(&format!(
                "slice: invalid spec '{raw}' (expected file:start-end or file:line)\n"
            ));
            code = 1;
            continue;
        };
        let full = match ctx.resolve_path(cwd, file_str, PathAccess::Read) {
            Ok(p) => p,
            Err(msg) => {
                err.push_str(&format!("{msg}\n"));
                code = 1;
                continue;
            }
        };
        match workspace_cache::global().read_file_verified(&full) {
            Ok(bytes) => {
                if idx > 0 {
                    out.push('\n');
                }
                let text = String::from_utf8_lossy(&bytes);
                let lines: Vec<&str> = text.lines().collect();
                if lines.is_empty() || start_l > lines.len() {
                    out.push_str(&format!(
                        "==> {file_str}:{start_l}-{end_l} (of {}, past EOF) <==\n",
                        lines.len()
                    ));
                    continue;
                }
                let s = start_l;
                let e = end_l.min(lines.len());
                out.push_str(&format!("==> {file_str}:{s}-{e} (of {}) <==\n", lines.len()));
                for lnum in s..=e {
                    let line = lines[lnum - 1].trim_end_matches('\r');
                    if show_nums {
                        out.push_str(&format!("{lnum}: {line}\n"));
                    } else {
                        out.push_str(&format!("{line}\n"));
                    }
                }
            }
            Err(e) => {
                err.push_str(&format!("slice: {file_str}: {e}\n"));
                code = 1;
            }
        }
    }
    (code, out, err)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::sync::Arc;

    #[test]
    fn jq_precedence_unary_recursion_and_values() {
        let doc = serde_json::json!({"a": 5, "arr": [1, null, "x"]});

        let no_abort = AtomicBool::new(false);
        let mul_mod = parse_jq_expr("10 * 2 % 6").unwrap();
        assert_eq!(eval_jq(&mul_mod, &doc, &no_abort).unwrap(), vec![serde_json::json!(2)]);

        let sub_add = parse_jq_expr("10 - 3 + 2").unwrap();
        assert_eq!(eval_jq(&sub_add, &doc, &no_abort).unwrap(), vec![serde_json::json!(9)]);

        let neg_field = parse_jq_expr("-.a").unwrap();
        assert_eq!(eval_jq(&neg_field, &doc, &no_abort).unwrap(), vec![serde_json::json!(-5)]);

        let sci = parse_jq_expr("1e-5").unwrap();
        let sci_res = eval_jq(&sci, &doc, &no_abort).unwrap();
        assert!((sci_res[0].as_f64().unwrap() - 1e-5).abs() < 1e-12);

        let vals = parse_jq_expr(".arr[] | values").unwrap();
        assert_eq!(
            eval_jq(&vals, &doc, &no_abort).unwrap(),
            vec![serde_json::json!(1), serde_json::json!("x")]
        );

        let deep = format!("{}.{}", "(".repeat(200), ")".repeat(200));
        assert!(parse_jq_expr(&deep).is_err());

        // UTF-8 BOM + jq filter
        let bom_raw = "\u{FEFF}{\"k\":\"ok\"}";
        let clean_raw = bom_raw.strip_prefix('\u{FEFF}').unwrap_or(bom_raw);
        let parsed_doc: Value = serde_json::from_str(clean_raw).unwrap();
        let k_expr = parse_jq_expr(".k").unwrap();
        assert_eq!(
            eval_jq(&k_expr, &parsed_doc, &no_abort).unwrap(),
            vec![serde_json::json!("ok")]
        );
    }

    #[test]
    fn outline_max_lines_zero_and_slice_past_eof() {
        let base = std::env::temp_dir().join(format!("fastsh_code_tests_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let rs = base.join("m.rs");
        fs::write(
            &rs,
            "pub fn f1() {}\npub fn f2() {}\npub fn f3() {}\npub fn f4() {}\n",
        )
        .unwrap();

        let ctx = ExecCtx {
            stats: Arc::new(crate::shell::ExecStats::default()),
            root: None,
            abort_event: None,
            allowed_read_files: Arc::new(Vec::new()),
        };
        let (c, out, err) = run_outline_sync(
            &["--max-lines".into(), "0".into(), "m.rs".into()],
            &base,
            &ctx,
        );
        assert_eq!(c, 0, "err: {err}");
        assert!(out.contains("f1"));
        assert!(out.contains("f4"));
        assert!(!out.contains("truncated at"));

        let (sc, sout, serr) = run_slice_sync(&["m.rs:10-20".into()], &base, &ctx);
        assert_eq!(sc, 0, "err: {serr}");
        assert!(sout.contains("past EOF"));

        // jq i64::MIN % -1 must not panic
        let mod_expr = parse_jq_expr("-9223372036854775808 % -1").unwrap();
        assert_eq!(eval_jq(&mod_expr, &serde_json::Value::Null, &AtomicBool::new(false)).unwrap(), vec![serde_json::json!(0)]);

        // outline includes Rust pub(crate), pub(super), unsafe fn, const fn, but still excludes pub use
        assert!(is_outline_line("rs", "pub(crate) fn helper() {}"));
        assert!(is_outline_line("rs", "pub(super) struct Inner;"));
        assert!(is_outline_line("rs", "unsafe fn danger() {}"));
        assert!(is_outline_line("rs", "const fn cval() -> usize { 1 }"));
        assert!(!is_outline_line("rs", "pub(crate) use foo::bar;"));

        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn outline_strips_utf8_bom_on_line_one_and_jq_respects_abort() {
        let base = std::env::temp_dir().join(format!("fastsh_code_bom_abort_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let rs = base.join("bom.rs");
        fs::write(&rs, "\u{FEFF}pub fn bom_first_line() {}\npub fn second_line() {}\n").unwrap();

        let ctx = ExecCtx {
            stats: Arc::new(crate::shell::ExecStats::default()),
            root: None,
            abort_event: None,
            allowed_read_files: Arc::new(Vec::new()),
        };
        let (c, out, err) = run_outline_sync(&["bom.rs".into()], &base, &ctx);
        assert_eq!(c, 0, "err: {err}");
        assert!(out.contains("bom.rs:1: pub fn bom_first_line()"), "out: {out}");
        assert!(out.contains("bom.rs:2: pub fn second_line()"), "out: {out}");
        assert!(!out.contains('\u{FEFF}'));

        let expr = parse_jq_expr(".[]").unwrap();
        let doc = serde_json::json!([1, 2, 3]);
        let aborted = AtomicBool::new(true);
        assert!(eval_jq(&expr, &doc, &aborted).is_err());

        let _ = fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn jq_pratt_64bit_streams_and_flag_edge_cases() {
        let no_abort = AtomicBool::new(false);

        // 1. Exact 64-bit integer equality & arithmetic (9007199254740992 != 9007199254740993)
        let neq = parse_jq_expr("9007199254740992 != 9007199254740993").unwrap();
        assert_eq!(eval_jq(&neq, &Value::Null, &no_abort).unwrap(), vec![serde_json::json!(true)]);

        let eq = parse_jq_expr("9007199254740992 == 9007199254740993").unwrap();
        assert_eq!(eval_jq(&eq, &Value::Null, &no_abort).unwrap(), vec![serde_json::json!(false)]);

        let add64 = parse_jq_expr("9007199254740992 + 1 == 9007199254740993").unwrap();
        assert_eq!(eval_jq(&add64, &Value::Null, &no_abort).unwrap(), vec![serde_json::json!(true)]);

        // 2. [1,2,3] | add -> 6 (exact integer, not 6.0)
        let add_expr = parse_jq_expr("[1,2,3] | add").unwrap();
        let add_res = eval_jq(&add_expr, &Value::Null, &no_abort).unwrap();
        assert_eq!(add_res, vec![serde_json::json!(6)]);
        assert_eq!(serde_json::to_string(&add_res[0]).unwrap(), "6");

        // 3. Array subtraction `. - [2]`
        let arr_sub = parse_jq_expr(". - [2]").unwrap();
        assert_eq!(
            eval_jq(&arr_sub, &serde_json::json!([1, 2, 3, 2]), &no_abort).unwrap(),
            vec![serde_json::json!([1, 3])]
        );

        // 4. Multi-value stream BinOp and ObjCtor
        let stream_binop = parse_jq_expr("(1, 2) + (10, 20)").unwrap();
        assert_eq!(
            eval_jq(&stream_binop, &Value::Null, &no_abort).unwrap(),
            vec![
                serde_json::json!(11),
                serde_json::json!(21),
                serde_json::json!(12),
                serde_json::json!(22),
            ]
        );

        let stream_obj = parse_jq_expr("{a: (1, 2), b: (3, 4)}").unwrap();
        assert_eq!(
            eval_jq(&stream_obj, &Value::Null, &no_abort).unwrap(),
            vec![
                serde_json::json!({"a": 1, "b": 3}),
                serde_json::json!({"a": 1, "b": 4}),
                serde_json::json!({"a": 2, "b": 3}),
                serde_json::json!({"a": 2, "b": 4}),
            ]
        );

        // 5. Fail-closed jq syntax errors (exit 3)
        for bad in ["", "1 +", "((1)", "unknown_func", "\"unterminated", "select()"] {
            assert!(parse_jq_expr(bad).is_err(), "expected error for `{bad}`");
        }
        let bad_cli = crate::shell::run_command("printf '{}' | jq '1 +'", None, None)
            .await
            .unwrap();
        assert_eq!(bad_cli.exit_code, 3);

        // 6. jq -rcs short cluster, slice -C5 / --context=5, outline --max-lines invalid numbers
        let jq_rcs = crate::shell::run_command(
            "printf '{\"x\":\"a\"}\\n{\"x\":\"b\"}\\n' | jq -rcs '.[1].x'",
            None,
            None,
        )
        .await
        .unwrap();
        assert_eq!(jq_rcs.exit_code, 0, "stderr: {}", jq_rcs.stderr);
        assert_eq!(jq_rcs.stdout.trim(), "b");

        let base = std::env::temp_dir().join(format!("fastsh_code_t2_flags_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        fs::create_dir_all(&base).unwrap();
        let file = base.join("sample.rs");
        fs::write(&file, "fn f1() {}\nfn f2() {}\nfn f3() {}\nfn f4() {}\nfn f5() {}\n").unwrap();
        let cwd_str = base.to_string_lossy().into_owned();

        let slice_c5 = crate::shell::run_command("slice -C1 sample.rs:3", Some(&cwd_str), None)
            .await
            .unwrap();
        assert_eq!(slice_c5.exit_code, 0, "stderr: {}", slice_c5.stderr);
        assert!(slice_c5.stdout.contains("2: fn f2()"));
        assert!(slice_c5.stdout.contains("4: fn f4()"));
        assert!(!slice_c5.stdout.contains("5: fn f5()"));

        let slice_eq = crate::shell::run_command("slice --context=1 sample.rs:3", Some(&cwd_str), None)
            .await
            .unwrap();
        assert_eq!(slice_eq.exit_code, 0, "stderr: {}", slice_eq.stderr);
        assert!(slice_eq.stdout.contains("2: fn f2()"));

        for bad_flag_cmd in [
            "slice -C -1 sample.rs:1",
            "slice --context=abc sample.rs:1",
            "outline --max-lines=-1 sample.rs",
            "outline --max-lines abc sample.rs",
        ] {
            let r = crate::shell::run_command(bad_flag_cmd, Some(&cwd_str), None)
                .await
                .unwrap();
            assert_ne!(r.exit_code, 0, "expected error for `{bad_flag_cmd}`");
        }

        crate::workspace_cache::global().unwatch_root(&base);
        let _ = fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn outline_uses_workspace_walk_gitignore_hint_and_root_fence() {
        let base = std::env::temp_dir().join(format!("fastsh_outline_walk_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let repo = base.join("repo");
        let outside = base.join("outside");
        fs::create_dir_all(repo.join("src").join("ignored_sub")).unwrap();
        fs::create_dir_all(repo.join("ignored_dir")).unwrap();
        fs::create_dir_all(repo.join(".hidden_dir")).unwrap();
        fs::create_dir_all(&outside).unwrap();

        fs::write(repo.join(".gitignore"), "ignored_dir/\nignored_sub/\n").unwrap();
        fs::write(repo.join("src").join("lib.rs"), "pub fn visible_api() {}\n").unwrap();
        fs::write(
            repo.join("src").join("ignored_sub").join("skip.rs"),
            "pub fn ignored_sub_api() {}\n",
        )
        .unwrap();
        fs::write(
            repo.join("ignored_dir").join("skip.rs"),
            "pub fn ignored_dir_api() {}\n",
        )
        .unwrap();
        fs::write(
            repo.join(".hidden_dir").join("secret.rs"),
            "pub fn hidden_api() {}\n",
        )
        .unwrap();
        fs::write(outside.join("secret.rs"), "pub fn outside_secret() {}\n").unwrap();

        #[cfg(windows)]
        let _ = std::os::windows::fs::symlink_file(
            outside.join("secret.rs"),
            repo.join("src").join("escape.rs"),
        );

        let repo_str = repo.to_string_lossy().into_owned();
        let cold = crate::shell::run_command_with_root("outline .", Some(&repo_str), None, Some(&repo))
            .await
            .unwrap();
        assert_eq!(cold.exit_code, 0, "stderr: {}", cold.stderr);
        assert!(cold.stdout.contains("visible_api"), "cold: {}", cold.stdout);
        assert!(!cold.stdout.contains("ignored_dir_api"), "cold: {}", cold.stdout);
        assert!(!cold.stdout.contains("ignored_sub_api"), "cold: {}", cold.stdout);
        assert!(!cold.stdout.contains("hidden_api"), "cold: {}", cold.stdout);
        assert!(!cold.stdout.contains("outside_secret"), "cold: {}", cold.stdout);
        assert!(
            cold.hint.as_deref().unwrap_or("").contains("hidden/ignored skipped"),
            "hint: {:?}",
            cold.hint
        );

        let warm = crate::shell::run_command_with_root("outline .", Some(&repo_str), None, Some(&repo))
            .await
            .unwrap();
        assert_eq!(warm.exit_code, 0, "stderr: {}", warm.stderr);
        assert_eq!(warm.stdout, cold.stdout);
        assert!(
            warm.hint.as_deref().unwrap_or("").contains("hidden/ignored skipped"),
            "warm hint: {:?}",
            warm.hint
        );

        // Ancestor `.gitignore` discovery when walking subdirectory `src/`
        let sub_str = repo.join("src").to_string_lossy().into_owned();
        let sub = crate::shell::run_command("outline .", Some(&sub_str), None)
            .await
            .unwrap();
        assert_eq!(sub.exit_code, 0, "stderr: {}", sub.stderr);
        assert!(sub.stdout.contains("visible_api"), "sub: {}", sub.stdout);
        assert!(!sub.stdout.contains("ignored_sub_api"), "sub: {}", sub.stdout);

        crate::workspace_cache::global().unwatch_root(&repo);
        crate::workspace_cache::global().unwatch_root(&repo.join("src"));
        let _ = fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn jq_null_input_alternative_operator_and_code_help_flags() {
        let no_abort = AtomicBool::new(false);

        // 1. jq alternative operator `//` semantics, precedence, and short-circuiting
        let doc = serde_json::json!({
            "hooks": null,
            "flag": false,
            "zero": 0,
            "empty_str": "",
            "nested": {"b": "val"}
        });
        for (expr, expected) in [
            (r#".hooks // "none""#, vec![serde_json::json!("none")]),
            (r#".flag // "none""#, vec![serde_json::json!("none")]),
            (r#".zero // "none""#, vec![serde_json::json!(0)]),
            (r#".empty_str // "none""#, vec![serde_json::json!("")]),
            (r#".hooks // .flag // .nested.b // "fb""#, vec![serde_json::json!("val")]),
            (r#"empty // "fallback""#, vec![serde_json::json!("fallback")]),
            (r#"(null, 1, false, 2) // 9"#, vec![serde_json::json!(1), serde_json::json!(2)]),
            (r#"(null, false) // 9"#, vec![serde_json::json!(9)]),
            (r#"1 // (1 / 0)"#, vec![serde_json::json!(1)]),
            (r#"{h: (.hooks // "none"), z: .zero // 99}"#, vec![serde_json::json!({"h": "none", "z": 0})]),
            (r#"1, null // 2"#, vec![serde_json::json!(1), serde_json::json!(2)]),
        ] {
            let ast = parse_jq_expr(expr).unwrap();
            assert_eq!(eval_jq(&ast, &doc, &no_abort).unwrap(), expected, "expr: {expr}");
        }

        // 2. jq -n / --null-input via CLI without stdin
        let jq_n = crate::shell::run_command(r#"jq -n '{"a": 1, "b": (null // "fb")}'"#, None, None)
            .await
            .unwrap();
        assert_eq!(jq_n.exit_code, 0, "stderr: {}", jq_n.stderr);
        let parsed_val: Value = serde_json::from_str(&jq_n.stdout).unwrap();
        assert_eq!(parsed_val, serde_json::json!({"a": 1, "b": "fb"}));

        let jq_long_n = crate::shell::run_command(r#"jq --null-input -c '{x: (2 + 3)}'"#, None, None)
            .await
            .unwrap();
        assert_eq!(jq_long_n.exit_code, 0, "stderr: {}", jq_long_n.stderr);
        assert_eq!(jq_long_n.stdout.trim(), r#"{"x":5}"#);

        // 3. --help / -h exits 0 cleanly for jq, outline, slice
        for cmd in [
            "jq --help",
            "jq -h",
            "outline --help",
            "outline -h",
            "slice --help",
            "slice -h",
        ] {
            let r = crate::shell::run_command(cmd, None, None).await.unwrap();
            assert_eq!(r.exit_code, 0, "cmd={cmd} stderr={}", r.stderr);
            assert!(r.stdout.starts_with("usage: "), "cmd={cmd} out={}", r.stdout);
            assert!(r.stderr.is_empty(), "cmd={cmd} stderr={}", r.stderr);
        }
    }

    fn jq_all(filter: &str, input: &Value) -> Result<Vec<Value>, String> {
        let ast = parse_jq_expr(filter).unwrap_or_else(|e| panic!("parse `{filter}`: {e}"));
        eval_jq(&ast, input, &AtomicBool::new(false))
    }

    fn jq1(filter: &str, input: &Value) -> Value {
        jq_all(filter, input)
            .unwrap_or_else(|e| panic!("eval `{filter}`: {e}"))
            .into_iter()
            .next()
            .unwrap_or_else(|| panic!("`{filter}` produced no output"))
    }

    fn compact(v: &Value) -> String {
        serde_json::to_string(v).unwrap()
    }

    #[test]
    fn jq_arithmetic_prints_integral_results_as_integers() {
        let null = Value::Null;
        for (filter, want) in [
            ("1.5 + 1.5", "3"),
            ("4 / 1", "4"),
            ("7 / 2", "3.5"),
            ("4.0 / 2", "2"),
            ("2.5 * 2", "5"),
            ("3.5 - 0.5", "3"),
            ("-(1.5 + 1.5)", "-3"),
            ("0.1 + 0.2", "0.30000000000000004"),
            ("\"42\" | tonumber", "42"),
            ("{z: 1, a: (2 + 2), f: (4 / 1)}", r#"{"z":1,"a":4,"f":4}"#),
        ] {
            assert_eq!(compact(&jq1(filter, &null)), want, "filter: {filter}");
        }
    }

    #[test]
    fn jq_add_covers_arrays_objects_and_type_errors() {
        use serde_json::json;
        assert_eq!(jq1("add", &json!({"a": 1, "b": 2})), json!(3));
        assert_eq!(jq1("add", &json!([null, 1, 2])), json!(3));
        assert_eq!(jq1("add", &json!([[1], [2, 3]])), json!([1, 2, 3]));
        assert_eq!(jq1("add", &json!(["a", "b"])), json!("ab"));
        assert_eq!(compact(&jq1("add", &json!([{"a": 1}, {"b": 2}]))), r#"{"a":1,"b":2}"#);
        assert_eq!(jq1("add", &json!([])), Value::Null);
        assert_eq!(jq1("map(.x) | add", &json!([{"x": 4}, {"x": 2}])), json!(6));
        assert_eq!(
            compact(&jq1(
                "group_by(.t) | map({(.[0].t): length}) | add",
                &json!([{"t": "b"}, {"t": "a"}, {"t": "b"}])
            )),
            r#"{"a":1,"b":2}"#
        );
        assert!(jq_all("add", &json!([1, "a"])).is_err());
        assert!(jq_all("add", &json!(5)).is_err());
    }

    #[test]
    fn jq_sort_keys_deep_sorts_nested_objects() {
        let mut v: Value =
            serde_json::from_str(r#"{"b":{"y":1,"x":2},"a":[{"d":1,"c":2}]}"#).unwrap();
        jq_sort_keys_deep(&mut v);
        assert_eq!(compact(&v), r#"{"a":[{"c":2,"d":1}],"b":{"x":2,"y":1}}"#);
    }

    #[tokio::test]
    async fn jq_sort_keys_flag_via_cli() {
        let r = crate::shell::run_command(
            r#"printf '%s' '{"b":{"y":1,"x":2},"a":[{"d":1,"c":2}]}' | jq -cS ."#,
            None,
            None,
        )
        .await
        .unwrap();
        assert_eq!(r.exit_code, 0, "stderr: {}", r.stderr);
        assert_eq!(r.stdout.trim(), r#"{"a":[{"c":2,"d":1}],"b":{"x":2,"y":1}}"#);
    }

    #[test]
    fn jq_value_ordering_for_sort_group_unique_min_max() {
        use serde_json::json;
        let mixed = json!([[2], "s", 3, null, true, {"a": 1}, false, [1, 5]]);
        assert_eq!(compact(&jq1("sort", &mixed)), r#"[null,false,true,3,"s",[1,5],[2],{"a":1}]"#);
        let ns = json!([{"n": 10}, {"n": 9}, {"n": 10}, {"n": null}]);
        assert_eq!(jq1("group_by(.n) | map(length)", &ns), json!([1, 1, 2]));
        assert_eq!(jq1("group_by(.n) | map(.[0].n)", &ns), json!([null, 9, 10]));
        assert_eq!(jq1("sort_by(.n) | map(.n)", &ns), json!([null, 9, 10, 10]));
        assert_eq!(jq1("unique", &json!([10, 9, 10, 1.0, 1])), json!([1.0, 9, 10]));
        assert_eq!(jq1("min", &json!([10, "a", 2])), json!(2));
        assert_eq!(jq1("max", &json!([10, "a", 2])), json!("a"));
        assert_eq!(jq1("[{\"a\":2},{\"a\":1,\"b\":0}] | sort", &Value::Null), json!([{"a": 2}, {"a": 1, "b": 0}]));
        assert_eq!(jq1("1 < \"a\"", &Value::Null), json!(true));
        assert_eq!(jq1("[1,2] < [1,2,0]", &Value::Null), json!(true));
        // multi-output sort key: sort by .a then .b
        assert_eq!(
            jq1("sort_by(.a, .b) | map(.b)", &json!([{"a": 1, "b": 2}, {"a": 0, "b": 9}, {"a": 1, "b": 1}])),
            json!([9, 1, 2])
        );
    }

    #[test]
    fn jq_computed_index_uses_term_input() {
        use serde_json::json;
        let doc = json!({"k": "name", "name": "fastsh", "xs": [10, 20]});
        assert_eq!(jq1(".[.k]", &doc), json!("fastsh"));
        assert_eq!(jq1(".xs[.xs | length - 1]", &doc), json!(20));
        assert_eq!(jq1(".xs[0:(.xs | length) - 1]", &doc), json!([10]));
        assert_eq!(jq1("sort | .[length / 2 | floor]", &json!([5, 1, 9, 3])), json!(5));
        assert_eq!(jq1(".[length - 1]", &json!([5, 1, 9, 3])), json!(3));
        assert_eq!(jq1(".[1.7]", &json!([5, 1, 9, 3])), json!(1));
        assert_eq!(jq1(".[1.2:2.5]", &json!([0, 1, 2, 3])), json!([1, 2]));
        assert_eq!(
            jq_all(".[] | .[0, 1]", &json!([[1, 2], [3, 4]])).unwrap(),
            vec![json!(1), json!(2), json!(3), json!(4)]
        );
        assert_eq!(jq1(".a.b[1]", &json!({"a": {"b": [7, 8]}})), json!(8));
        assert_eq!(jq1(".[\"name\"]", &doc), json!("fastsh"));
        assert!(jq_all(".xs[\"a\"]", &doc).is_err());
        assert!(jq_all(".xs[\"a\"]?", &doc).unwrap().is_empty());
    }

    #[test]
    fn jq_math_string_and_date_builtins() {
        use serde_json::json;
        let null = Value::Null;
        assert_eq!(compact(&jq1("[2.5 | floor, ceil, round]", &null)), "[2,3,3]");
        assert_eq!(compact(&jq1("[-2.5 | floor, ceil, round]", &null)), "[-3,-2,-3]");
        assert_eq!(compact(&jq1("16 | sqrt", &null)), "4");
        assert_eq!(compact(&jq1("2 | sqrt", &null)), "1.4142135623730951");
        assert_eq!(jq1("7 | floor", &null), json!(7));
        assert!(jq_all("\"x\" | floor", &null).is_err());
        assert_eq!(jq1("\"MiXed\" | ascii_downcase", &null), json!("mixed"));
        assert_eq!(jq1("\"MiXed\" | ascii_upcase", &null), json!("MIXED"));
        assert!(jq_all("1 | ascii_upcase", &null).is_err());

        assert_eq!(jq1("1796800696 | todate", &null), json!("2026-12-09T07:18:16Z"));
        assert_eq!(jq1("951782400 | todate", &null), json!("2000-02-29T00:00:00Z"));
        assert_eq!(jq1("1796800696476 / 1000 | todate", &null), json!("2026-12-09T07:18:16Z"));
        assert_eq!(jq1("0 | todate", &null), json!("1970-01-01T00:00:00Z"));
        assert_eq!(jq1("-1 | todate", &null), json!("1969-12-31T23:59:59Z"));
        assert_eq!(jq1(".ts / 1000 | todate", &json!({"ts": 1796800696476_i64})), json!("2026-12-09T07:18:16Z"));
        assert_eq!(jq1("\"2000-02-29T00:00:00Z\" | fromdate", &null), json!(951782400));
        assert_eq!(jq1("\"2026-12-09T07:18:16Z\" | fromdate", &null), json!(1796800696));
        assert_eq!(jq1("\"1969-12-31T23:59:59Z\" | fromdate", &null), json!(-1));
        assert_eq!(jq1("1e10 | todate | fromdate", &null), json!(10000000000_i64));
        for bad in ["\"2000-02-29\"", "\"2000-13-01T00:00:00Z\"", "\"2000-02-29T00:00:00.5Z\"", "5"] {
            assert!(jq_all(&format!("{bad} | fromdate"), &null).is_err(), "{bad}");
        }
        assert!(jq_all("\"x\" | todate", &null).is_err());
        assert!(jq_all("1e300 | todate", &null).is_err());
        // round-trip every day across several leap cycles
        for days in (-800_000_i64..800_000).step_by(997) {
            let (y, m, d) = jq_civil_from_days(days);
            assert_eq!(jq_days_from_civil(y, m, d), days);
        }
    }

    #[test]
    fn jq_unknown_functions_fail_at_parse_time() {
        for bad in [
            "split(\",\")",
            "join(\",\")",
            "unique_by(.a)",
            "todate2",
            "ltrimstr(\"x\")",
            "floor(1)",
            "if . then 1 else 2 end",
        ] {
            assert!(jq_filter_supported(bad).is_err(), "expected parse error for `{bad}`");
        }
        for ok in [
            "map(.a) | add",
            "sort | .[length / 2 | floor]",
            ".ts / 1000 | todate",
            "select(.a > 1)",
            "floor, ceil, round, sqrt, ascii_downcase, ascii_upcase, todate, fromdate",
            ".xs[.xs | length - 1]",
        ] {
            assert!(jq_filter_supported(ok).is_ok(), "expected `{ok}` to parse");
        }
    }
}
