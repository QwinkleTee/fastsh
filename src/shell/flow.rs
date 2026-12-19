//! Compound statements contain ordinary deno_task_shell lists. Parse every arm
//! before running anything; expanded values are data, never shell source.
use std::cell::RefCell;
use std::collections::HashMap;
use std::ffi::{OsStr, OsString};
use std::rc::{Rc, Weak};

use super::preprocess::{
    is_valid_param_var_name, mr_atom_end, mr_matching_paren, mr_word_end, MAX_SHELL_NEST_DEPTH,
};
use deno_task_shell::{
    execute_with_pipes,
    parser::{self, SequentialList},
    EnvChange, ExecuteResult, ShellCommand, ShellCommandContext, ShellPipeReader, ShellPipeWriter,
    ShellState,
};
use futures::{future::LocalBoxFuture, FutureExt};

const VALUES: &str = "__fastsh_flow_values";
const CHECKPOINT: &str = "__fastsh_flow_checkpoint";
type Block = Vec<Statement>;

enum Statement {
    Command(usize),
    If(Vec<(Block, Block)>, Block),
    Repeat {
        condition: Block,
        until: bool,
        body: Block,
    },
    For {
        name: OsString,
        words: usize,
        body: Block,
    },
    Case(usize, Vec<(Vec<String>, Block)>),
    Define(String, std::sync::Arc<Block>),
    Call(String, usize),
    Return(Option<i32>),
    Break,
    Continue,
}

pub(super) struct Program {
    pub lists: Vec<SequentialList>,
    body: Block,
}

// Keep shell operators inside quotes, substitutions and subshells opaque.
fn statements(input: &str) -> Vec<&str> {
    let mut result = Vec::new();
    let bytes = input.as_bytes();
    let mut start = 0;
    let mut i = 0;
    while i < bytes.len() {
        if let Some(end) = mr_atom_end(input, i) {
            i = end;
            continue;
        }
        match bytes[i] {
            b'\\' => {
                i += 1;
                if let Some(ch) = input[i..].chars().next() {
                    i += ch.len_utf8();
                }
            }
            b'(' => i = mr_matching_paren(input, i).unwrap_or(input.len()),
            b'#' if i == start || bytes[i - 1].is_ascii_whitespace() => {
                let line = input[start..i].trim();
                if !line.is_empty() {
                    result.push(line);
                }
                i = input[i..].find('\n').map_or(input.len(), |len| i + len + 1);
                start = i;
            }
            b';' | b'\n' => {
                let part = input[start..i].trim();
                if !part.is_empty() {
                    result.push(part);
                }
                if bytes[i..].starts_with(b";;") {
                    result.push(";;");
                    i += 1;
                }
                i += 1;
                start = i;
            }
            _ => i += 1,
        }
    }
    if !input[start..].trim().is_empty() {
        result.push(input[start..].trim());
    }
    result.reverse();
    result
}

struct Parser<'a> {
    pending: Vec<&'a str>,
    lists: Vec<SequentialList>,
    functions: Vec<String>,
    in_function: bool,
}

fn keyword(text: &str) -> &str {
    text.split_ascii_whitespace().next().unwrap_or("")
}
pub(super) fn defines_function(input: &str) -> bool {
    input.contains("()")
        && statements(input)
            .iter()
            .any(|line| function_header(line).is_some())
}

fn function_header(line: &str) -> Option<(&str, &str)> {
    let (name, tail) = line.split_once("()")?;
    valid_name(name.trim()).then_some((name.trim(), tail.trim_start()))
}
fn valid_name(name: &str) -> bool {
    name != "?" && is_valid_param_var_name(name)
}

impl<'a> Parser<'a> {
    fn peek(&self) -> &'a str {
        self.pending.last().copied().unwrap_or("")
    }
    fn eat(&mut self, word: &str) -> bool {
        if keyword(self.peek()) != word {
            return false;
        }
        let rest = self.pending.pop().unwrap()[word.len()..].trim_start();
        if !rest.is_empty() {
            self.pending.push(rest);
        }
        true
    }
    fn end(&mut self, word: &str) -> Result<(), String> {
        if self.peek() != word {
            return Err(format!("expected `{word}`"));
        }
        self.pending.pop();
        Ok(())
    }
    fn command(&mut self, source: &str) -> Result<usize, String> {
        let list = parser::parse(source).map_err(|err| err.to_string())?;
        if list.items.iter().any(|item| item.is_async) {
            return Err("background commands in control flow are not supported".into());
        }
        let index = self.lists.len();
        self.lists.push(list);
        Ok(index)
    }
    fn values(&mut self, words: &str) -> Result<usize, String> {
        let mut tail = words;
        while !tail.is_empty() {
            let end = mr_word_end(tail, 0);
            if end == 0 {
                return Err("expected a list of shell words".into());
            }
            tail = tail[end..].trim_start();
        }
        self.command(&format!("{VALUES} {words}"))
    }
    fn block(&mut self, stops: &[&str], depth: usize, loops: usize) -> Result<Block, String> {
        if depth > MAX_SHELL_NEST_DEPTH {
            return Err("control flow nesting limit exceeded".into());
        }
        let mut block = Vec::new();
        while !self.pending.is_empty() && !stops.contains(&keyword(self.peek())) {
            let line = self.peek();
            let stmt = match keyword(line) {
                "case" => {
                    self.pending.pop();
                    let subject = line[4..].trim_start();
                    let end = mr_word_end(subject, 0);
                    if end == 0 || keyword(subject[end..].trim_start()) != "in" {
                        return Err("expected `case WORD in`".into());
                    }
                    let subject_word = &subject[..end];
                    let words = if let Some(var) =
                        subject_word.strip_prefix('$').filter(|v| valid_name(v))
                    {
                        self.values(&format!("\"${var}\""))?
                    } else {
                        self.values(subject_word)?
                    };
                    let rest = subject[end..].trim_start()[2..].trim_start();
                    if !rest.is_empty() {
                        self.pending.push(rest);
                    }
                    let mut arms = Vec::new();
                    while self.peek() != "esac" {
                        let header = self.pending.pop().ok_or("expected `esac`")?;
                        let (patterns, tail) =
                            header.split_once(')').ok_or("expected `pattern)`")?;
                        let patterns = patterns
                            .trim_start_matches('(')
                            .split('|')
                            .map(|pat| {
                                let pat = pat.trim();
                                if pat.is_empty()
                                    || pat.contains(['$', '`', '\'', '"', ';', '&', '<', '>'])
                                {
                                    return Err("expected a literal case pattern or glob");
                                }
                                Ok(pat.to_owned())
                            })
                            .collect::<Result<Vec<_>, _>>()?;
                        if !tail.trim().is_empty() {
                            self.pending.push(tail.trim());
                        }
                        let body = self.block(&[";;", "esac"], depth + 1, loops)?;
                        arms.push((patterns, body));
                        if self.peek() != "esac" {
                            self.end(";;")?;
                        }
                    }
                    self.end("esac")?;
                    Statement::Case(words, arms)
                }
                _ if function_header(line).is_some() => {
                    if depth != 0 {
                        return Err("define functions at top level".into());
                    }
                    let (name, rest) = function_header(line).unwrap();
                    self.pending.pop();
                    if !rest.is_empty() {
                        self.pending.push(rest);
                    }
                    if !self.eat("{") {
                        return Err("expected `{`".into());
                    }
                    self.functions.push(name.to_owned());
                    self.in_function = true;
                    let body = self.block(&["}"], depth + 1, 0)?;
                    self.in_function = false;
                    self.end("}")?;
                    Statement::Define(name.to_owned(), std::sync::Arc::new(body))
                }
                "return" if self.in_function => {
                    self.pending.pop();
                    let arg = line[6..].trim();
                    Statement::Return(if arg.is_empty() {
                        None
                    } else {
                        Some(
                            arg.parse::<u8>()
                                .map_err(|_| "expected numeric return code")?
                                .into(),
                        )
                    })
                }
                name if self.functions.iter().any(|f| f == name) => {
                    self.pending.pop();
                    Statement::Call(
                        name.to_owned(),
                        self.values(line[name.len()..].trim_start())?,
                    )
                }
                "if" => {
                    self.eat("if");
                    let mut arms = Vec::new();
                    loop {
                        let test = self.block(&["then"], depth + 1, loops)?;
                        if !self.eat("then") {
                            return Err("expected `then`".into());
                        }
                        let body = self.block(&["elif", "else", "fi"], depth + 1, loops)?;
                        arms.push((test, body));
                        if !self.eat("elif") {
                            break;
                        }
                    }
                    let other = if self.eat("else") {
                        self.block(&["fi"], depth + 1, loops)?
                    } else {
                        Vec::new()
                    };
                    self.end("fi")?;
                    Statement::If(arms, other)
                }
                "while" | "until" => {
                    let until = self.eat("until");
                    if !until {
                        self.eat("while");
                    }
                    let condition = self.block(&["do"], depth + 1, loops)?;
                    if !self.eat("do") {
                        return Err("expected `do`".into());
                    }
                    let body = self.block(&["done"], depth + 1, loops + 1)?;
                    self.end("done")?;
                    Statement::Repeat {
                        condition,
                        until,
                        body,
                    }
                }
                "for" => {
                    self.pending.pop();
                    let header = line[3..].trim_start();
                    let name = keyword(header);
                    let tail = header[name.len()..].trim_start();
                    if !valid_name(name)
                        || name.eq_ignore_ascii_case("PWD")
                        || keyword(tail) != "in"
                    {
                        return Err("expected `for NAME in WORDS` (PWD is reserved)".into());
                    }
                    let words = self.values(tail[2..].trim_start())?;
                    if !self.eat("do") {
                        return Err("expected `do`".into());
                    }
                    let body = self.block(&["done"], depth + 1, loops + 1)?;
                    self.end("done")?;
                    Statement::For {
                        name: name.to_ascii_uppercase().into(),
                        words,
                        body,
                    }
                }
                "break" | "continue" if loops > 0 && line == keyword(line) => {
                    self.pending.pop();
                    if line == "break" {
                        Statement::Break
                    } else {
                        Statement::Continue
                    }
                }
                "then" | "elif" | "else" | "fi" | "done" | "do" | "break" | "continue" | ";;" => {
                    return Err(format!("unexpected `{line}`"))
                }
                _ => {
                    self.pending.pop();
                    Statement::Command(self.command(line)?)
                }
            };
            block.push(stmt);
        }
        if block.is_empty() {
            return Err("expected a command".into());
        }
        Ok(block)
    }
}

impl Program {
    pub fn parse(input: &str) -> Result<Self, String> {
        let pending = statements(input);
        if !pending.iter().any(|s| {
            matches!(keyword(s), "if" | "for" | "case" | "while" | "until")
                || function_header(s).is_some()
        }) {
            return Err("unsupported compound command; try `run_batch` or the native shell".into());
        }
        let mut parser = Parser {
            pending,
            lists: Vec::new(),
            functions: Vec::new(),
            in_function: false,
        };
        let body = parser.block(&[], 0, 0)?;
        Ok(Self {
            body,
            lists: parser.lists,
        })
    }
}
// execute_with_pipes consumes ShellState and only returns an exit code. The
// final command snapshots the next state, including cd, assignments and $?.
// A missing snapshot means `exit`, cancellation or errexit stopped the list.
#[derive(Default)]
pub(super) struct Snapshot {
    state: Option<ShellState>,
    words: Vec<OsString>,
}
struct Capture {
    slot: Weak<RefCell<Snapshot>>,
    values: bool,
}
impl ShellCommand for Capture {
    fn execute(&self, ctx: ShellCommandContext) -> LocalBoxFuture<'static, ExecuteResult> {
        if let Some(slot) = self.slot.upgrade() {
            if self.values {
                slot.borrow_mut().words = ctx.args;
            } else {
                slot.borrow_mut().state = Some(ctx.state);
            }
        }
        futures::future::ready(ExecuteResult::from_exit_code(0)).boxed_local()
    }
}

pub(super) fn register(
    commands: &mut HashMap<String, Rc<dyn ShellCommand>>,
) -> Rc<RefCell<Snapshot>> {
    let slot = Rc::new(RefCell::new(Snapshot::default()));
    for (name, values) in [(VALUES, true), (CHECKPOINT, false)] {
        commands.insert(
            name.into(),
            Rc::new(Capture {
                slot: Rc::downgrade(&slot),
                values,
            }),
        );
    }
    slot
}

pub(super) fn checkpoint(list: &mut SequentialList) {
    let cmd = parser::Command::from(parser::SimpleCommand {
        env_vars: Vec::new(),
        args: vec![parser::Word::new_word(CHECKPOINT)],
    });
    list.items.push(parser::SequentialListItem {
        is_async: false,
        ends_line: true,
        sequence: cmd.into(),
    });
}

enum Jump {
    Exit(i32),
    Return(i32),
    Break,
    Continue,
}
struct Machine<'a> {
    lists: &'a [SequentialList],
    functions: HashMap<String, std::sync::Arc<Block>>,
    calls: usize,
    state: ShellState,
    slot: Rc<RefCell<Snapshot>>,
    stdin: ShellPipeReader,
    stdout: ShellPipeWriter,
    stderr: ShellPipeWriter,
}
impl Machine<'_> {
    async fn run(&mut self, index: usize) -> Result<i32, Jump> {
        tokio::task::yield_now().await;
        if let Some(code) = self.state.kill_signal().aborted_code() {
            return Err(Jump::Exit(code));
        }
        let code = execute_with_pipes(
            self.lists[index].clone(),
            self.state.clone(),
            self.stdin.clone(),
            self.stdout.clone(),
            self.stderr.clone(),
        )
        .await;
        self.state = self
            .slot
            .borrow_mut()
            .state
            .take()
            .ok_or(Jump::Exit(code))?;
        Ok(self
            .state
            .get_var(OsStr::new("?"))
            .and_then(|v| v.to_str()?.parse().ok())
            .unwrap_or(code))
    }
    async fn words(&mut self, index: usize) -> Result<Vec<OsString>, Jump> {
        let code = self.run(index).await?;
        if code != 0 {
            return Err(Jump::Exit(code));
        }
        Ok(std::mem::take(&mut self.slot.borrow_mut().words))
    }
    fn block<'a>(&'a mut self, block: &'a Block) -> LocalBoxFuture<'a, Result<i32, Jump>> {
        async move {
            let mut status = 0;
            for stmt in block {
                status = match stmt {
                    Statement::Case(index, arms) => {
                        let values = self.words(*index).await?;
                        let [value] = values.as_slice() else {
                            return Err(Jump::Exit(2));
                        };
                        let value = value.to_string_lossy();
                        let mut result = 0;
                        for (patterns, body) in arms {
                            if patterns
                                .iter()
                                .any(|p| super::preprocess::case_matches(p, &value))
                            {
                                result = self.block(body).await?;
                                break;
                            }
                        }
                        result
                    }
                    Statement::Define(name, body) => {
                        self.functions.insert(name.clone(), body.clone());
                        0
                    }
                    Statement::Return(code) => return Err(Jump::Return(code.unwrap_or(status))),
                    Statement::Call(name, index) => {
                        if self.calls >= MAX_SHELL_NEST_DEPTH {
                            return Err(Jump::Exit(2));
                        }
                        let body = self.functions.get(name).ok_or(Jump::Exit(127))?.clone();
                        let args = self.words(*index).await?;
                        if args.len() > 9 {
                            return Err(Jump::Exit(2));
                        }
                        let mut saved = Vec::new();
                        for i in 1..=9 {
                            let key = OsString::from(i.to_string());
                            saved.push(match self.state.get_var(&key) {
                                Some(old) => EnvChange::SetShellVar(key.clone(), old.clone()),
                                None => EnvChange::UnsetVar(key.clone()),
                            });
                            self.state.apply_change(&EnvChange::SetShellVar(
                                key,
                                args.get(i - 1).cloned().unwrap_or_default(),
                            ));
                        }
                        self.calls += 1;
                        let result = self.block(&body).await;
                        self.calls -= 1;
                        self.state.apply_changes(&saved);
                        match result {
                            Err(Jump::Return(code)) => code,
                            other => other?,
                        }
                    }
                    Statement::Command(index) => self.run(*index).await?,
                    Statement::Break => return Err(Jump::Break),
                    Statement::Continue => return Err(Jump::Continue),
                    Statement::If(arms, other) => {
                        let mut selected = other;
                        for (condition, body) in arms {
                            if self.block(condition).await? == 0 {
                                selected = body;
                                break;
                            }
                        }
                        self.block(selected).await?
                    }
                    Statement::For { name, words, body } => {
                        let mut last = 0;
                        for word in self.words(*words).await? {
                            self.state
                                .apply_change(&EnvChange::SetShellVar(name.clone(), word));
                            match self.block(body).await {
                                Err(Jump::Continue) => last = 0,
                                Err(Jump::Break) => {
                                    last = 0;
                                    break;
                                }
                                result => last = result?,
                            }
                        }
                        last
                    }
                    Statement::Repeat {
                        condition,
                        until,
                        body,
                    } => {
                        let mut last = 0;
                        while (self.block(condition).await? == 0) != *until {
                            match self.block(body).await {
                                Err(Jump::Continue) => last = 0,
                                Err(Jump::Break) => {
                                    last = 0;
                                    break;
                                }
                                result => last = result?,
                            }
                        }
                        last
                    }
                };
                self.state
                    .apply_env_var(OsStr::new("?"), OsStr::new(&status.to_string()));
            }
            Ok(status)
        }
        .boxed_local()
    }
}

impl Program {
    pub async fn execute(
        self,
        slot: Rc<RefCell<Snapshot>>,
        state: ShellState,
        stdin: ShellPipeReader,
        stdout: ShellPipeWriter,
        stderr: ShellPipeWriter,
    ) -> i32 {
        let mut machine = Machine {
            lists: &self.lists,
            functions: HashMap::new(),
            calls: 0,
            slot,
            state,
            stdin,
            stdout,
            stderr,
        };
        match machine.block(&self.body).await {
            Ok(code) | Err(Jump::Exit(code)) => code,
            Err(_) => 2,
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::shell::{run_command, run_command_with_root};

    #[tokio::test]
    async fn functions_restore_arguments_and_case_stops_at_first_match() {
        let cmd = r#"show() { echo "/$1/"; return 3; echo wrong; }
            inspect() { case "$1" in *.ts|*.rs) show '内 层'; echo "$1" ;; *) echo other ;; esac; }
            inspect 'my file.rs'; inspect x.md"#;
        let out = run_command(cmd, None, Some(3000)).await.unwrap();
        assert_eq!(
            out.stdout.lines().collect::<Vec<_>>(),
            ["/内 层/", "my file.rs", "other"],
            "{}",
            out.stderr
        );
    }
    #[tokio::test]
    async fn simple_function_and_case_without_other_keywords() {
        for (cmd, expected) in [
            ("greet() { echo hello; }; greet", "hello"),
            ("case file.rs in *.rs) echo match ;; esac", "match"),
            ("if false; then echo wrong; fi; echo $?", "0"),
        ] {
            let out = run_command(cmd, None, Some(3000)).await.unwrap();
            assert_eq!(out.stdout.trim(), expected, "{cmd}: {}", out.stderr);
        }
    }
    #[tokio::test]
    async fn branches_preserve_state_and_skip_unselected_commands() {
        let cmd = r#"flag=no; if false; then exit 8; elif test "$flag" = no; then flag=yes; else exit 9; fi; echo "$flag; fi"; false"#;
        let out = run_command(cmd, None, Some(3000)).await.unwrap();
        assert_eq!(out.stdout.trim(), "yes; fi", "{}", out.stderr);
        assert_eq!(out.exit_code, 1);
    }
    #[tokio::test]
    async fn words_are_expanded_once_and_never_reparsed() {
        let cmd = r#"for f in '中文 a' skip 'x; echo injected' stop no; do
            if test "$f" = skip; then continue; fi
            if test "$f" = stop; then break; fi
            echo "$f" | cat
        done"#;
        let out = run_command(cmd, None, Some(3000)).await.unwrap();
        assert_eq!(
            out.stdout.lines().collect::<Vec<_>>(),
            ["中文 a", "x; echo injected"],
            "{}",
            out.stderr
        );
    }
    #[tokio::test]
    async fn repeat_and_exit_status() {
        let cmd = r#"i=0; while test "$i" -lt 3; do echo $i; i=$((i+1)); done; until test $i = 4; do i=4; done; echo $i; if true; then exit 7; fi; echo wrong"#;
        let out = run_command(cmd, None, Some(3000)).await.unwrap();
        assert_eq!(
            out.stdout.lines().collect::<Vec<_>>(),
            ["0", "1", "2", "4"],
            "{}",
            out.stderr
        );
        assert_eq!(out.exit_code, 7);
    }
    #[tokio::test]
    async fn loops_obey_timeout_and_root() {
        let out = run_command("while true; do continue; done", None, Some(80))
            .await
            .unwrap();
        assert_eq!(out.exit_code, 124);
        let cwd = std::env::current_dir().unwrap();
        let out =
            run_command_with_root("for x in ..; do cd $x; done", None, Some(3000), Some(&cwd))
                .await
                .unwrap();
        assert_ne!(out.exit_code, 0, "{}", out.stdout);
        assert!(out.stderr.contains("--root"), "{}", out.stderr);
    }
}
