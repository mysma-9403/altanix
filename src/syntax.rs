//! Real parsers for the analyzers (tree-sitter), stage 1 of replacing the
//! regex heuristics.
//!
//! With the opt-in `ast` cargo feature the grammars are compiled in and this
//! module answers two questions the rest of the engine needs: "does this file
//! parse?" ([`syntax_errors`]) and "where are the functions?"
//! ([`function_spans`]). Without the feature those queries return `None`, so
//! callers compile either way and fall back to their heuristics.
//! [`language_for_path`] and the data types are always available.

use serde::Serialize;
use std::fmt;
use std::path::Path;

/// Programming language of a source file, as far as a grammar may exist for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Lang {
    Rust,
    Python,
    JavaScript,
    TypeScript,
    Tsx,
    Go,
    Java,
    CSharp,
    Php,
    Ruby,
    Cpp,
    C,
    Kotlin,
}

impl Lang {
    /// Every language this module knows about, grammar or not.
    pub const ALL: [Lang; 13] = [
        Lang::Rust,
        Lang::Python,
        Lang::JavaScript,
        Lang::TypeScript,
        Lang::Tsx,
        Lang::Go,
        Lang::Java,
        Lang::CSharp,
        Lang::Php,
        Lang::Ruby,
        Lang::Cpp,
        Lang::C,
        Lang::Kotlin,
    ];

    /// Lower-case identifier used in reports and logs (matches the serde form).
    pub fn name(self) -> &'static str {
        match self {
            Lang::Rust => "rust",
            Lang::Python => "python",
            Lang::JavaScript => "javascript",
            Lang::TypeScript => "typescript",
            Lang::Tsx => "tsx",
            Lang::Go => "go",
            Lang::Java => "java",
            Lang::CSharp => "csharp",
            Lang::Php => "php",
            Lang::Ruby => "ruby",
            Lang::Cpp => "cpp",
            Lang::C => "c",
            Lang::Kotlin => "kotlin",
        }
    }
}

impl fmt::Display for Lang {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// Language from a path's extension (rs, py, js/mjs/cjs/jsx, ts/mts/cts, tsx,
/// go, java, cs, php, rb, cpp/cc/cxx/hpp/hh, c/h, kt/kts). Case-insensitive.
pub fn language_for_path(path: &str) -> Option<Lang> {
    let extension = Path::new(path).extension()?.to_str()?.to_ascii_lowercase();
    let lang = match extension.as_str() {
        "rs" => Lang::Rust,
        "py" => Lang::Python,
        "js" | "mjs" | "cjs" | "jsx" => Lang::JavaScript,
        "ts" | "mts" | "cts" => Lang::TypeScript,
        "tsx" => Lang::Tsx,
        "go" => Lang::Go,
        "java" => Lang::Java,
        "cs" => Lang::CSharp,
        "php" => Lang::Php,
        "rb" => Lang::Ruby,
        "cpp" | "cc" | "cxx" | "hpp" | "hh" => Lang::Cpp,
        "c" | "h" => Lang::C,
        "kt" | "kts" => Lang::Kotlin,
        _ => return None,
    };
    Some(lang)
}

/// A place where the parser could not make sense of the source.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SyntaxIssue {
    /// 1-based line.
    pub line: usize,
    /// 1-based byte column within the line.
    pub column: usize,
    pub kind: IssueKind,
    /// Short human-readable description, e.g. "missing `}`" or "unexpected `)`".
    pub message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum IssueKind {
    /// Unexpected input the parser had to skip (a tree-sitter `ERROR` node).
    Error,
    /// A token the parser had to invent to continue (a `MISSING` node).
    Missing,
}

/// A function or method definition (or bodiless declaration such as a trait or
/// interface signature), with a 1-based inclusive line range.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FunctionSpan {
    /// Declared name, or the binding an anonymous function is assigned to;
    /// `None` for unnamed closures and callbacks.
    pub name: Option<String>,
    pub start_line: usize,
    pub end_line: usize,
}

/// Parses `source` and returns every `ERROR` node and every `MISSING` node in
/// document order. An empty list means the file parsed cleanly.
///
/// Returns `None` when the `ast` feature is off, no grammar is compiled in for
/// `lang`, or the parser gave up on the input.
#[cfg(feature = "ast")]
pub fn syntax_errors(lang: Lang, source: &str) -> Option<Vec<SyntaxIssue>> {
    engine::syntax_errors(lang, source)
}

/// Function and method definitions in `source` in document order, nested ones
/// included (an inner function follows the outer one that contains it).
///
/// Returns `None` when the `ast` feature is off, no grammar is compiled in for
/// `lang`, or the parser gave up on the input.
#[cfg(feature = "ast")]
pub fn function_spans(lang: Lang, source: &str) -> Option<Vec<FunctionSpan>> {
    engine::function_spans(lang, source)
}

/// Languages with a compiled-in grammar that the linked tree-sitter core
/// accepts (empty when the `ast` feature is off).
#[cfg(feature = "ast")]
pub fn supported_languages() -> Vec<Lang> {
    Lang::ALL
        .into_iter()
        .filter(|lang| engine::parser_for(*lang).is_some())
        .collect()
}

/// Parses `source` and returns its syntax errors; always `None` without the
/// `ast` feature.
#[cfg(not(feature = "ast"))]
pub fn syntax_errors(_lang: Lang, _source: &str) -> Option<Vec<SyntaxIssue>> {
    None
}

/// Function and method definitions in `source`; always `None` without the
/// `ast` feature.
#[cfg(not(feature = "ast"))]
pub fn function_spans(_lang: Lang, _source: &str) -> Option<Vec<FunctionSpan>> {
    None
}

/// Languages with a compiled-in grammar; always empty without the `ast` feature.
#[cfg(not(feature = "ast"))]
pub fn supported_languages() -> Vec<Lang> {
    Vec::new()
}

#[cfg(feature = "ast")]
mod engine {
    use super::{FunctionSpan, IssueKind, Lang, SyntaxIssue};
    use tree_sitter::{Language, Node, Parser, Tree};

    fn grammar(lang: Lang) -> Language {
        match lang {
            Lang::Rust => tree_sitter_rust::LANGUAGE.into(),
            Lang::Python => tree_sitter_python::LANGUAGE.into(),
            Lang::JavaScript => tree_sitter_javascript::LANGUAGE.into(),
            Lang::TypeScript => tree_sitter_typescript::LANGUAGE_TYPESCRIPT.into(),
            Lang::Tsx => tree_sitter_typescript::LANGUAGE_TSX.into(),
            Lang::Go => tree_sitter_go::LANGUAGE.into(),
            Lang::Java => tree_sitter_java::LANGUAGE.into(),
            Lang::CSharp => tree_sitter_c_sharp::LANGUAGE.into(),
            Lang::Php => tree_sitter_php::LANGUAGE_PHP.into(),
            Lang::Ruby => tree_sitter_ruby::LANGUAGE.into(),
            Lang::Cpp => tree_sitter_cpp::LANGUAGE.into(),
            Lang::C => tree_sitter_c::LANGUAGE.into(),
            Lang::Kotlin => tree_sitter_kotlin_ng::LANGUAGE.into(),
        }
    }

    /// A parser configured for `lang`, or `None` when the grammar's ABI is not
    /// accepted by the linked core (a build problem, logged once per call).
    pub(super) fn parser_for(lang: Lang) -> Option<Parser> {
        let mut parser = Parser::new();
        match parser.set_language(&grammar(lang)) {
            Ok(()) => Some(parser),
            Err(error) => {
                tracing::debug!(lang = lang.name(), %error, "tree-sitter grammar rejected by core");
                None
            }
        }
    }

    fn parse(lang: Lang, source: &str) -> Option<Tree> {
        parser_for(lang)?.parse(source, None)
    }

    /// Visits every node in document order (pre-order) without recursion.
    fn walk(tree: &Tree, mut visit: impl FnMut(Node<'_>)) {
        let mut cursor = tree.walk();
        loop {
            visit(cursor.node());
            if cursor.goto_first_child() {
                continue;
            }
            while !cursor.goto_next_sibling() {
                if !cursor.goto_parent() {
                    return;
                }
            }
        }
    }

    fn node_text<'a>(node: Node<'_>, source: &'a str) -> &'a str {
        source.get(node.byte_range()).unwrap_or("")
    }

    pub(super) fn syntax_errors(lang: Lang, source: &str) -> Option<Vec<SyntaxIssue>> {
        let tree = parse(lang, source)?;
        let mut issues = Vec::new();
        walk(&tree, |node| {
            let (kind, message) = if node.is_missing() {
                (IssueKind::Missing, missing_message(node))
            } else if node.is_error() {
                (IssueKind::Error, error_message(node, source))
            } else {
                return;
            };
            let (line, column) = position(node, source);
            issues.push(SyntaxIssue {
                line,
                column,
                kind,
                message,
            });
        });
        if issues.is_empty() && tree.root_node().has_error() {
            // Sanity net: the tree claims an error that no visible node carries.
            issues.push(SyntaxIssue {
                line: 1,
                column: 1,
                kind: IssueKind::Error,
                message: "syntax error (location unknown)".to_string(),
            });
        }
        Some(issues)
    }

    /// 1-based line and byte column where `node` starts. A zero-width node in
    /// the trailing whitespace (the usual "missing `}`" at end of file) is
    /// anchored to the end of the last non-blank line so it stays on a real line.
    fn position(node: Node<'_>, source: &str) -> (usize, usize) {
        let content = source.trim_end();
        if node.start_byte() == node.end_byte() && node.start_byte() >= content.len() {
            let last_line = content.rsplit('\n').next().unwrap_or("");
            return (content.matches('\n').count() + 1, last_line.len() + 1);
        }
        let start = node.start_position();
        (start.row + 1, start.column + 1)
    }

    fn missing_message(node: Node<'_>) -> String {
        let kind = node.kind();
        if node.is_named() {
            format!("missing {kind}")
        } else {
            format!("missing `{kind}`")
        }
    }

    fn error_message(node: Node<'_>, source: &str) -> String {
        let text = node_text(node, source);
        let Some(first_line) = text.lines().map(str::trim).find(|line| !line.is_empty()) else {
            return "syntax error".to_string();
        };
        let snippet = truncate(first_line, 60);
        let lines = text.lines().count();
        if lines > 1 {
            // Recovery swallowed a whole region (typically an unterminated block).
            format!("could not parse {lines} lines starting at `{snippet}`")
        } else {
            format!("unexpected `{snippet}`")
        }
    }

    fn truncate(text: &str, max_chars: usize) -> String {
        match text.char_indices().nth(max_chars) {
            Some((cut, _)) => format!("{}\u{2026}", &text[..cut]),
            None => text.to_string(),
        }
    }

    pub(super) fn function_spans(lang: Lang, source: &str) -> Option<Vec<FunctionSpan>> {
        let tree = parse(lang, source)?;
        let kinds = function_kinds(lang);
        let mut spans = Vec::new();
        walk(&tree, |node| {
            if !kinds.contains(&node.kind()) {
                return;
            }
            let (start_line, end_line) = line_range(node);
            spans.push(FunctionSpan {
                name: function_name(lang, node, source),
                start_line,
                end_line,
            });
        });
        Some(spans)
    }

    /// 1-based inclusive line range; a node that ends right after a newline
    /// ends on the previous line.
    fn line_range(node: Node<'_>) -> (usize, usize) {
        let start_line = node.start_position().row + 1;
        let end = node.end_position();
        let mut end_line = end.row + 1;
        if end.column == 0 && end_line > start_line {
            end_line -= 1;
        }
        (start_line, end_line)
    }

    /// Node kinds that define (or declare) a function or method per grammar.
    fn function_kinds(lang: Lang) -> &'static [&'static str] {
        match lang {
            Lang::Rust => &["function_item", "function_signature_item"],
            Lang::Python => &["function_definition"],
            Lang::JavaScript => &[
                "function_declaration",
                "generator_function_declaration",
                "method_definition",
                "function_expression",
                "generator_function",
                "arrow_function",
            ],
            Lang::TypeScript | Lang::Tsx => &[
                "function_declaration",
                "generator_function_declaration",
                "method_definition",
                "function_expression",
                "generator_function",
                "arrow_function",
                "function_signature",
                "method_signature",
                "abstract_method_signature",
            ],
            Lang::Go => &[
                "function_declaration",
                "method_declaration",
                "method_elem",
                "func_literal",
            ],
            Lang::Java => &[
                "method_declaration",
                "constructor_declaration",
                "compact_constructor_declaration",
            ],
            Lang::CSharp => &[
                "method_declaration",
                "constructor_declaration",
                "destructor_declaration",
                "operator_declaration",
                "conversion_operator_declaration",
                "local_function_statement",
            ],
            Lang::Php => &[
                "function_definition",
                "method_declaration",
                "anonymous_function",
                "arrow_function",
            ],
            Lang::Ruby => &["method", "singleton_method"],
            Lang::Cpp | Lang::C => &["function_definition"],
            Lang::Kotlin => &[
                "function_declaration",
                "secondary_constructor",
                "anonymous_function",
            ],
        }
    }

    fn function_name(lang: Lang, node: Node<'_>, source: &str) -> Option<String> {
        match lang {
            Lang::C | Lang::Cpp => c_function_name(node, source),
            Lang::CSharp => csharp_function_name(node, source),
            Lang::Ruby => ruby_method_name(node, source),
            Lang::Go => own_name(node, source).or_else(|| go_literal_name(node, source)),
            _ => own_name(node, source).or_else(|| name_from_parent(node, source)),
        }
    }

    fn own_name(node: Node<'_>, source: &str) -> Option<String> {
        field_text(node, "name", source)
    }

    fn field_text(node: Node<'_>, field: &str, source: &str) -> Option<String> {
        node.child_by_field_name(field)
            .map(|child| node_text(child, source).to_string())
    }

    /// Names an anonymous function after the binding it is assigned to:
    /// `const f = () => {}`, `{ key: function () {} }`, `obj.f = function () {}`,
    /// `$f = function () {}`, class fields such as `handle = () => {}`.
    fn name_from_parent(node: Node<'_>, source: &str) -> Option<String> {
        let parent = node.parent()?;
        let field = match parent.kind() {
            "variable_declarator" | "public_field_definition" => "name",
            "field_definition" => "property",
            "pair" => "key",
            "assignment_expression" => "left",
            _ => return None,
        };
        field_text(parent, field, source)
    }

    /// Go closures bound to a single name: `f := func() {}`, `var f = func() {}`,
    /// `f = func() {}`. Multi-value bindings stay anonymous.
    fn go_literal_name(node: Node<'_>, source: &str) -> Option<String> {
        let values = node.parent()?;
        if values.kind() != "expression_list" || values.named_child_count() != 1 {
            return None;
        }
        let declaration = values.parent()?;
        match declaration.kind() {
            "short_var_declaration" | "assignment_statement" => {
                let names = declaration.child_by_field_name("left")?;
                if names.named_child_count() != 1 {
                    return None;
                }
                Some(node_text(names.named_child(0)?, source).to_string())
            }
            "var_spec" => own_name(declaration, source),
            _ => None,
        }
    }

    /// C and C++ keep the name inside a declarator chain: `static char *f(int)`
    /// is `function_definition → pointer_declarator → function_declarator →
    /// identifier`; C++ adds reference, parenthesized and attributed wrappers,
    /// qualified names (`A::f`), destructors, operators and conversions.
    fn c_function_name(node: Node<'_>, source: &str) -> Option<String> {
        let mut declarator = node.child_by_field_name("declarator")?;
        loop {
            match declarator.kind() {
                "function_declarator" => return field_text(declarator, "declarator", source),
                "operator_cast" => {
                    return field_text(declarator, "type", source)
                        .map(|target| format!("operator {target}"));
                }
                "pointer_declarator"
                | "reference_declarator"
                | "parenthesized_declarator"
                | "attributed_declarator" => declarator = inner_declarator(declarator)?,
                _ => return None,
            }
        }
    }

    fn inner_declarator(node: Node<'_>) -> Option<Node<'_>> {
        if let Some(inner) = node.child_by_field_name("declarator") {
            return Some(inner);
        }
        (0..node.named_child_count())
            .filter_map(|index| node.named_child(index))
            .find(|child| child.kind() != "attribute_declaration")
    }

    fn csharp_function_name(node: Node<'_>, source: &str) -> Option<String> {
        match node.kind() {
            "destructor_declaration" => own_name(node, source).map(|name| format!("~{name}")),
            "operator_declaration" => {
                field_text(node, "operator", source).map(|op| format!("operator {op}"))
            }
            "conversion_operator_declaration" => {
                field_text(node, "type", source).map(|target| format!("operator {target}"))
            }
            _ => own_name(node, source),
        }
    }

    /// `def self.build` is reported as `self.build`.
    fn ruby_method_name(node: Node<'_>, source: &str) -> Option<String> {
        let name = own_name(node, source)?;
        Some(match field_text(node, "object", source) {
            Some(object) => format!("{object}.{name}"),
            None => name,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_extensions_to_languages() {
        let cases = [
            ("src/main.rs", Lang::Rust),
            ("app.py", Lang::Python),
            ("a.js", Lang::JavaScript),
            ("a.mjs", Lang::JavaScript),
            ("a.cjs", Lang::JavaScript),
            ("a.jsx", Lang::JavaScript),
            ("a.ts", Lang::TypeScript),
            ("types.d.ts", Lang::TypeScript),
            ("a.mts", Lang::TypeScript),
            ("a.cts", Lang::TypeScript),
            ("App.tsx", Lang::Tsx),
            ("main.go", Lang::Go),
            ("Main.java", Lang::Java),
            ("Program.cs", Lang::CSharp),
            ("index.php", Lang::Php),
            ("app.rb", Lang::Ruby),
            ("a.cpp", Lang::Cpp),
            ("a.cc", Lang::Cpp),
            ("a.cxx", Lang::Cpp),
            ("a.hpp", Lang::Cpp),
            ("a.hh", Lang::Cpp),
            ("a.c", Lang::C),
            ("a.h", Lang::C),
            ("Main.kt", Lang::Kotlin),
            ("build.gradle.kts", Lang::Kotlin),
            ("UPPER.RS", Lang::Rust),
            ("dir\\win.py", Lang::Python),
        ];
        for (path, lang) in cases {
            assert_eq!(language_for_path(path), Some(lang), "{path}");
        }
        for path in [
            "README.md",
            "Makefile",
            ".bashrc",
            "Cargo.lock",
            "",
            "noext.",
        ] {
            assert_eq!(language_for_path(path), None, "{path}");
        }
    }

    #[test]
    fn lang_names_are_lowercase_and_match_serde() {
        for lang in Lang::ALL {
            let json = serde_json::to_string(&lang).unwrap();
            assert_eq!(json, format!("\"{}\"", lang.name()));
            assert_eq!(lang.to_string(), lang.name());
        }
        assert_eq!(Lang::CSharp.name(), "csharp");
        assert_eq!(Lang::JavaScript.name(), "javascript");
    }

    #[test]
    fn supported_languages_follow_the_feature_flag() {
        assert_eq!(supported_languages().is_empty(), !cfg!(feature = "ast"));
        if !cfg!(feature = "ast") {
            assert_eq!(syntax_errors(Lang::Rust, "fn main() {}"), None);
            assert_eq!(function_spans(Lang::Rust, "fn main() {}"), None);
        }
    }
}

#[cfg(all(test, feature = "ast"))]
mod ast_tests {
    use super::*;

    fn issues(lang: Lang, source: &str) -> Vec<SyntaxIssue> {
        syntax_errors(lang, source).unwrap_or_else(|| panic!("{lang}: grammar compiled in"))
    }

    fn assert_clean(lang: Lang, source: &str) {
        let found = issues(lang, source);
        assert!(found.is_empty(), "{lang}: unexpected issues {found:?}");
    }

    /// The broken snippet must yield at least one issue, every issue must sit
    /// on a real line, and one must be on the line of the mistake (or the one
    /// after it: recovery may only notice at the next token).
    fn assert_broken(lang: Lang, source: &str, broken_line: usize) {
        let found = issues(lang, source);
        assert!(!found.is_empty(), "{lang}: expected a syntax error");
        let lines = source.lines().count();
        for issue in &found {
            assert!(
                (1..=lines).contains(&issue.line) && issue.column >= 1,
                "{lang}: implausible position {issue:?}"
            );
        }
        assert!(
            found
                .iter()
                .any(|issue| (broken_line..=broken_line + 1).contains(&issue.line)),
            "{lang}: no issue near line {broken_line}: {found:?}"
        );
    }

    fn spans(lang: Lang, source: &str) -> Vec<String> {
        function_spans(lang, source)
            .unwrap_or_else(|| panic!("{lang}: grammar compiled in"))
            .iter()
            .map(|span| {
                format!(
                    "{}:{}-{}",
                    span.name.as_deref().unwrap_or("<anonymous>"),
                    span.start_line,
                    span.end_line
                )
            })
            .collect()
    }

    #[test]
    fn every_language_has_a_working_grammar() {
        assert_eq!(supported_languages(), Lang::ALL.to_vec());
    }

    #[test]
    fn rust_errors() {
        assert_clean(
            Lang::Rust,
            "pub fn add(a: i32, b: i32) -> i32 {\n    a + b\n}\n",
        );
        assert_broken(Lang::Rust, "fn main() {\n    let x = (1 + 2;\n}\n", 2);
    }

    #[test]
    fn missing_brace_at_end_of_file_is_anchored_to_the_last_line() {
        // The MISSING `}` sits past the trailing newlines (row 3); it is
        // reported at the end of the last line that has code.
        for (lang, source) in [
            (Lang::JavaScript, "function f() {\n  return 1;\n\n"),
            (Lang::JavaScript, "function f() {\n  return 1;"),
            (Lang::C, "int f(void) {\n  return 1;\n"),
        ] {
            let found = issues(lang, source);
            assert_eq!(
                found,
                [SyntaxIssue {
                    line: 2,
                    column: 12,
                    kind: IssueKind::Missing,
                    message: "missing `}`".to_string(),
                }],
                "{lang} {source:?}"
            );
        }
    }

    #[test]
    fn unparsable_tail_is_reported_where_it_starts() {
        // tree-sitter-rust wraps the whole unterminated item in one ERROR node.
        let found = issues(Lang::Rust, "fn main() {\n    let x = 1;\n\n");
        assert_eq!(
            found,
            [SyntaxIssue {
                line: 1,
                column: 1,
                kind: IssueKind::Error,
                message: "could not parse 2 lines starting at `fn main() {`".to_string(),
            }]
        );
        let found = issues(Lang::Rust, "fn main() {\n    foo(1, 2;\n}\n");
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(
            (found[0].line, found[0].column, found[0].kind),
            (2, 13, IssueKind::Missing)
        );
        assert_eq!(found[0].message, "missing `)`");
    }

    #[test]
    fn error_messages_quote_the_unexpected_input() {
        let found = issues(Lang::JavaScript, "let x = 1;\n)\nlet y = 2;\n");
        let error = found
            .iter()
            .find(|issue| issue.kind == IssueKind::Error)
            .unwrap_or_else(|| panic!("{found:?}"));
        assert_eq!(error.line, 2);
        assert_eq!(error.column, 1);
        assert_eq!(error.message, "unexpected `)`");
    }

    #[test]
    fn python_errors() {
        assert_clean(Lang::Python, "def add(a, b):\n    return a + b\n");
        assert_broken(Lang::Python, "def add(a, b:\n    return a + b\n", 1);
    }

    #[test]
    fn javascript_errors() {
        assert_clean(
            Lang::JavaScript,
            "function add(a, b) {\n  return a + b;\n}\n",
        );
        assert_broken(
            Lang::JavaScript,
            "function add(a, b {\n  return a + b;\n}\n",
            1,
        );
    }

    #[test]
    fn typescript_errors() {
        assert_clean(
            Lang::TypeScript,
            "function add(a: number, b: number): number {\n  return a + b;\n}\n",
        );
        assert_broken(
            Lang::TypeScript,
            "function add(a: number, b: number): number {\n  return (a + b;\n}\n",
            2,
        );
    }

    #[test]
    fn tsx_errors() {
        assert_clean(
            Lang::Tsx,
            "const App = (props: { name: string }) => <div>{props.name}</div>;\n",
        );
        assert_broken(Lang::Tsx, "const App = () => (<div>hi</div>;\n", 1);
    }

    #[test]
    fn go_errors() {
        assert_clean(
            Lang::Go,
            "package main\n\nfunc add(a int, b int) int {\n\treturn a + b\n}\n",
        );
        assert_broken(
            Lang::Go,
            "package main\n\nfunc add(a int, b int) int {\n\treturn (a + b\n}\n",
            4,
        );
    }

    #[test]
    fn java_errors() {
        assert_clean(
            Lang::Java,
            "class A {\n    int add(int a, int b) {\n        return a + b;\n    }\n}\n",
        );
        assert_broken(
            Lang::Java,
            "class A {\n    int add(int a, int b {\n        return a + b;\n    }\n}\n",
            2,
        );
    }

    #[test]
    fn csharp_errors() {
        assert_clean(
            Lang::CSharp,
            "class A {\n    int Add(int a, int b) {\n        return a + b;\n    }\n}\n",
        );
        assert_broken(
            Lang::CSharp,
            "class A {\n    int Add(int a, int b) {\n        return (a + b;\n    }\n}\n",
            3,
        );
    }

    #[test]
    fn php_errors() {
        assert_clean(
            Lang::Php,
            "<?php\nfunction add($a, $b) {\n    return $a + $b;\n}\n",
        );
        assert_broken(
            Lang::Php,
            "<?php\nfunction add($a, $b {\n    return $a + $b;\n}\n",
            2,
        );
    }

    #[test]
    fn ruby_errors() {
        assert_clean(Lang::Ruby, "def add(a, b)\n  a + b\nend\n");
        assert_broken(Lang::Ruby, "def add(a, b)\n  (a + b\nend\n", 2);
    }

    #[test]
    fn cpp_errors() {
        assert_clean(Lang::Cpp, "int add(int a, int b) {\n    return a + b;\n}\n");
        assert_broken(
            Lang::Cpp,
            "int add(int a, int b {\n    return a + b;\n}\n",
            1,
        );
    }

    #[test]
    fn c_errors() {
        assert_clean(Lang::C, "int add(int a, int b) {\n    return a + b;\n}\n");
        assert_broken(
            Lang::C,
            "int add(int a, int b) {\n    return (a + b;\n}\n",
            2,
        );
    }

    #[test]
    fn kotlin_errors() {
        assert_clean(
            Lang::Kotlin,
            "fun add(a: Int, b: Int): Int {\n    return a + b\n}\n",
        );
        assert_broken(
            Lang::Kotlin,
            "fun add(a: Int, b: Int): Int {\n    return (a + b\n}\n",
            2,
        );
    }

    #[test]
    fn rust_spans() {
        let source = "\
fn outer() {
    fn inner() {}
}

impl Foo {
    pub async fn method(&self) -> u8 {
        1
    }
}
trait T {
    fn sig(&self);
}
";
        assert_eq!(
            spans(Lang::Rust, source),
            ["outer:1-3", "inner:2-2", "method:6-8", "sig:11-11"]
        );
    }

    #[test]
    fn python_spans() {
        let source = "\
def outer():
    def inner():
        pass
    return inner

class A:
    @staticmethod
    def method(x):
        return x
";
        assert_eq!(
            spans(Lang::Python, source),
            ["outer:1-4", "inner:2-3", "method:8-9"]
        );
    }

    #[test]
    fn javascript_spans() {
        let source = "\
function outer() {
  const inner = () => 1;
  return inner;
}
class A {
  method() {
    return 1;
  }
  handler = async () => {};
}
const named = function () {};
module.exports.run = function () {
  return 2;
};
const obj = { helper() {}, cb: (x) => x };
items.forEach(function (item) {});
";
        assert_eq!(
            spans(Lang::JavaScript, source),
            [
                "outer:1-4",
                "inner:2-2",
                "method:6-8",
                "handler:9-9",
                "named:11-11",
                "module.exports.run:12-14",
                "helper:15-15",
                "cb:15-15",
                "<anonymous>:16-16",
            ]
        );
    }

    #[test]
    fn typescript_spans() {
        let source = "\
export function outer(a: number): number {
  const inner = (b: number): number => a + b;
  return inner(1);
}
class A {
  private method(): void {}
  handler = () => {};
}
interface I {
  sig(): void;
}
export function overloaded(a: string): void;
";
        assert_eq!(
            spans(Lang::TypeScript, source),
            [
                "outer:1-4",
                "inner:2-2",
                "method:6-6",
                "handler:7-7",
                "sig:10-10",
                "overloaded:12-12",
            ]
        );
    }

    #[test]
    fn tsx_spans() {
        let source = "\
export const App = () => {
  return <div />;
};
function Item() {
  return <li />;
}
";
        assert_eq!(spans(Lang::Tsx, source), ["App:1-3", "Item:4-6"]);
    }

    #[test]
    fn go_spans() {
        let source = "\
package main

func outer() {
	inner := func() {}
	inner()
	go func() {}()
}

type T struct{}

func (t T) Method() int {
	return 1
}

type I interface {
	Elem() int
}
";
        assert_eq!(
            spans(Lang::Go, source),
            [
                "outer:3-7",
                "inner:4-4",
                "<anonymous>:6-6",
                "Method:11-13",
                "Elem:16-16",
            ]
        );
    }

    #[test]
    fn java_spans() {
        let source = "\
class A {
    A() {}
    int method(int x) {
        return x;
    }
}
record P(int x) {
    P {}
}
";
        assert_eq!(spans(Lang::Java, source), ["A:2-2", "method:3-5", "P:8-8"]);
    }

    #[test]
    fn csharp_spans() {
        let source = "\
class A {
    public A() {}
    ~A() {}
    public int Method(int x) {
        int Local(int y) => y + 1;
        return Local(x);
    }
    public static A operator +(A a, A b) => a;
    public static implicit operator int(A a) => 1;
}
";
        assert_eq!(
            spans(Lang::CSharp, source),
            [
                "A:2-2",
                "~A:3-3",
                "Method:4-7",
                "Local:5-5",
                "operator +:8-8",
                "operator int:9-9",
            ]
        );
    }

    #[test]
    fn php_spans() {
        let source = "\
<?php
function outer() {
    $inner = function () {
        return 1;
    };
    return $inner();
}
class A {
    public function method() {}
}
$double = fn($x) => $x * 2;
";
        assert_eq!(
            spans(Lang::Php, source),
            ["outer:2-7", "$inner:3-5", "method:9-9", "$double:11-11"]
        );
    }

    #[test]
    fn ruby_spans() {
        let source = "\
def outer
  inner = 1
  inner
end
class A
  def method
    1
  end
  def self.build; end
end
";
        assert_eq!(
            spans(Lang::Ruby, source),
            ["outer:1-4", "method:6-8", "self.build:9-9"]
        );
    }

    #[test]
    fn cpp_spans() {
        let source = "\
namespace n {
int free_fn(int a) {
    return a;
}
class A {
public:
    int method() const { return 1; }
    ~A() {}
    operator int() const { return 0; }
};
int A::other() { return 2; }
char *ptr_fn() { return nullptr; }
bool operator==(const A &, const A &) { return true; }
}
";
        assert_eq!(
            spans(Lang::Cpp, source),
            [
                "free_fn:2-4",
                "method:7-7",
                "~A:8-8",
                "operator int:9-9",
                "A::other:11-11",
                "ptr_fn:12-12",
                "operator==:13-13",
            ]
        );
    }

    #[test]
    fn c_spans() {
        let source = "\
static int helper(int a) {
    return a;
}
int main(void) {
    return helper(1);
}
";
        assert_eq!(spans(Lang::C, source), ["helper:1-3", "main:4-6"]);
    }

    #[test]
    fn kotlin_spans() {
        let source = "\
fun outer(): Int {
    fun inner() = 1
    return inner()
}
class A {
    fun method() {}
}
";
        assert_eq!(
            spans(Lang::Kotlin, source),
            ["outer:1-4", "inner:2-2", "method:6-6"]
        );
    }

    #[test]
    fn function_spans_survive_syntax_errors() {
        let found = spans(Lang::Rust, "fn ok() {}\nfn broken( {\n");
        assert!(found.iter().any(|span| span == "ok:1-1"), "{found:?}");
    }
}
