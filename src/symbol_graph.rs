use crate::diff_parser::FileDiff;
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

static CALL_REGEX: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"([a-zA-Z0-9_]{3,})\s*\(").unwrap());

#[allow(dead_code)]
static IMPORT_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)(?:use\s+|import\s+(?:\{[^}]*\}|\*|\w+)\s+from\s+['\x22]|from\s+[\w.]+\s+import\s+)([\w:]+)").unwrap()
});

/// Symbol wyodrębniony z kodu (funkcja, struktura, metoda, interfejs)
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SymbolDef {
    pub name: String,
    pub file_path: String,
    pub kind: SymbolKind,
    pub is_modified_in_pr: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum SymbolKind {
    Function,
    Struct,
    Class,
    Trait,
    Interface,
    Unknown,
}

/// Odwołanie / wywołanie symbolu w innym pliku (Caller / Reference)
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SymbolCaller {
    pub symbol_name: String,
    pub caller_file: String,
    pub line_number: usize,
    pub call_snippet: String,
}

/// Graf symboli repozytorium i powiązań międzyplikowych (Cross-File Symbol Graph)
#[derive(Debug, Clone, Default)]
pub struct SymbolGraph {
    /// Definicje symboli: symbol_name -> lista definicji (może być przeciążenie lub w różnych modułach)
    pub definitions: HashMap<String, Vec<SymbolDef>>,
    /// Wywołania symboli spoza zmodyfikowanych linii: symbol_name -> lista wywołujących
    pub callers: HashMap<String, Vec<SymbolCaller>>,
}

impl SymbolGraph {
    pub fn new() -> Self {
        Self::default()
    }

    /// Buduje graf symboli na podstawie diffa PR-a oraz opcjonalnej zawartości pozostałych plików repozytorium
    pub fn build(
        diff_files: &[FileDiff],
        cached_repo_files: Option<&HashMap<String, String>>,
    ) -> Self {
        let mut graph = Self::new();
        let mut modified_symbol_names = HashSet::new();

        // 1. Ekstrakcja symboli zmodyfikowanych w diffie
        for file in diff_files {
            let extracted = crate::ast_engine::AstEngine::extract_modified_symbols(file);
            for sym_name in extracted {
                modified_symbol_names.insert(sym_name.clone());
                graph
                    .definitions
                    .entry(sym_name.clone())
                    .or_default()
                    .push(SymbolDef {
                        name: sym_name,
                        file_path: file.new_path.clone(),
                        kind: SymbolKind::Function,
                        is_modified_in_pr: true,
                    });
            }
        }

        // 2. Jeśli mamy dostęp do plików repozytorium (z lokalnego dysku lub pamięci cache),
        // przeskanuj je w poszukiwaniu wywołujących (Callers) dla zmodyfikowanych symboli
        if let Some(repo_files) = cached_repo_files {
            for (path, content) in repo_files {
                let is_diff_file = diff_files.iter().any(|d| d.new_path == *path);
                // Szukamy wywołań w plikach spoza diffa lub w innych modułach
                for (line_idx, line) in content.lines().enumerate() {
                    let line_trimmed = line.trim();
                    if line_trimmed.starts_with("//")
                        || line_trimmed.starts_with('#')
                        || line_trimmed.is_empty()
                    {
                        continue;
                    }

                    for caps in CALL_REGEX.captures_iter(line) {
                        let called = &caps[1];
                        if modified_symbol_names.contains(called) {
                            // Unikaj samowywołań w tej samej definicji
                            if !is_diff_file || !line.contains(&format!("fn {}", called)) {
                                graph.callers.entry(called.to_string()).or_default().push(
                                    SymbolCaller {
                                        symbol_name: called.to_string(),
                                        caller_file: path.clone(),
                                        line_number: line_idx + 1,
                                        call_snippet: line_trimmed.chars().take(120).collect(),
                                    },
                                );
                            }
                        }
                    }
                }
            }
        }

        graph
    }

    /// Skanuje lokalne pliki repozytorium na dysku w poszukiwaniu wywołań zmodyfikowanych symboli
    pub async fn scan_local_workspace_callers(
        &mut self,
        root_dir: &std::path::Path,
        modified_symbols: &[String],
    ) {
        if modified_symbols.is_empty() {
            return;
        }

        let symbol_set: HashSet<String> = modified_symbols.iter().cloned().collect();
        let mut files_to_scan = Vec::new();

        // Rekurencyjne zebranie plików kodu (Rust, TS, JS, Python, Go)
        let mut dirs = vec![root_dir.to_path_buf()];
        while let Some(dir) = dirs.pop() {
            if let Ok(mut entries) = tokio::fs::read_dir(&dir).await {
                while let Ok(Some(entry)) = entries.next_entry().await {
                    let p = entry.path();
                    let file_name = p.file_name().and_then(|n| n.to_str()).unwrap_or("");
                    if file_name.starts_with('.')
                        || file_name == "target"
                        || file_name == "node_modules"
                        || file_name == "vendor"
                    {
                        continue;
                    }
                    if let Ok(ft) = entry.file_type().await {
                        if ft.is_dir() {
                            dirs.push(p);
                        } else if ft.is_file()
                            && p.extension().is_some_and(|ext| {
                                ext == "rs"
                                    || ext == "ts"
                                    || ext == "js"
                                    || ext == "py"
                                    || ext == "go"
                            })
                        {
                            files_to_scan.push(p);
                        }
                    }
                }
            }
        }

        for path in files_to_scan {
            if let Ok(content) = tokio::fs::read_to_string(&path).await {
                let relative_path = path
                    .strip_prefix(root_dir)
                    .unwrap_or(&path)
                    .to_string_lossy()
                    .to_string();
                for (line_idx, line) in content.lines().enumerate() {
                    let trimmed = line.trim();
                    if trimmed.starts_with("//") || trimmed.starts_with('#') || trimmed.is_empty() {
                        continue;
                    }
                    for caps in CALL_REGEX.captures_iter(line) {
                        let called = &caps[1];
                        if symbol_set.contains(called) {
                            self.callers.entry(called.to_string()).or_default().push(
                                SymbolCaller {
                                    symbol_name: called.to_string(),
                                    caller_file: relative_path.clone(),
                                    line_number: line_idx + 1,
                                    call_snippet: trimmed.chars().take(120).collect(),
                                },
                            );
                        }
                    }
                }
            }
        }
    }

    /// Formatuje podsumowanie wpływu międzyplikowego (Cross-File Blast Radius) do promptu LLM
    pub fn format_cross_file_impact_prompt(&self) -> String {
        if self.callers.is_empty() {
            return String::new();
        }

        let mut output = String::new();
        output.push_str("\n### 🔗 CROSS-FILE CONTEXT (callers of the modified symbols):\n");
        output.push_str("The following modified symbols are called from other files in the repository; check that signature or type changes do not break the callers:\n");

        for (sym, callers) in &self.callers {
            let unique_callers: HashMap<String, usize> =
                callers.iter().fold(HashMap::new(), |mut acc, c| {
                    *acc.entry(c.caller_file.clone()).or_insert(0) += 1;
                    acc
                });

            output.push_str(&format!(
                "• Symbol `{}` is called from {} external location(s):\n",
                sym,
                callers.len()
            ));
            for (file, count) in unique_callers.iter().take(5) {
                output.push_str(&format!("  - `{}` ({} call(s))\n", file, count));
            }
            if !callers.is_empty() {
                let example = &callers[0];
                output.push_str(&format!(
                    "  - Example call at `{}:{}`: `{}`\n",
                    example.caller_file, example.line_number, example.call_snippet
                ));
            }
        }

        output
    }

    /// Generuje krawędzie Mermaid dla powiązań międzyplikowych
    pub fn generate_mermaid_cross_file_edges(&self) -> Vec<String> {
        let mut edges = Vec::new();
        for (sym, callers) in &self.callers {
            for caller in callers.iter().take(4) {
                let clean_sym = sym.replace(':', "_");
                let clean_caller = caller.caller_file.replace(['/', '.', '-'], "_");
                edges.push(format!(
                    "    {}[\"{}\"] -.->|calls| {}[\"{}\"]",
                    clean_caller, caller.caller_file, clean_sym, sym
                ));
            }
        }
        edges
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_symbol_graph_cross_file_callers() {
        let mut diff_files = Vec::new();
        let hunk = crate::diff_parser::DiffHunk {
            old_start: 1,
            old_lines: 5,
            new_start: 1,
            new_lines: 5,
            header_comment: "pub fn decode_stream(opts: &Options)".to_string(),
            lines: vec![crate::diff_parser::DiffLine {
                origin: '+',
                old_lineno: None,
                new_lineno: Some(2),
                content: "+pub fn decode_stream(opts: &Options) -> Result<()> {".to_string(),
            }],
        };
        diff_files.push(FileDiff {
            old_path: "src/decode.rs".to_string(),
            new_path: "src/decode.rs".to_string(),
            is_deleted: false,
            is_new: false,
            hunks: vec![hunk],
        });

        let mut repo_files = HashMap::new();
        repo_files.insert(
            "src/main.rs".to_string(),
            "fn main() {\n    let res = decode_stream(&options);\n    println!(\"{:?}\", res);\n}"
                .to_string(),
        );
        repo_files.insert(
            "tests/test_cli.rs".to_string(),
            "#[test]\nfn test_run() {\n    decode_stream(&opts).unwrap();\n}".to_string(),
        );

        let graph = SymbolGraph::build(&diff_files, Some(&repo_files));
        assert!(graph.definitions.contains_key("decode_stream"));
        assert!(graph.callers.contains_key("decode_stream"));

        let callers = graph.callers.get("decode_stream").unwrap();
        assert_eq!(callers.len(), 2);
        assert!(callers.iter().any(|c| c.caller_file == "src/main.rs"));
        assert!(callers.iter().any(|c| c.caller_file == "tests/test_cli.rs"));

        let prompt_snippet = graph.format_cross_file_impact_prompt();
        assert!(prompt_snippet.contains("decode_stream"));
        assert!(prompt_snippet.contains("src/main.rs"));
    }
}
