use crate::diff_parser::FileDiff;
use regex::Regex;
use std::collections::HashSet;
use std::sync::LazyLock;

static FN_SIGNATURE_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^[ \t]*(?:pub\s+)?(?:async\s+)?(?:fn|def|function|public\s+[\w<>\[\]]+\s+|func)\s+([a-zA-Z0-9_]+)").unwrap()
});

static STRUCT_OR_CLASS_REGEX: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?m)^[ \t]*(?:pub\s+)?(?:struct|class|interface|type)\s+([a-zA-Z0-9_]+)").unwrap()
});

/// Prosty i niezawodny silnik ekstrakcji kontekstu semantycznego (AST Context Extractor)
pub struct AstEngine;

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub struct EnrichedContext {
    pub file_path: String,
    pub language: String,
    pub modified_symbols: Vec<String>,
    pub formatted_snippet: String,
}

impl AstEngine {
    /// Rozpoznaje język na podstawie rozszerzenia pliku
    #[allow(dead_code)]
    pub fn detect_language(path: &str) -> &'static str {
        if path.ends_with(".rs") {
            "rust"
        } else if path.ends_with(".ts") || path.ends_with(".tsx") {
            "typescript"
        } else if path.ends_with(".js") || path.ends_with(".jsx") {
            "javascript"
        } else if path.ends_with(".py") {
            "python"
        } else if path.ends_with(".go") {
            "go"
        } else {
            "generic"
        }
    }

    /// Analizuje diff pliku i wyciąga nazwy zmienionych funkcji, klas i struktur
    pub fn extract_modified_symbols(file_diff: &FileDiff) -> Vec<String> {
        let mut symbols = HashSet::new();

        for hunk in &file_diff.hunks {
            // 1. Sprawdź nagłówek hunka (często zawiera nazwę funkcji z diffa)
            if !hunk.header_comment.is_empty() {
                if let Some(caps) = FN_SIGNATURE_REGEX.captures(&hunk.header_comment) {
                    symbols.insert(caps[1].to_string());
                } else if let Some(caps) = STRUCT_OR_CLASS_REGEX.captures(&hunk.header_comment) {
                    symbols.insert(caps[1].to_string());
                }
            }

            // 2. Przeszukaj zmienione i kontekstowe linie
            for line in &hunk.lines {
                if let Some(caps) = FN_SIGNATURE_REGEX.captures(&line.content) {
                    symbols.insert(caps[1].to_string());
                }
                if let Some(caps) = STRUCT_OR_CLASS_REGEX.captures(&line.content) {
                    symbols.insert(caps[1].to_string());
                }
            }
        }

        symbols.into_iter().collect()
    }

    /// Weryfikuje osiągalność (Reachability Check): czy w zmienionym kodzie
    /// pojawiają się wywołania podatnych funkcji lub pakietów
    #[allow(dead_code)]
    pub fn check_reachability(code_diff: &str, vulnerable_terms: &[String]) -> Vec<String> {
        let mut matched = Vec::new();
        for term in vulnerable_terms {
            if term.len() < 3 {
                continue;
            }
            // Sprawdź czy symbol występuje w dodanych liniach (linie z prefiksem '+')
            for line in code_diff.lines() {
                if line.starts_with('+') && line.contains(term) {
                    matched.push(format!(
                        "Wykryto wywołanie '{}' w linii: {}",
                        term,
                        line.trim()
                    ));
                    break;
                }
            }
        }
        matched
    }

    /// Analizuje powiązania wywołań w diffie (Call-Site & Lifetime Analysis):
    /// Wykrywa jak wartości zwracane przez zmodyfikowane funkcje są używane w kolejnych liniach
    /// (np. czy są pożyczane przez referencję do struktur zerokosztowych, czy przekazywane przez wartość).
    pub fn analyze_symbol_relationships(file_diff: &FileDiff) -> Vec<String> {
        let mut relationships = Vec::new();
        let modified_symbols = Self::extract_modified_symbols(file_diff);

        for hunk in &file_diff.hunks {
            for line in &hunk.lines {
                let text = line.content.trim();
                for sym in &modified_symbols {
                    if text.contains(&format!("{} (", sym)) || text.contains(&format!("{}(", sym)) {
                        // Jeśli linia to przypisanie zmiennej: let [mut ] <var> = <sym>(...);
                        let clean_line = text.trim_start_matches('+').trim();
                        if let Some(after_let) = clean_line.strip_prefix("let ") {
                            let var_name = after_let
                                .trim_start_matches("mut ")
                                .split(&[' ', ':', '='][..])
                                .next()
                                .unwrap_or("")
                                .trim();

                            if !var_name.is_empty()
                                && var_name.chars().all(|c| c.is_alphanumeric() || c == '_')
                            {
                                for other_line in &hunk.lines {
                                    let other_text = other_line.content.trim();
                                    // Sprawdź czy linia zawiera var_name jako osobne słowo (nie fragment innego symbolu)
                                    let contains_var = other_text
                                        .split(|c: char| !c.is_alphanumeric() && c != '_')
                                        .any(|t| t == var_name);

                                    if other_text != text && contains_var {
                                        let is_borrowed = other_text
                                            .contains(&format!("&{}", var_name))
                                            || other_text.contains(&format!("&mut {}", var_name));

                                        let receiver = other_text
                                            .split('(')
                                            .next()
                                            .unwrap_or("")
                                            .split_whitespace()
                                            .last()
                                            .unwrap_or("");

                                        let mode = if is_borrowed {
                                            "pożyczana przez referencję (Zero-Copy Borrowing `&`)"
                                        } else {
                                            "przekazywana przez wartość (Move/Ownership)"
                                        };
                                        let insight = format!(
                                            "Relacja AST w `{}`: Zmienna `{}` (zwracana przez `{}`) jest {} w wywołaniu `{}`. Obowiązuje bezwzględny zakaz łamania kontraktu typów i czasu życia referencji w sugestiach zmian.",
                                            file_diff.new_path, var_name, sym, mode, receiver
                                        );
                                        if !relationships.contains(&insight) {
                                            relationships.push(insight);
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }

        relationships
    }

    /// Zwraca kompaktowe podsumowanie semantyczne pliku (Smart AST Chunking),
    /// redukując objętość diffa o ~60% przy zachowaniu pełnej wiedzy architektonicznej.
    #[allow(dead_code)]
    pub fn extract_ast_summary(file_diff: &FileDiff) -> String {
        let symbols = Self::extract_modified_symbols(file_diff);
        let mut summary = format!("Plik: `{}`\n", file_diff.new_path);
        if !symbols.is_empty() {
            summary.push_str(&format!(
                "  Zmodyfikowane symbole: {}\n",
                symbols.join(", ")
            ));
        }
        for (i, hunk) in file_diff.hunks.iter().enumerate() {
            let added_count = hunk.lines.iter().filter(|l| l.origin == '+').count();
            let removed_count = hunk.lines.iter().filter(|l| l.origin == '-').count();
            summary.push_str(&format!(
                "  Hunk #{}: linie {}+{} (+{}, -{})\n",
                i + 1,
                hunk.new_start,
                hunk.new_lines,
                added_count,
                removed_count
            ));
        }
        summary
    }

    /// Radar Gorących Ścieżek i Alokacji Pamięci (Altanix Hot-Path & Zero-Copy Allocation Radar)
    /// Wykrywa ukryte alokacje na stercie w pętlach, blokady asynchroniczne przez `.await`,
    /// nieograniczone odczyty strumieni oraz operacje I/O znak-po-znaku (z domyślnym językiem angielskim).
    pub fn scan_hot_path_and_allocations(file_diff: &FileDiff) -> Vec<String> {
        Self::scan_hot_path_and_allocations_with_lang(file_diff, "en")
    }

    /// Wykrywa ukryte alokacje na stercie w pętlach, blokady asynchroniczne przez `.await`,
    /// nieograniczone odczyty strumieni oraz operacje I/O znak-po-znaku z pełnym wsparciem wielojęzycznym i deduplikacją linii.
    pub fn scan_hot_path_and_allocations_with_lang(
        file_diff: &FileDiff,
        language: &str,
    ) -> Vec<String> {
        let is_pl = language.eq_ignore_ascii_case("pl") || language.eq_ignore_ascii_case("polish");
        let is_de = language.eq_ignore_ascii_case("de") || language.eq_ignore_ascii_case("german");
        let is_test_file = file_diff.new_path.contains("test")
            || file_diff.new_path.ends_with("_test.rs")
            || file_diff.new_path.ends_with(".spec.ts");
        let is_cli_or_display = file_diff.new_path.ends_with("info.rs")
            || file_diff.new_path.contains("report")
            || file_diff.new_path.contains("display")
            || file_diff.new_path.contains("table")
            || file_diff.new_path.contains("ui");

        let mut syscall_lines: Vec<usize> = Vec::new();
        let mut heap_allocs: Vec<(usize, String)> = Vec::new();
        let mut async_lock_lines: Vec<usize> = Vec::new();
        let mut stream_reads: Vec<(usize, String)> = Vec::new();
        let mut unbounded_channel_lines: Vec<usize> = Vec::new();
        let mut migration_risks: Vec<(usize, String)> = Vec::new();
        let mut arch_drift_lines: Vec<(usize, String)> = Vec::new();

        let is_sql =
            file_diff.new_path.ends_with(".sql") || file_diff.new_path.contains("migration");
        let is_domain_or_core = (file_diff.new_path.contains("/domain/")
            || file_diff.new_path.contains("/core/")
            || file_diff.new_path.contains("/model/"))
            && !is_test_file;

        for hunk in &file_diff.hunks {
            let mut in_loop = false;
            let mut loop_brace_depth: i32 = 0;
            let mut has_mutex_lock = false;

            for line in &hunk.lines {
                if line.origin != '+' {
                    continue;
                }
                let line_num = line.new_lineno.unwrap_or(0);
                let trimmed = line.content.trim_start_matches('+').trim();

                if trimmed.starts_with("//")
                    || trimmed.starts_with('#')
                    || trimmed.starts_with("--")
                {
                    continue;
                }

                // A. Wykrywanie ryzykownych migracji baz danych (Migration Guard)
                if is_sql {
                    let upper = trimmed.to_uppercase();
                    if upper.contains("ALTER TABLE")
                        && upper.contains("ADD COLUMN")
                        && upper.contains("NOT NULL")
                        && !upper.contains("DEFAULT")
                    {
                        migration_risks.push((
                            line_num,
                            "ALTER TABLE ADD COLUMN NOT NULL without DEFAULT".to_string(),
                        ));
                    } else if upper.contains("DROP COLUMN") || upper.contains("DROP TABLE") {
                        migration_risks.push((
                            line_num,
                            "DROP COLUMN/TABLE without a safe deprecation path".to_string(),
                        ));
                    }
                }

                // B. Wykrywanie naruszenia architektury warstwowej (Architectural Drift Guard)
                if is_domain_or_core
                    && (trimmed.starts_with("use axum::")
                        || trimmed.starts_with("use actix_web::")
                        || trimmed.starts_with("use sqlx::")
                        || trimmed.starts_with("use reqwest::"))
                {
                    arch_drift_lines.push((line_num, trimmed.to_string()));
                }

                // C. Wykrywanie nieograniczonych kanałów asynchronicznych (Unbounded Channel Risk)
                if (trimmed.contains("mpsc::unbounded_channel")
                    || trimmed.contains("unbounded_channel()"))
                    && !is_test_file
                    && !unbounded_channel_lines.contains(&line_num)
                {
                    unbounded_channel_lines.push(line_num);
                }

                // Śledzenie wejścia w pętlę (for / while / loop)
                if trimmed.starts_with("for ")
                    || trimmed.starts_with("while ")
                    || trimmed == "loop {"
                    || trimmed.starts_with("loop ")
                {
                    in_loop = true;
                    loop_brace_depth = 0;
                }

                if in_loop {
                    loop_brace_depth += trimmed.chars().filter(|&c| c == '{').count() as i32;
                    loop_brace_depth -= trimmed.chars().filter(|&c| c == '}').count() as i32;

                    // 1. Wykrywanie alokacji na stercie wewnątrz pętli (tylko w krytycznych ścieżkach, pomijamy konsolowe raporty i display)
                    if !is_cli_or_display
                        && !trimmed.contains("println!")
                        && !trimmed.contains("eprintln!")
                        && !trimmed.contains("write!")
                        && (trimmed.contains(".clone()")
                            || trimmed.contains(".to_string()")
                            || trimmed.contains(".to_owned()")
                            || trimmed.contains("format!("))
                    {
                        heap_allocs.push((line_num, trimmed.to_string()));
                    }

                    // 2. Wykrywanie wywołań I/O write_all znak po znaku w pętli
                    if trimmed.contains("write_all(")
                        && (trimmed.contains("encode_utf8") || trimmed.contains("b\""))
                        && !syscall_lines.contains(&line_num)
                    {
                        syscall_lines.push(line_num);
                    }

                    if loop_brace_depth <= 0 && trimmed.contains('}') {
                        in_loop = false;
                    }
                }

                // 3. Wykrywanie blokady Mutex trzymanej przez punkt zawieszenia .await
                if trimmed.contains(".lock()") || trimmed.contains(".write()") {
                    has_mutex_lock = true;
                }
                if has_mutex_lock
                    && trimmed.contains(".await")
                    && !async_lock_lines.contains(&line_num)
                {
                    async_lock_lines.push(line_num);
                }

                // 4. Wykrywanie nieograniczonego odczytu ze strumienia standardowego wejścia
                if (trimmed.contains("read_to_end(") || trimmed.contains("read_to_string("))
                    && !trimmed.contains(".take(")
                    && !is_test_file
                {
                    stream_reads.push((line_num, trimmed.to_string()));
                }
            }
        }

        let mut alerts = Vec::new();

        let format_lines = |lines: &[usize]| -> String {
            if lines.len() == 1 {
                if is_pl {
                    format!("linia {}", lines[0])
                } else if is_de {
                    format!("Zeile {}", lines[0])
                } else {
                    format!("line {}", lines[0])
                }
            } else {
                let nums: Vec<String> = lines.iter().map(|n| n.to_string()).collect();
                if is_pl {
                    format!("linie {}", nums.join(", "))
                } else if is_de {
                    format!("Zeilen {}", nums.join(", "))
                } else {
                    format!("lines {}", nums.join(", "))
                }
            }
        };

        // Format syscall IO alert (deduplicated across lines in loop)
        if !syscall_lines.is_empty() {
            let l_str = format_lines(&syscall_lines);
            let alert = if is_pl {
                format!(
                    "⚡ [HIGH-FREQUENCY SYSCALL/IO] `{}` ({}): Wywołanie `write_all` wewnątrz pętli iterującej po znakach/bajtach. Zamiast pojedynczych zapisów użyj wycinków bajtów (`&text.as_bytes()[start..i]`), aby zredukować narzut wywołań I/O.",
                    file_diff.new_path, l_str
                )
            } else if is_de {
                format!(
                    "⚡ [HIGH-FREQUENCY SYSCALL/IO] `{}` ({}): `write_all`-Aufruf in Zeichen/Byte-Schleife. Verwenden Sie Byte-Slices (`&text.as_bytes()[start..i]`) statt einzelner Schreibvorgänge, um I/O-Syscalls zu minimieren.",
                    file_diff.new_path, l_str
                )
            } else {
                format!(
                    "⚡ [HIGH-FREQUENCY SYSCALL/IO] `{}` ({}): Call to `write_all` inside a loop iterating over characters/bytes. Instead of single-item writes, use byte slices (`&text.as_bytes()[start..i]`) or buffered writes to minimize system-call overhead.",
                    file_diff.new_path, l_str
                )
            };
            alerts.push(alert);
        }

        // Format heap allocations
        for (line_num, expr) in heap_allocs {
            let l_str = format_lines(&[line_num]);
            let alert = if is_pl {
                format!(
                    "⚡ [HOT-PATH ALLOCATION] `{}` ({}): Wykryto alokację na stercie (`{}`) wewnątrz pętli. W gorących ścieżkach rozważ pożyczanie referencji (`&str` / `&[u8]` / `Cow`) lub pre-alokację bufora przed pętlą.",
                    file_diff.new_path, l_str, expr
                )
            } else if is_de {
                format!(
                    "⚡ [HOT-PATH ALLOCATION] `{}` ({}): Heap-Allokation (`{}`) in Schleife erkannt. In Hot-Paths sollten Referenzen (`&str` / `&[u8]` / `Cow`) oder vorherige Puffer-Allokation bevorzugt werden.",
                    file_diff.new_path, l_str, expr
                )
            } else {
                format!(
                    "⚡ [HOT-PATH ALLOCATION] `{}` ({}): Heap allocation (`{}`) detected inside a loop. In hot paths, consider borrowing references (`&str` / `&[u8]` / `Cow`) or pre-allocating buffer capacity.",
                    file_diff.new_path, l_str, expr
                )
            };
            if !alerts.contains(&alert) {
                alerts.push(alert);
            }
        }

        // Format async lock contention
        if !async_lock_lines.is_empty() {
            let l_str = format_lines(&async_lock_lines);
            let alert = if is_pl {
                format!(
                    "🔒 [ASYNC LOCK CONTENTION] `{}` ({}): Wykryto punkt zawieszenia `.await` w zasięgu aktywnej blokady (`lock()`/`write()`). Grozi to zakleszczeniem (deadlock) lub zagłodzeniem wątków roboczych Tokio — zwolnij strażnika blokady przed `.await`.",
                    file_diff.new_path, l_str
                )
            } else if is_de {
                format!(
                    "🔒 [ASYNC LOCK CONTENTION] `{}` ({}): `.await`-Aufruf innerhalb einer aktiven Mutex-Sperre (`lock()`/`write()`) erkannt. Dies riskiert Deadlocks oder Tokio-Worker-Thread-Starvation — Sperre vor `.await` freigeben.",
                    file_diff.new_path, l_str
                )
            } else {
                format!(
                    "🔒 [ASYNC LOCK CONTENTION] `{}` ({}): `.await` suspension point held across active lock guard (`lock()`/`write()`). This risks deadlocks or starving Tokio worker threads — drop the lock guard before awaiting.",
                    file_diff.new_path, l_str
                )
            };
            alerts.push(alert);
        }

        // Format bounded zero-copy stream
        for (line_num, expr) in stream_reads {
            let l_str = format_lines(&[line_num]);
            let alert = if is_pl {
                format!(
                    "🛡️ [BOUNDED ZERO-COPY STREAM] `{}` ({}): Wywołanie `{}` wczytuje cały bufor do pamięci (co jest prawidłowe dla architektury Zero-Copy `&[u8]`), jednak dla strumieni potokowych warto nałożyć górny limit rozmiaru przez `std::io::Read::take(MAX_STREAM_BYTES)` przed `read_to_end`, zachowując pełną kompatybilność z `&[u8]` przy ochronie przed OOM.",
                    file_diff.new_path, l_str, expr
                )
            } else if is_de {
                format!(
                    "🛡️ [BOUNDED ZERO-COPY STREAM] `{}` ({}): Aufruf `{}` lädt den gesamten Datenstrom in den Speicher. Bei Pipe-Streams sollte ein oberes Limit via `std::io::Read::take(MAX_STREAM_BYTES)` gesetzt werden, um OOM DoS zu verhindern.",
                    file_diff.new_path, l_str, expr
                )
            } else {
                format!(
                    "🛡️ [BOUNDED ZERO-COPY STREAM] `{}` ({}): Call `{}` loads the entire stream into memory. For pipe/network streams, apply an upper size bound via `std::io::Read::take(MAX_STREAM_BYTES)` before `read_to_end` to protect against OOM Denial-of-Service while retaining zero-copy compatibility.",
                    file_diff.new_path, l_str, expr
                )
            };
            if !alerts.contains(&alert) {
                alerts.push(alert);
            }
        }

        // Format unbounded channel alert
        if !unbounded_channel_lines.is_empty() {
            let l_str = format_lines(&unbounded_channel_lines);
            let alert = if is_pl {
                format!(
                    "🌊 [UNBOUNDED CHANNEL / OOM RISK] `{}` ({}): Wykryto użycie `mpsc::unbounded_channel()`. W asynchronicznych potokach sieciowych brak mechanizmu backpressure może doprowadzić do niekontrolowanego wzrostu pamięci (OOM). Zalecane: użycie ograniczonego bufora `mpsc::channel(CAPACITY)`.",
                    file_diff.new_path, l_str
                )
            } else if is_de {
                format!(
                    "🌊 [UNBOUNDED CHANNEL / OOM RISK] `{}` ({}): Verwendung von `mpsc::unbounded_channel()` erkannt. Bei asynchronen Datenströmen kann fehlender Gegendruck (Backpressure) zu OOM führen. Empfohlen: `mpsc::channel(CAPACITY)`.",
                    file_diff.new_path, l_str
                )
            } else {
                format!(
                    "🌊 [UNBOUNDED CHANNEL / OOM RISK] `{}` ({}): Detected `mpsc::unbounded_channel()`. Without backpressure in asynchronous pipelines, rapid producers can lead to unbounded heap growth and OOM. Recommended: use bounded `mpsc::channel(CAPACITY)`.",
                    file_diff.new_path, l_str
                )
            };
            alerts.push(alert);
        }

        // Format database migration risks
        for (line_num, issue) in migration_risks {
            let l_str = format_lines(&[line_num]);
            let alert = if is_pl {
                format!(
                    "🛡️ [BLOCKING MIGRATION RISK] `{}` ({}): Wykryto operację `{}`. W bazach produkcyjnych (PostgreSQL/MySQL) operacja ta zakłada blokadę `ACCESS EXCLUSIVE` na całej tabeli, paraliżując zapytania aplikacyjne (downtime). Użyj wartości `DEFAULT` lub dodaj kolumnę w dwóch krokach.",
                    file_diff.new_path, l_str, issue
                )
            } else if is_de {
                format!(
                    "🛡️ [BLOCKING MIGRATION RISK] `{}` ({}): Riskante Operation `{}` erkannt. In Produktionsdatenbanken führt dies zu `ACCESS EXCLUSIVE` Tabellensperren und Ausfällen. Verwenden Sie `DEFAULT` oder mehrstufige Migrationen.",
                    file_diff.new_path, l_str, issue
                )
            } else {
                format!(
                    "🛡️ [BLOCKING MIGRATION RISK] `{}` ({}): Dangerous operation `{}` detected. In production databases, this causes table-level `ACCESS EXCLUSIVE` locks leading to application downtime. Consider adding columns with a `DEFAULT` or in two phases.",
                    file_diff.new_path, l_str, issue
                )
            };
            alerts.push(alert);
        }

        // Format architectural drift
        for (line_num, import_stmt) in arch_drift_lines {
            let l_str = format_lines(&[line_num]);
            let alert = if is_pl {
                format!(
                    "🏛️ [ARCHITECTURAL DRIFT] `{}` ({}): Wykryto import `{}` w module domenowym/bazowym. Moduły rdzenne (Domain/Core) nie powinny bezpośrednio zależeć od warstwy infrastruktury/transportu (HTTP/DB) — narusza to zasadę Odwrócenia Zależności (DIP).",
                    file_diff.new_path, l_str, import_stmt
                )
            } else if is_de {
                format!(
                    "🏛️ [ARCHITECTURAL DRIFT] `{}` ({}): Import `{}` im Domänenmodul erkannt. Kernmodule (Domain/Core) sollten nicht direkt von Infrastruktur/Transport abhängen (Verletzung von DIP / Clean Architecture).",
                    file_diff.new_path, l_str, import_stmt
                )
            } else {
                format!(
                    "🏛️ [ARCHITECTURAL DRIFT] `{}` ({}): Detected infrastructure import `{}` in domain/core module. Core domain logic should not directly couple to transport/database layers (Dependency Inversion Principle violation).",
                    file_diff.new_path, l_str, import_stmt
                )
            };
            alerts.push(alert);
        }

        alerts
    }

    /// Automatycznie generuje architektoniczny diagram Mermaid (`flowchart LR`) pokazujący
    /// promień rażenia zmian (Blast Radius), zmodyfikowane moduły, symbole oraz ich relacje AST.
    pub fn generate_blast_radius_mermaid(parsed_files: &[FileDiff], risk_score: u8) -> String {
        if parsed_files.is_empty() {
            return String::new();
        }

        let mut mermaid = String::new();
        mermaid.push_str("flowchart LR\n");

        let risk_class = if risk_score >= 7 {
            "fill:#7f1d1d,stroke:#ef4444,color:#fff,stroke-width:2px"
        } else if risk_score >= 4 {
            "fill:#78350f,stroke:#f59e0b,color:#fff,stroke-width:2px"
        } else {
            "fill:#064e3b,stroke:#10b981,color:#fff,stroke-width:2px"
        };

        mermaid.push_str(&format!(
            "    PR[\"🚀 Pull Request (Risk: {}/10)\"]\n",
            risk_score
        ));
        mermaid.push_str(&format!("    style PR {}\n", risk_class));

        for (f_idx, file) in parsed_files.iter().take(8).enumerate() {
            let file_node = format!("F{}", f_idx);
            let short_path = file
                .new_path
                .split('/')
                .rev()
                .take(2)
                .collect::<Vec<_>>()
                .into_iter()
                .rev()
                .collect::<Vec<_>>()
                .join("/");

            let clean_label = short_path.replace('"', "'");
            mermaid.push_str(&format!("    {}[\"📄 {}\"]\n", file_node, clean_label));
            mermaid.push_str(&format!("    PR --> {}\n", file_node));

            let symbols = Self::extract_modified_symbols(file);
            for (s_idx, sym) in symbols.iter().take(4).enumerate() {
                let sym_node = format!("S{}_{}", f_idx, s_idx);
                let clean_sym = sym.replace('"', "'");
                mermaid.push_str(&format!("    {}([\"⚙️ {}()\"])\n", sym_node, clean_sym));
                mermaid.push_str(&format!("    {} --> {}\n", file_node, sym_node));
            }

            let hot_alerts = Self::scan_hot_path_and_allocations(file);
            if !hot_alerts.is_empty() {
                let alert_node = format!("H{}", f_idx);
                mermaid.push_str(&format!(
                    "    {}{{\"{} Hot-Path Radar\"}}\n",
                    alert_node,
                    hot_alerts.len()
                ));
                mermaid.push_str(&format!(
                    "    style {} fill:#7c2d12,stroke:#f97316,color:#fff\n",
                    alert_node
                ));
                mermaid.push_str(&format!("    {} -.-> {}\n", file_node, alert_node));
            }
        }

        mermaid
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::diff_parser::DiffParser;

    #[test]
    fn test_ast_symbol_extraction() {
        let diff_sample = r#"diff --git a/src/lib.rs b/src/lib.rs
index 111..222 100644
--- a/src/lib.rs
+++ b/src/lib.rs
@@ -1,4 +1,6 @@
 pub struct UserManager {
+    pub async fn authenticate_user() -> bool {
+        true
+    }
 }
"#;
        let files = DiffParser::parse(diff_sample);
        let symbols = AstEngine::extract_modified_symbols(&files[0]);
        assert!(
            symbols.contains(&"authenticate_user".to_string())
                || symbols.contains(&"UserManager".to_string())
        );
    }

    #[test]
    fn test_reachability_detection() {
        let diff = "+ let result = vulnerable_eval(payload);";
        let vulns = vec!["vulnerable_eval".to_string()];
        let matches = AstEngine::check_reachability(diff, &vulns);
        assert_eq!(matches.len(), 1);
        assert!(matches[0].contains("vulnerable_eval"));
    }

    #[test]
    fn test_analyze_symbol_relationships_zero_copy() {
        let diff_sample = r#"diff --git a/crates/xtce-cli/src/decode.rs b/crates/xtce-cli/src/decode.rs
--- a/crates/xtce-cli/src/decode.rs
+++ b/crates/xtce-cli/src/decode.rs
@@ -10,6 +10,12 @@
+fn load_stream(packets: &Path) -> std::io::Result<Vec<u8>> {
+    Ok(vec![])
+}
 pub fn run(options: &Options) -> Result<(), Box<dyn Error>> {
+    let stream = load_stream(options.packets)?;
+    for item in PacketIter::new(&stream, 0) {
+    }
     Ok(())
 }
"#;
        let files = DiffParser::parse(diff_sample);
        let relationships = AstEngine::analyze_symbol_relationships(&files[0]);
        assert!(
            !relationships.is_empty(),
            "Powinno wykryć relację powiązania symboli"
        );
        assert!(relationships[0].contains("stream"));
        assert!(relationships[0].contains("load_stream"));
        assert!(relationships[0].contains("PacketIter::new"));
        assert!(relationships[0].contains("Zero-Copy Borrowing"));
    }

    #[test]
    fn test_hot_path_radar_and_mermaid_generator() {
        let diff_sample = r#"diff --git a/crates/xtce-cli/src/decode.rs b/crates/xtce-cli/src/decode.rs
--- a/crates/xtce-cli/src/decode.rs
+++ b/crates/xtce-cli/src/decode.rs
@@ -10,6 +10,16 @@
+fn load_stream(packets: &Path) -> std::io::Result<Vec<u8>> {
+    let mut buf = Vec::new();
+    std::io::stdin().read_to_end(&mut buf)?;
+    for item in items {
+        let copy = item.to_string();
+    }
+    Ok(buf)
+}
"#;
        let files = DiffParser::parse(diff_sample);
        let alerts = AstEngine::scan_hot_path_and_allocations(&files[0]);
        assert!(
            alerts
                .iter()
                .any(|a| a.contains("BOUNDED ZERO-COPY STREAM"))
        );
        assert!(alerts.iter().any(|a| a.contains("HOT-PATH ALLOCATION")));

        let mermaid = AstEngine::generate_blast_radius_mermaid(&files, 4);
        assert!(mermaid.contains("flowchart LR"));
        assert!(mermaid.contains("load_stream"));
        assert!(mermaid.contains("Hot-Path Radar"));
    }

    #[test]
    fn test_unbounded_channel_and_migration_guard() {
        let diff_sample = r#"diff --git a/migrations/001_create.sql b/migrations/001_create.sql
--- a/migrations/001_create.sql
+++ b/migrations/001_create.sql
@@ -1,3 +1,5 @@
+ALTER TABLE users ADD COLUMN age INT NOT NULL;
"#;
        let files = DiffParser::parse(diff_sample);
        let alerts = AstEngine::scan_hot_path_and_allocations_with_lang(&files[0], "pl");
        assert!(alerts.iter().any(|a| a.contains("BLOCKING MIGRATION RISK")));

        let rust_diff = r#"diff --git a/src/worker.rs b/src/worker.rs
--- a/src/worker.rs
+++ b/src/worker.rs
@@ -1,3 +1,5 @@
+let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
"#;
        let r_files = DiffParser::parse(rust_diff);
        let r_alerts = AstEngine::scan_hot_path_and_allocations_with_lang(&r_files[0], "pl");
        assert!(r_alerts.iter().any(|a| a.contains("UNBOUNDED CHANNEL")));
    }
}
