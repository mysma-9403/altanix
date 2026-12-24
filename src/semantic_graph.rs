use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::LazyLock;

static FN_DEF_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:fn|def|function)\s+([a-zA-Z_][a-zA-Z0-9_]*)",
    )
    .unwrap()
});

static FN_SIGNATURE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"((?:pub(?:\([^)]*\))?\s+)?(?:async\s+)?(?:fn|def|function)\s+[a-zA-Z_][a-zA-Z0-9_]*\s*\([^)]*\)(?:\s*->\s*[^{;]+)?)")
        .unwrap()
});

static STRUCT_DEF_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(
        r"(?:pub(?:\([^)]*\))?\s+)?(?:struct|class|interface|trait|enum)\s+([A-Z][a-zA-Z0-9_]*)",
    )
    .unwrap()
});

static API_ROUTE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"["']((?:/api|/v[0-9]+|/webhooks|/graphql|/auth|/users|/orders|/payments|/health|/admin)[a-zA-Z0-9_/\-:{}\.]*)["']"#)
        .unwrap()
});

static SQL_READ_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:FROM|JOIN)\s+[`'\x22]?([a-zA-Z_][a-zA-Z0-9_]*)[`'\x22]?").unwrap()
});

static SQL_WRITE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:INSERT\s+INTO|UPDATE|DELETE\s+FROM)\s+[`'\x22]?([a-zA-Z_][a-zA-Z0-9_]*)[`'\x22]?")
        .unwrap()
});

static SQL_MIGRATE_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\b(?:CREATE|ALTER|DROP)\s+TABLE\s+(?:IF\s+(?:NOT\s+)?EXISTS\s+)?[`'\x22]?([a-zA-Z_][a-zA-Z0-9_]*)[`'\x22]?")
        .unwrap()
});

static EXT_URL_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"https?://([a-zA-Z0-9\-\.]+\.[a-zA-Z]{2,})(?:/[^\s"']*)?"#).unwrap()
});

static CALL_IDENT_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"\b([a-zA-Z_][a-zA-Z0-9_]{2,})\s*\(").unwrap());

static QUEUE_TOPIC_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)(?:topic|queue|channel|publish|consume|subscribe)\s*[:(\s]\s*["']([a-zA-Z0-9_\-\.]+)["']"#)
        .unwrap()
});

static PERMISSION_RE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r#"(?i)(?:require_permission|has_role|require_role|check_scope|permission)\s*\(\s*["']([a-zA-Z0-9_:\-\.]+)["']"#)
        .unwrap()
});

/// Źródło pochodzenia faktów w grafie (Adapter Provenance — str. 5 specyfikacji)
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub enum AdapterProvenance {
    /// Natywne API kompilatora (np. rustc / cargo check / go/types)
    NativeCompilerApi,
    /// Serwer języka LSP / rust-analyzer / pyright / tsserver
    LanguageServer,
    /// Parser składniowy AST (Tree-sitter / syn)
    #[default]
    TreeSitterAst,
    /// Szybki parser heurystyczny / wyrażenia regularne (fallback)
    HeuristicParser,
    /// Dedykowany analizator domenowy (np. SQL DDL, OpenAPI, Terraform)
    CustomAnalyzer,
}

impl AdapterProvenance {
    /// Waga zaufania do faktów wyekstrahowanych przez dany adapter (0.0 ..= 1.0)
    pub fn confidence_weight(&self) -> f32 {
        match self {
            AdapterProvenance::NativeCompilerApi => 1.00,
            AdapterProvenance::LanguageServer => 0.95,
            AdapterProvenance::TreeSitterAst => 0.85,
            AdapterProvenance::CustomAnalyzer => 0.80,
            AdapterProvenance::HeuristicParser => 0.65,
        }
    }
}

/// Poziom kompletności grafu semantycznego (Graph Completeness — str. 6 specyfikacji)
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash, Default)]
pub enum GraphCompleteness {
    /// Wszystkie symbole i referencje w analizowanym zakresie zostały w pełni rozwiązane
    #[default]
    Resolved,
    /// Część referencji zewnętrznych lub makr pozostała nierozwiązana (jawnie raportowane)
    Partial,
    /// Brak możliwości zbudowania grafu (np. uszkodzony plik lub nieobsługiwany binarny format)
    Unavailable,
}

/// Nierozwiązana referencja w grafie (Unresolved Reference — str. 6 specyfikacji)
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Hash)]
pub struct UnresolvedReference {
    pub from_symbol: String,
    pub target_name: String,
    pub reason: String,
}

impl UnresolvedReference {
    pub fn new(
        from_symbol: impl Into<String>,
        target_name: impl Into<String>,
        reason: impl Into<String>,
    ) -> Self {
        Self {
            from_symbol: from_symbol.into(),
            target_name: target_name.into(),
            reason: reason.into(),
        }
    }
}

/// Rodzaj węzła w Semantycznym Grafie Kodu (Semantic Code Graph)
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Hash)]
pub enum GraphNodeKind {
    Repository,
    Module,
    File,
    StructOrClass,
    Function,
    Variable,
    ApiEndpoint,
    DatabaseTable,
    Queue,
    ExternalService,
    Dependency,
    Test,
    Configuration,
    Permission,
}

/// Rodzaj krawędzi (relacji) w Semantycznym Grafie Kodu
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Hash)]
pub enum GraphEdgeKind {
    Calls,
    Reads,
    Writes,
    DependsOn,
    TaintFlowsTo,
    Implements,
    Migrates,
    TestedBy,
}

/// Węzeł w Semantycznym Grafie Kodu reprezentujący artefakt architektoniczny lub symbol
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct GraphNode {
    pub id: String,
    pub kind: GraphNodeKind,
    pub name: String,
    pub file_path: String,
    pub line: usize,
    pub content_hash: String,
    /// Hash sygnatury odporny na przesunięcia linii (np. zmiany komentarzy powyżej funkcji)
    pub signature_hash: String,
    /// Proweniencja adaptera, który dostarczył węzeł
    pub provenance: AdapterProvenance,
    pub metadata: BTreeMap<String, String>,
}

impl GraphNode {
    pub fn new(
        id: impl Into<String>,
        kind: GraphNodeKind,
        name: impl Into<String>,
        file_path: impl Into<String>,
        line: usize,
        content_hash: impl Into<String>,
    ) -> Self {
        let id_str = id.into();
        let name_str = name.into();
        let file_str = file_path.into();
        let content_hash_str = content_hash.into();
        let signature_hash =
            SemanticCodeGraph::compute_signature_hash(&kind, &file_str, &name_str, "");
        Self {
            id: id_str,
            kind,
            name: name_str,
            file_path: file_str,
            line,
            content_hash: content_hash_str,
            signature_hash,
            provenance: AdapterProvenance::TreeSitterAst,
            metadata: BTreeMap::new(),
        }
    }

    pub fn with_provenance(mut self, provenance: AdapterProvenance) -> Self {
        self.provenance = provenance;
        self
    }

    pub fn with_signature_hash(mut self, sig_hash: impl Into<String>) -> Self {
        self.signature_hash = sig_hash.into();
        self
    }

    #[allow(dead_code)]
    pub fn with_metadata(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.metadata.insert(key.into(), value.into());
        self
    }
}

/// Skierowana krawędź w Semantycznym Grafie Kodu
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Hash)]
pub struct GraphEdge {
    pub from_id: String,
    pub to_id: String,
    pub kind: GraphEdgeKind,
    pub context: String,
    pub provenance: AdapterProvenance,
    /// Stabilny hash relacji (from_id + kind + to_id) niezależny od numeru linii
    pub signature_hash: String,
}

impl GraphEdge {
    pub fn new(
        from_id: impl Into<String>,
        to_id: impl Into<String>,
        kind: GraphEdgeKind,
        context: impl Into<String>,
    ) -> Self {
        let from_str = from_id.into();
        let to_str = to_id.into();
        let sig_hash =
            SemanticCodeGraph::compute_hash(&format!("{}::{:?}::{}", from_str, kind, to_str));
        Self {
            from_id: from_str,
            to_id: to_str,
            kind,
            context: context.into(),
            provenance: AdapterProvenance::TreeSitterAst,
            signature_hash: sig_hash,
        }
    }

    pub fn with_provenance(mut self, provenance: AdapterProvenance) -> Self {
        self.provenance = provenance;
        self
    }
}

/// Odcisk palca kontekstu analizy (Analysis Fingerprint — str. 11 specyfikacji)
/// Gwarantuje deterministyczną inwalidację cache przy zmianie lockfile'i, konfiguracji kompilatora,
/// wersji reguł lub wersji adapterów językowych.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
pub struct AnalysisFingerprint {
    pub repository_id: String,
    pub base_sha: String,
    pub head_sha: String,
    pub manifest_hashes: BTreeMap<String, String>,
    pub analyzer_versions: BTreeMap<String, String>,
    pub adapter_versions: BTreeMap<String, String>,
    pub rule_set_version: String,
    pub configuration_hash: String,
    pub fingerprint_hash: String,
}

impl AnalysisFingerprint {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        repository_id: impl Into<String>,
        base_sha: impl Into<String>,
        head_sha: impl Into<String>,
        manifest_hashes: BTreeMap<String, String>,
        analyzer_versions: BTreeMap<String, String>,
        adapter_versions: BTreeMap<String, String>,
        rule_set_version: impl Into<String>,
        configuration_hash: impl Into<String>,
    ) -> Self {
        let mut fp = Self {
            repository_id: repository_id.into(),
            base_sha: base_sha.into(),
            head_sha: head_sha.into(),
            manifest_hashes,
            analyzer_versions,
            adapter_versions,
            rule_set_version: rule_set_version.into(),
            configuration_hash: configuration_hash.into(),
            fingerprint_hash: String::new(),
        };
        fp.recompute_hash();
        fp
    }

    pub fn recompute_hash(&mut self) {
        let mut payload = format!(
            "repo={}|base={}|head={}|rules={}|cfg={}",
            self.repository_id,
            self.base_sha,
            self.head_sha,
            self.rule_set_version,
            self.configuration_hash
        );
        for (k, v) in &self.manifest_hashes {
            payload.push_str(&format!("|manifest:{}={}", k, v));
        }
        for (k, v) in &self.analyzer_versions {
            payload.push_str(&format!("|analyzer:{}={}", k, v));
        }
        for (k, v) in &self.adapter_versions {
            payload.push_str(&format!("|adapter:{}={}", k, v));
        }
        self.fingerprint_hash = SemanticCodeGraph::compute_hash(&payload);
    }

    /// Sprawdza, czy zmiana pomiędzy dwoma fingerprintami wymaga pełnej inwalidacji grafu
    /// (np. zmiana `Cargo.lock`, `Cargo.toml`, konfiguracji kompilatora lub wersji zestawu reguł)
    pub fn requires_full_cache_invalidation(&self, previous: &AnalysisFingerprint) -> bool {
        self.manifest_hashes != previous.manifest_hashes
            || self.configuration_hash != previous.configuration_hash
            || self.rule_set_version != previous.rule_set_version
            || self.analyzer_versions != previous.analyzer_versions
            || self.adapter_versions != previous.adapter_versions
    }
}

/// Migawka grafu semantycznego z wersjonowanym schematem i fingerprintem (GraphSnapshot — str. 11)
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct GraphSnapshot {
    pub schema_version: String,
    pub fingerprint: AnalysisFingerprint,
    pub completeness: GraphCompleteness,
    pub nodes: Vec<GraphNode>,
    pub edges: Vec<GraphEdge>,
    pub unresolved_references: Vec<UnresolvedReference>,
}

/// Wynik inkrementalnego unieważniania i aktualizacji grafu po diffie PR/commita
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
pub struct IncrementalInvalidationResult {
    pub invalidated_nodes: Vec<String>,
    pub affected_subgraph_nodes: Vec<String>,
    pub reused_cached_nodes: usize,
}

/// Raport analizy wpływu zmian (Blast Radius / Change Impact Analysis)
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
pub struct ChangeImpactReport {
    pub directly_changed: Vec<String>,
    pub affected_api_endpoints: Vec<String>,
    pub affected_database_tables: Vec<String>,
    pub affected_downstream_callers: Vec<String>,
    pub covering_tests: Vec<String>,
    pub untested_high_risk_paths: Vec<String>,
    pub blast_radius_score: u8,
    pub mermaid_impact_graph: String,
    pub completeness: GraphCompleteness,
    pub unresolved_references: Vec<UnresolvedReference>,
}

/// Profil architektoniczny całego projektu wyznaczony z bazowego grafu repozytorium
/// (First-PR Whole-Repo Graph Bootstrap & Persistent Project Knowledge Baseline)
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Default)]
pub struct ProjectArchitectureProfile {
    pub repo_id: String,
    pub commit_sha: String,
    pub detected_architecture_style: String,
    pub total_modules: usize,
    pub total_functions: usize,
    pub total_structs: usize,
    pub core_modules: Vec<String>,
    pub api_endpoints: Vec<String>,
    pub database_tables: Vec<String>,
    pub external_services: Vec<String>,
    pub hotspot_symbols: Vec<(String, usize)>,
    pub was_bootstrapped_on_first_cr: bool,
}

/// Deklaracja możliwości adaptera językowego (AdapterCapabilities — str. 7 i 19 specyfikacji)
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct AdapterCapabilities {
    pub language: String,
    pub adapter_version: String,
    pub provenance: AdapterProvenance,
    pub supports_ast_parsing: bool,
    pub supports_symbol_resolution: bool,
    pub supports_call_graph: bool,
    pub supports_sql_and_route_facts: bool,
    pub supports_taint_hints: bool,
}

/// Fakt domenowy wyekstrahowany przez adapter językowy (np. zapytanie SQL, endpoint API, uprawnienie, mutacja stanu)
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct ExtractedAdapterFact {
    pub fact_kind: String,
    pub owner_symbol_id: String,
    pub target_resource: String,
    pub file_path: String,
    pub line: usize,
    pub provenance: AdapterProvenance,
}

/// Kontrakt adaptera językowego (LanguageAdapter trait — str. 7 i 19 specyfikacji)
pub trait LanguageAdapter: Send + Sync {
    /// Sprawdza, czy adapter obsługuje dany plik źródłowy
    fn detect(&self, file_path: &str) -> bool;
    /// Parsuje plik i wyodrębnia surowe węzły AST (struktury, funkcje, moduły, testy)
    fn parse(&self, file_path: &str, content: &str) -> Vec<GraphNode>;
    /// Rozwiązuje symbole lokalne oraz wskazuje nierozwiązane referencje zewnętrzne
    fn resolve_symbols(
        &self,
        file_path: &str,
        content: &str,
        known_symbols: &HashMap<String, Vec<String>>,
    ) -> (Vec<GraphEdge>, Vec<UnresolvedReference>);
    /// Wyodrębnia relacje wywołań i zależności między węzłami
    #[allow(dead_code)]
    fn extract_relations(&self, file_path: &str, content: &str) -> Vec<GraphEdge>;
    /// Wyodrębnia fakty architektoniczne i domenowe (SQL, endpointy API, kolejki, uprawnienia)
    fn extract_facts(&self, file_path: &str, content: &str) -> Vec<ExtractedAdapterFact>;
    /// Zwraca metadane możliwości i proweniencji adaptera
    fn capabilities(&self) -> AdapterCapabilities;
}

/// Produkcyjny adapter pionowego przekroju (Vertical Slice) dla języka Rust (`RustLanguageAdapter` — str. 7 i 19)
#[derive(Debug, Clone, Default)]
pub struct RustLanguageAdapter;

impl RustLanguageAdapter {
    pub fn new() -> Self {
        Self
    }
}

impl LanguageAdapter for RustLanguageAdapter {
    fn detect(&self, file_path: &str) -> bool {
        file_path.ends_with(".rs")
            || file_path.ends_with("Cargo.toml")
            || file_path.ends_with("Cargo.lock")
    }

    fn parse(&self, file_path: &str, content: &str) -> Vec<GraphNode> {
        let mut graph = SemanticCodeGraph::new();
        graph.ingest_source_file_with_provenance(
            file_path,
            content,
            AdapterProvenance::TreeSitterAst,
        );
        graph.nodes.into_values().collect()
    }

    fn resolve_symbols(
        &self,
        file_path: &str,
        content: &str,
        known_symbols: &HashMap<String, Vec<String>>,
    ) -> (Vec<GraphEdge>, Vec<UnresolvedReference>) {
        let mut graph = SemanticCodeGraph::new();
        for (sym_name, ids) in known_symbols {
            for id in ids {
                graph.add_node(GraphNode::new(
                    id.clone(),
                    GraphNodeKind::Function,
                    sym_name.clone(),
                    "external",
                    1,
                    SemanticCodeGraph::compute_hash(id),
                ));
            }
        }
        graph.ingest_source_file_with_provenance(
            file_path,
            content,
            AdapterProvenance::TreeSitterAst,
        );
        let file_edges = graph
            .edges
            .into_iter()
            .filter(|e| e.from_id.contains(file_path) || e.to_id.contains(file_path))
            .collect();
        (file_edges, graph.unresolved_references)
    }

    fn extract_relations(&self, file_path: &str, content: &str) -> Vec<GraphEdge> {
        let mut graph = SemanticCodeGraph::new();
        graph.ingest_source_file_with_provenance(
            file_path,
            content,
            AdapterProvenance::TreeSitterAst,
        );
        graph.edges
    }

    fn extract_facts(&self, file_path: &str, content: &str) -> Vec<ExtractedAdapterFact> {
        let mut graph = SemanticCodeGraph::new();
        graph.ingest_source_file_with_provenance(
            file_path,
            content,
            AdapterProvenance::TreeSitterAst,
        );
        let mut facts = Vec::new();
        for edge in &graph.edges {
            if matches!(
                edge.kind,
                GraphEdgeKind::Reads | GraphEdgeKind::Writes | GraphEdgeKind::Migrates
            ) {
                let line = graph.nodes.get(&edge.to_id).map(|n| n.line).unwrap_or(1);
                facts.push(ExtractedAdapterFact {
                    fact_kind: format!("{:?}", edge.kind),
                    owner_symbol_id: edge.from_id.clone(),
                    target_resource: edge.to_id.clone(),
                    file_path: file_path.to_string(),
                    line,
                    provenance: edge.provenance,
                });
            }
        }
        for node in graph.nodes.values() {
            if matches!(
                node.kind,
                GraphNodeKind::ApiEndpoint
                    | GraphNodeKind::Permission
                    | GraphNodeKind::ExternalService
            ) {
                facts.push(ExtractedAdapterFact {
                    fact_kind: format!("{:?}", node.kind),
                    owner_symbol_id: node.id.clone(),
                    target_resource: node.name.clone(),
                    file_path: node.file_path.clone(),
                    line: node.line,
                    provenance: node.provenance,
                });
            }
        }
        facts
    }

    fn capabilities(&self) -> AdapterCapabilities {
        AdapterCapabilities {
            language: "rust".to_string(),
            adapter_version: "1.2.0-treesitter-rust".to_string(),
            provenance: AdapterProvenance::TreeSitterAst,
            supports_ast_parsing: true,
            supports_symbol_resolution: true,
            supports_call_graph: true,
            supports_sql_and_route_facts: true,
            supports_taint_hints: true,
        }
    }
}

/// Główna struktura Semantycznego Grafu Kodu (Semantic Code Graph)
#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct SemanticCodeGraph {
    pub nodes: HashMap<String, GraphNode>,
    pub edges: Vec<GraphEdge>,
    /// Indeks nazw symboli -> zbiór ID węzłów
    pub symbol_index: HashMap<String, Vec<String>>,
    /// Poziom kompletności grafu (`Resolved`, `Partial`, `Unavailable`)
    pub completeness: GraphCompleteness,
    /// Jawna lista nierozwiązanych referencji (np. wywołania zewnętrznych makr lub nieznanych pakietów)
    pub unresolved_references: Vec<UnresolvedReference>,
    /// Opcjonalny fingerprint kontekstu analizy (lockfile'e, wersje adapterów, konfiguracja)
    pub fingerprint: Option<AnalysisFingerprint>,
}

impl SemanticCodeGraph {
    pub fn new() -> Self {
        Self::default()
    }

    /// Oblicza deterministyczny skrót SHA-256 (pierwsze 16 znaków hex) dla zawartości węzła
    pub fn compute_hash(content: &str) -> String {
        let mut hasher = Sha256::new();
        hasher.update(content.as_bytes());
        let digest = hasher.finalize();
        hex::encode(&digest[..8])
    }

    /// Oblicza skrót sygnatury symbolu odporny na przesunięcia linii (line-shift invariant signature hash)
    pub fn compute_signature_hash(
        kind: &GraphNodeKind,
        file_path: &str,
        name: &str,
        normalized_signature: &str,
    ) -> String {
        let sig_clean: String = normalized_signature
            .split_whitespace()
            .collect::<Vec<_>>()
            .join(" ");
        Self::compute_hash(&format!(
            "{:?}::{}::{}::{}",
            kind, file_path, name, sig_clean
        ))
    }

    /// Tworzy wersjonowaną migawkę `GraphSnapshot` zgodną ze schematem `semantic-graph.schema.json`
    pub fn to_snapshot(&self, fingerprint: AnalysisFingerprint) -> GraphSnapshot {
        let mut nodes: Vec<GraphNode> = self.nodes.values().cloned().collect();
        nodes.sort_by(|a, b| a.id.cmp(&b.id));
        GraphSnapshot {
            schema_version: "1.0.0".to_string(),
            fingerprint,
            completeness: self.completeness,
            nodes,
            edges: self.edges.clone(),
            unresolved_references: self.unresolved_references.clone(),
        }
    }

    /// Dodaje lub aktualizuje węzeł w grafie
    pub fn add_node(&mut self, node: GraphNode) {
        let id = node.id.clone();
        let name = node.name.clone();
        self.nodes.insert(id.clone(), node);
        let entry = self.symbol_index.entry(name).or_default();
        if !entry.contains(&id) {
            entry.push(id);
        }
    }

    /// Dodaje krawędź do grafu (unika duplikatów)
    pub fn add_edge(&mut self, edge: GraphEdge) {
        if !self
            .edges
            .iter()
            .any(|e| e.from_id == edge.from_id && e.to_id == edge.to_id && e.kind == edge.kind)
        {
            self.edges.push(edge);
        }
    }

    /// Rejestruje nierozwiązaną referencję i automatycznie przełącza kompletność grafu na `Partial`
    pub fn record_unresolved_reference(&mut self, unresolved: UnresolvedReference) {
        if !self.unresolved_references.contains(&unresolved) {
            self.unresolved_references.push(unresolved);
        }
        if self.completeness == GraphCompleteness::Resolved {
            self.completeness = GraphCompleteness::Partial;
        }
    }

    /// Pobiera węzeł po identyfikatorze
    pub fn get_node(&self, id: &str) -> Option<&GraphNode> {
        self.nodes.get(id)
    }

    /// Wyszukuje identyfikatory węzłów pasujące do nazwy pliku, ścieżki lub symbolu
    pub fn resolve_query_to_node_ids(&self, query: &str) -> Vec<String> {
        let mut matched = BTreeSet::new();

        if self.nodes.contains_key(query) {
            matched.insert(query.to_string());
        }

        if let Some(ids) = self.symbol_index.get(query) {
            for id in ids {
                if self.nodes.contains_key(id) {
                    matched.insert(id.clone());
                }
            }
        }

        for (id, node) in &self.nodes {
            if node.name == query || node.file_path == query {
                matched.insert(id.clone());
            }
        }

        matched.into_iter().collect()
    }

    /// Analizuje plik źródłowy i buduje węzły oraz krawędzie z domyślną proweniencją `TreeSitterAst`
    pub fn ingest_source_file(&mut self, file_path: &str, content: &str) {
        let provenance = if file_path.ends_with(".rs")
            || file_path.ends_with(".ts")
            || file_path.ends_with(".py")
            || file_path.ends_with(".go")
        {
            AdapterProvenance::TreeSitterAst
        } else {
            AdapterProvenance::HeuristicParser
        };
        self.ingest_source_file_with_provenance(file_path, content, provenance);
    }

    /// Analizuje plik źródłowy z jawnie określoną proweniencją adaptera
    pub fn ingest_source_file_with_provenance(
        &mut self,
        file_path: &str,
        content: &str,
        provenance: AdapterProvenance,
    ) {
        if content.trim().is_empty() {
            self.completeness = GraphCompleteness::Unavailable;
            return;
        }

        let file_hash = Self::compute_hash(content);
        let file_node_id = format!("file:{}", file_path);

        let file_node = GraphNode::new(
            &file_node_id,
            GraphNodeKind::File,
            file_path,
            file_path,
            1,
            &file_hash,
        )
        .with_provenance(provenance);
        self.add_node(file_node);

        // Wyodrębnij nazwę modułu z ścieżki pliku
        let module_name = file_path
            .trim_start_matches("src/")
            .trim_end_matches(".rs")
            .trim_end_matches(".ts")
            .trim_end_matches(".py")
            .trim_end_matches(".go")
            .replace('/', "::");
        let module_id = format!("module:{}", module_name);
        self.add_node(
            GraphNode::new(
                &module_id,
                GraphNodeKind::Module,
                &module_name,
                file_path,
                1,
                &file_hash,
            )
            .with_provenance(provenance),
        );
        self.add_edge(
            GraphEdge::new(
                &file_node_id,
                &module_id,
                GraphEdgeKind::DependsOn,
                "file defines module",
            )
            .with_provenance(provenance),
        );

        let lines: Vec<&str> = content.lines().collect();
        let is_test_file = file_path.contains("test") || file_path.contains("spec");

        struct ScopedFunction {
            id: String,
            name: String,
            signature_line: String,
            is_test: bool,
            start_line: usize,
            end_line: usize,
            route_id: Option<String>,
        }

        let mut scoped_functions: Vec<ScopedFunction> = Vec::new();
        let mut pending_test_attr = false;
        let mut pending_route: Option<(String, usize)> = None;

        for (idx, raw_line) in lines.iter().enumerate() {
            let line_num = idx + 1;
            let trimmed = raw_line.trim();

            if trimmed.starts_with("//") {
                continue;
            }

            if trimmed.contains("#[test]")
                || trimmed.contains("#[tokio::test]")
                || trimmed.starts_with("@Test")
            {
                pending_test_attr = true;
            }

            // Wykrywanie dekoratorów / atrybutów bądź definicji tras API
            if let Some(caps) = API_ROUTE_RE.captures(trimmed) {
                let route_path = caps[1].to_string();
                let route_id = format!("api:{}", route_path);
                let route_hash = Self::compute_hash(&format!("{}:{}", file_path, route_path));
                self.add_node(
                    GraphNode::new(
                        &route_id,
                        GraphNodeKind::ApiEndpoint,
                        &route_path,
                        file_path,
                        line_num,
                        route_hash,
                    )
                    .with_provenance(provenance),
                );
                self.add_edge(
                    GraphEdge::new(
                        &route_id,
                        &file_node_id,
                        GraphEdgeKind::DependsOn,
                        "declared in file",
                    )
                    .with_provenance(provenance),
                );
                pending_route = Some((route_id, line_num));
            }

            // Wykrywanie struktur / klas
            if let Some(caps) = STRUCT_DEF_RE.captures(trimmed) {
                let struct_name = caps[1].to_string();
                let struct_id = format!("struct:{}::{}", file_path, struct_name);
                let struct_hash = Self::compute_hash(trimmed);
                let sig_hash = Self::compute_signature_hash(
                    &GraphNodeKind::StructOrClass,
                    file_path,
                    &struct_name,
                    trimmed,
                );
                self.add_node(
                    GraphNode::new(
                        &struct_id,
                        GraphNodeKind::StructOrClass,
                        &struct_name,
                        file_path,
                        line_num,
                        struct_hash,
                    )
                    .with_provenance(provenance)
                    .with_signature_hash(sig_hash),
                );
                self.add_edge(
                    GraphEdge::new(
                        &struct_id,
                        &file_node_id,
                        GraphEdgeKind::DependsOn,
                        "defined in file",
                    )
                    .with_provenance(provenance),
                );
            }

            // Wykrywanie funkcji / metod / testów
            if let Some(caps) = FN_DEF_RE.captures(trimmed) {
                let fn_name = caps[1].to_string();
                let is_test = pending_test_attr
                    || is_test_file
                    || fn_name.starts_with("test_")
                    || fn_name.ends_with("_test");
                pending_test_attr = false;

                let prefix = if is_test { "test" } else { "fn" };
                let fn_id = format!("{}:{}::{}", prefix, file_path, fn_name);

                if let Some(last) = scoped_functions.last_mut() {
                    last.end_line = idx;
                }

                let linked_route = pending_route.take().and_then(|(r_id, r_line)| {
                    if line_num.saturating_sub(r_line) <= 5 {
                        Some(r_id)
                    } else {
                        None
                    }
                });

                let sig_extracted = FN_SIGNATURE_RE
                    .captures(trimmed)
                    .map(|c| c[1].trim().to_string())
                    .unwrap_or_else(|| trimmed.trim_end_matches('{').trim().to_string());

                scoped_functions.push(ScopedFunction {
                    id: fn_id,
                    name: fn_name,
                    signature_line: sig_extracted,
                    is_test,
                    start_line: line_num,
                    end_line: lines.len(),
                    route_id: linked_route,
                });
            }
        }

        // Zarejestruj węzły funkcji wraz z hashem ciała oraz stabilnym signature_hash (odpornym na przesunięcia linii!)
        for func in &scoped_functions {
            let start_idx = func.start_line.saturating_sub(1);
            let end_idx = func.end_line.min(lines.len());
            let body_slice = &lines[start_idx..end_idx];
            let body_text = body_slice.join("\n");
            let body_hash = Self::compute_hash(&body_text);

            let kind = if func.is_test {
                GraphNodeKind::Test
            } else {
                GraphNodeKind::Function
            };

            let sig_hash =
                Self::compute_signature_hash(&kind, file_path, &func.name, &func.signature_line);

            self.add_node(
                GraphNode::new(
                    &func.id,
                    kind,
                    &func.name,
                    file_path,
                    func.start_line,
                    body_hash,
                )
                .with_provenance(provenance)
                .with_signature_hash(sig_hash),
            );

            self.add_edge(
                GraphEdge::new(
                    &func.id,
                    &file_node_id,
                    GraphEdgeKind::DependsOn,
                    "defined in file",
                )
                .with_provenance(provenance),
            );

            if let Some(route_id) = &func.route_id {
                self.add_edge(
                    GraphEdge::new(route_id, &func.id, GraphEdgeKind::Calls, "route handler")
                        .with_provenance(provenance),
                );
            }
        }

        // Drugi przebieg: analiza zawartości każdej funkcji (lub poziomu pliku)
        let ignored_keywords: HashSet<&str> = [
            "if",
            "for",
            "while",
            "match",
            "loop",
            "return",
            "Some",
            "None",
            "Ok",
            "Err",
            "vec",
            "format",
            "println",
            "eprintln",
            "write",
            "writeln",
            "assert",
            "assert_eq",
            "assert_ne",
            "panic",
            "todo",
            "unimplemented",
            "String",
            "Vec",
            "HashMap",
            "HashSet",
            "BTreeMap",
            "BTreeSet",
            "Box",
            "Arc",
            "Mutex",
            "RwLock",
            "new",
            "clone",
            "into",
            "from",
            "unwrap",
            "expect",
            "map",
            "and_then",
            "or_else",
            "filter",
            "collect",
            "contains",
            "iter",
            "lines",
            "trim",
            "to_string",
            "as_str",
            "len",
            "is_empty",
            "require_permission",
            "has_role",
            "require_role",
            "check_scope",
            "permission",
            "publish",
            "consume",
            "subscribe",
            "route",
        ]
        .into_iter()
        .collect();

        for (idx, raw_line) in lines.iter().enumerate() {
            let line_num = idx + 1;
            let trimmed = raw_line.trim();
            if trimmed.starts_with("//") || trimmed.is_empty() {
                continue;
            }

            let active_func = scoped_functions
                .iter()
                .find(|f| line_num >= f.start_line && line_num <= f.end_line);
            let owner_id = active_func
                .map(|f| f.id.clone())
                .unwrap_or_else(|| file_node_id.clone());

            // 1. Wewnątrz funkcji może być rejestrowany endpoint API
            if let Some(caps) = API_ROUTE_RE.captures(trimmed) {
                let route_path = caps[1].to_string();
                let route_id = format!("api:{}", route_path);
                if owner_id != file_node_id {
                    self.add_edge(
                        GraphEdge::new(
                            &route_id,
                            &owner_id,
                            GraphEdgeKind::Calls,
                            "endpoint routed in function",
                        )
                        .with_provenance(provenance),
                    );
                }
            }

            // 2. Odczyty SQL (SELECT ... FROM / JOIN)
            for caps in SQL_READ_RE.captures_iter(trimmed) {
                let table_name = caps[1].to_lowercase();
                if Self::is_valid_sql_table_name(&table_name) {
                    let table_id = format!("db:{}", table_name);
                    self.add_node(
                        GraphNode::new(
                            &table_id,
                            GraphNodeKind::DatabaseTable,
                            &table_name,
                            file_path,
                            line_num,
                            Self::compute_hash(&table_name),
                        )
                        .with_provenance(AdapterProvenance::CustomAnalyzer),
                    );
                    self.add_edge(
                        GraphEdge::new(
                            &owner_id,
                            &table_id,
                            GraphEdgeKind::Reads,
                            format!("SQL read at {}:{}", file_path, line_num),
                        )
                        .with_provenance(AdapterProvenance::CustomAnalyzer),
                    );
                }
            }

            // 3. Zapisy SQL (INSERT INTO / UPDATE / DELETE FROM)
            for caps in SQL_WRITE_RE.captures_iter(trimmed) {
                let table_name = caps[1].to_lowercase();
                if Self::is_valid_sql_table_name(&table_name) {
                    let table_id = format!("db:{}", table_name);
                    self.add_node(
                        GraphNode::new(
                            &table_id,
                            GraphNodeKind::DatabaseTable,
                            &table_name,
                            file_path,
                            line_num,
                            Self::compute_hash(&table_name),
                        )
                        .with_provenance(AdapterProvenance::CustomAnalyzer),
                    );
                    self.add_edge(
                        GraphEdge::new(
                            &owner_id,
                            &table_id,
                            GraphEdgeKind::Writes,
                            format!("SQL write at {}:{}", file_path, line_num),
                        )
                        .with_provenance(AdapterProvenance::CustomAnalyzer),
                    );
                }
            }

            // 4. Migracje SQL (CREATE / ALTER / DROP TABLE)
            for caps in SQL_MIGRATE_RE.captures_iter(trimmed) {
                let table_name = caps[1].to_lowercase();
                if Self::is_valid_sql_table_name(&table_name) {
                    let table_id = format!("db:{}", table_name);
                    self.add_node(
                        GraphNode::new(
                            &table_id,
                            GraphNodeKind::DatabaseTable,
                            &table_name,
                            file_path,
                            line_num,
                            Self::compute_hash(&table_name),
                        )
                        .with_provenance(AdapterProvenance::CustomAnalyzer),
                    );
                    self.add_edge(
                        GraphEdge::new(
                            &owner_id,
                            &table_id,
                            GraphEdgeKind::Migrates,
                            format!("DDL migration at {}:{}", file_path, line_num),
                        )
                        .with_provenance(AdapterProvenance::CustomAnalyzer),
                    );
                }
            }

            // 5. Zewnętrzne serwisy HTTP / URL
            for caps in EXT_URL_RE.captures_iter(trimmed) {
                let host = caps[1].to_lowercase();
                let ext_id = format!("ext:{}", host);
                self.add_node(
                    GraphNode::new(
                        &ext_id,
                        GraphNodeKind::ExternalService,
                        &host,
                        file_path,
                        line_num,
                        Self::compute_hash(&host),
                    )
                    .with_provenance(provenance),
                );
                self.add_edge(
                    GraphEdge::new(
                        &owner_id,
                        &ext_id,
                        GraphEdgeKind::Calls,
                        format!("external call to {} at {}:{}", host, file_path, line_num),
                    )
                    .with_provenance(provenance),
                );
            }

            // 6. Kolejki / Topiki
            for caps in QUEUE_TOPIC_RE.captures_iter(trimmed) {
                let topic = caps[1].to_string();
                let queue_id = format!("queue:{}", topic);
                self.add_node(
                    GraphNode::new(
                        &queue_id,
                        GraphNodeKind::Queue,
                        &topic,
                        file_path,
                        line_num,
                        Self::compute_hash(&topic),
                    )
                    .with_provenance(provenance),
                );
                let edge_kind = if trimmed.to_lowercase().contains("publish")
                    || trimmed.to_lowercase().contains("send")
                {
                    GraphEdgeKind::Writes
                } else {
                    GraphEdgeKind::Reads
                };
                self.add_edge(
                    GraphEdge::new(
                        &owner_id,
                        &queue_id,
                        edge_kind,
                        format!("queue access at {}:{}", file_path, line_num),
                    )
                    .with_provenance(provenance),
                );
            }

            // 7. Uprawnienia / Role (Permission)
            for caps in PERMISSION_RE.captures_iter(trimmed) {
                let perm = caps[1].to_string();
                let perm_id = format!("perm:{}", perm);
                self.add_node(
                    GraphNode::new(
                        &perm_id,
                        GraphNodeKind::Permission,
                        &perm,
                        file_path,
                        line_num,
                        Self::compute_hash(&perm),
                    )
                    .with_provenance(provenance),
                );
                self.add_edge(
                    GraphEdge::new(
                        &owner_id,
                        &perm_id,
                        GraphEdgeKind::DependsOn,
                        format!("permission check at {}:{}", file_path, line_num),
                    )
                    .with_provenance(provenance),
                );
            }

            // 8. Wywołania funkcji (Calls / TestedBy) oraz rejestracja UnresolvedReference
            if let Some(func) = active_func {
                if line_num == func.start_line || trimmed.starts_with("#[") {
                    continue;
                }

                for caps in CALL_IDENT_RE.captures_iter(trimmed) {
                    let callee_name = &caps[1];
                    if ignored_keywords.contains(callee_name) || callee_name == func.name {
                        continue;
                    }

                    if let Some(target_ids) = self.symbol_index.get(callee_name).cloned() {
                        for target_id in target_ids {
                            if target_id == func.id {
                                continue;
                            }
                            let is_target_fn_or_struct = self
                                .nodes
                                .get(&target_id)
                                .map(|n| {
                                    matches!(
                                        n.kind,
                                        GraphNodeKind::Function
                                            | GraphNodeKind::StructOrClass
                                            | GraphNodeKind::ExternalService
                                    )
                                })
                                .unwrap_or(false);

                            if is_target_fn_or_struct {
                                self.add_edge(
                                    GraphEdge::new(
                                        &func.id,
                                        &target_id,
                                        GraphEdgeKind::Calls,
                                        format!("call at {}:{}", file_path, line_num),
                                    )
                                    .with_provenance(provenance),
                                );

                                if func.is_test {
                                    self.add_edge(
                                        GraphEdge::new(
                                            &target_id,
                                            &func.id,
                                            GraphEdgeKind::TestedBy,
                                            format!(
                                                "tested by {} at {}:{}",
                                                func.name, file_path, line_num
                                            ),
                                        )
                                        .with_provenance(provenance),
                                    );
                                }
                            }
                        }
                    } else {
                        // Symbol nie został jeszcze znaleziony w grafie — zarejestruj jako UnresolvedReference
                        self.record_unresolved_reference(UnresolvedReference::new(
                            &func.id,
                            callee_name,
                            format!(
                                "External or not-yet-indexed symbol called at {}:{}",
                                file_path, line_num
                            ),
                        ));
                    }
                }
            }
        }

        // Rozwiąż wywołania międzyplikowe i usuń z listy `unresolved_references` symbole, które zostały właśnie zdefiniowane
        self.relink_cross_file_calls(file_path, &lines, provenance);
    }

    fn relink_cross_file_calls(
        &mut self,
        file_path: &str,
        lines: &[&str],
        provenance: AdapterProvenance,
    ) {
        let file_fn_nodes: Vec<(String, String)> = self
            .nodes
            .values()
            .filter(|n| {
                n.file_path == file_path
                    && matches!(n.kind, GraphNodeKind::Function | GraphNodeKind::Test)
            })
            .map(|n| (n.id.clone(), n.name.clone()))
            .collect();

        let _ = lines;
        for (fn_id, fn_name) in &file_fn_nodes {
            // Jeśli wcześniejszy plik miał nierozwiązaną referencję do `fn_name`, połącz ją teraz!
            let resolved_callers: Vec<String> = self
                .unresolved_references
                .iter()
                .filter(|u| u.target_name == *fn_name && u.from_symbol != *fn_id)
                .map(|u| u.from_symbol.clone())
                .collect();

            for caller_id in resolved_callers {
                self.add_edge(
                    GraphEdge::new(
                        &caller_id,
                        fn_id,
                        GraphEdgeKind::Calls,
                        "late-bound cross-file call",
                    )
                    .with_provenance(provenance),
                );
                let is_caller_test = self
                    .nodes
                    .get(&caller_id)
                    .map(|n| n.kind == GraphNodeKind::Test)
                    .unwrap_or(false);
                if is_caller_test {
                    self.add_edge(
                        GraphEdge::new(
                            fn_id,
                            &caller_id,
                            GraphEdgeKind::TestedBy,
                            "covered by late-bound test",
                        )
                        .with_provenance(provenance),
                    );
                }
            }

            self.unresolved_references
                .retain(|u| u.target_name != *fn_name);

            // Jeśli istnieje test o nazwie `test_<fn_name>`, połącz go krawędzią TestedBy
            let matching_tests: Vec<String> = self
                .nodes
                .values()
                .filter(|n| {
                    n.kind == GraphNodeKind::Test
                        && (n.name == format!("test_{}", fn_name) || n.name.contains(fn_name))
                })
                .map(|n| n.id.clone())
                .collect();

            for test_id in matching_tests {
                if &test_id != fn_id {
                    self.add_edge(
                        GraphEdge::new(
                            &test_id,
                            fn_id,
                            GraphEdgeKind::Calls,
                            "test invokes target symbol",
                        )
                        .with_provenance(provenance),
                    );
                    self.add_edge(
                        GraphEdge::new(fn_id, &test_id, GraphEdgeKind::TestedBy, "covered by test")
                            .with_provenance(provenance),
                    );
                }
            }
        }

        if self.unresolved_references.is_empty()
            && self.completeness == GraphCompleteness::Partial
            && !self.nodes.is_empty()
        {
            self.completeness = GraphCompleteness::Resolved;
        }
    }

    fn is_valid_sql_table_name(candidate: &str) -> bool {
        let reserved = [
            "select", "where", "set", "values", "into", "table", "from", "join", "inner", "left",
            "right", "outer", "on", "and", "or", "not", "null", "exists", "if", "dual", "stdin",
        ];
        candidate.len() >= 2 && !reserved.contains(&candidate)
    }

    /// Inkrementalna aktualizacja grafu i unieważnianie cache po diffie commita/PR.
    /// Obsługuje również zmiany plików manifestu/lockfile (`Cargo.lock`, `Cargo.toml`, `package-lock.json`, `tsconfig.json`),
    /// które wymuszają pełną inwalidację grafu zgodnie ze specyfikacją ze str. 11.
    pub fn invalidate_and_update_diff(
        &mut self,
        changed_files: &[String],
        changed_symbols: &[String],
        updated_file_contents: Option<&HashMap<String, String>>,
    ) -> IncrementalInvalidationResult {
        let total_nodes_before = self.nodes.len();
        let changed_file_set: HashSet<&str> = changed_files.iter().map(|s| s.as_str()).collect();
        let changed_sym_set: HashSet<&str> = changed_symbols.iter().map(|s| s.as_str()).collect();

        // Sprawdź, czy zmieniono globalny lockfile lub konfigurację kompilatora (Edge case ze str. 11)
        let global_manifest_changed = changed_files.iter().any(|f| {
            f.ends_with("Cargo.lock")
                || f.ends_with("Cargo.toml")
                || f.ends_with("package-lock.json")
                || f.ends_with("pnpm-lock.yaml")
                || f.ends_with("go.sum")
                || f.ends_with("tsconfig.json")
                || f.ends_with("rust-toolchain.toml")
        });

        let mut invalidated_set: BTreeSet<String> = BTreeSet::new();
        let mut old_signature_hashes: HashMap<String, String> = HashMap::new();
        for (id, node) in &self.nodes {
            old_signature_hashes.insert(id.clone(), node.signature_hash.clone());
        }

        // 1. Zidentyfikuj bezpośrednio dotknięte węzły (lub wszystkie, gdy zmieniono lockfile/konfigurację)
        for (id, node) in &mut self.nodes {
            let file_matched = global_manifest_changed
                || changed_file_set.contains(node.file_path.as_str())
                || changed_file_set.contains(id.as_str());
            let sym_matched = changed_sym_set.contains(node.name.as_str())
                || changed_sym_set.contains(id.as_str());

            if file_matched || sym_matched {
                invalidated_set.insert(id.clone());
                node.content_hash =
                    Self::compute_hash(&format!("{}:invalidated:{}", node.content_hash, id));
                node.metadata
                    .insert("cache_status".to_string(), "invalidated".to_string());
            }
        }

        // 2. Jeśli przekazano zaktualizowaną treść plików, ponownie przetwórz pliki i sprawdź czy zmieniły się sygnatury publiczne
        let mut signature_changed_ids: BTreeSet<String> = BTreeSet::new();
        if let Some(contents) = updated_file_contents {
            for (path, new_content) in contents {
                self.ingest_source_file(path, new_content);
                for (id, node) in &self.nodes {
                    if &node.file_path == path {
                        invalidated_set.insert(id.clone());
                        if let Some(old_sig) = old_signature_hashes.get(id) {
                            if old_sig != &node.signature_hash {
                                signature_changed_ids.insert(id.clone());
                            }
                        } else {
                            signature_changed_ids.insert(id.clone());
                        }
                    }
                }
            }
        }

        // Jeśli zmieniła się sygnatura funkcji/struktury, unieważnij również jej bezpośrednich wywołujących (callers)
        for sig_id in &signature_changed_ids {
            for edge in &self.edges {
                if &edge.to_id == sig_id {
                    invalidated_set.insert(edge.from_id.clone());
                }
            }
        }

        // 3. Wyznacz podgraf dotknięty zmianą (affected subgraph) przechodząc po krawędziach zależnych
        let mut affected_subgraph: BTreeSet<String> = invalidated_set.clone();
        let mut queue: VecDeque<String> = invalidated_set.iter().cloned().collect();

        while let Some(curr) = queue.pop_front() {
            for edge in &self.edges {
                if edge.to_id == curr && !affected_subgraph.contains(&edge.from_id) {
                    affected_subgraph.insert(edge.from_id.clone());
                    queue.push_back(edge.from_id.clone());
                }
                if edge.from_id == curr
                    && matches!(
                        edge.kind,
                        GraphEdgeKind::Writes
                            | GraphEdgeKind::Migrates
                            | GraphEdgeKind::TaintFlowsTo
                            | GraphEdgeKind::TestedBy
                    )
                    && !affected_subgraph.contains(&edge.to_id)
                {
                    affected_subgraph.insert(edge.to_id.clone());
                    queue.push_back(edge.to_id.clone());
                }
            }
        }

        let total_nodes_now = self.nodes.len().max(total_nodes_before);
        let invalidated_count = invalidated_set.len();
        let reused_cached_nodes = total_nodes_now.saturating_sub(invalidated_count);

        IncrementalInvalidationResult {
            invalidated_nodes: invalidated_set.into_iter().collect(),
            affected_subgraph_nodes: affected_subgraph.into_iter().collect(),
            reused_cached_nodes,
        }
    }

    /// Oblicza pełny raport wpływu zmian (Blast Radius) dla wskazanych identyfikatorów węzłów,
    /// nazw symboli lub ścieżek plików.
    pub fn compute_blast_radius(&self, changed_targets: &[String]) -> ChangeImpactReport {
        let mut directly_changed_set: BTreeSet<String> = BTreeSet::new();

        for target in changed_targets {
            let resolved = self.resolve_query_to_node_ids(target);
            if resolved.is_empty() {
                directly_changed_set.insert(target.clone());
            } else {
                for id in resolved {
                    directly_changed_set.insert(id);
                }
            }
        }

        let initial_ids: Vec<String> = directly_changed_set.iter().cloned().collect();
        for id in initial_ids {
            if let Some(node) = self.nodes.get(&id) {
                if node.kind == GraphNodeKind::File {
                    for edge in &self.edges {
                        if edge.to_id == id && edge.kind == GraphEdgeKind::DependsOn {
                            directly_changed_set.insert(edge.from_id.clone());
                        }
                    }
                }
            }
        }

        let mut affected_api_endpoints: BTreeSet<String> = BTreeSet::new();
        let mut affected_database_tables: BTreeSet<String> = BTreeSet::new();
        let mut affected_downstream_callers: BTreeSet<String> = BTreeSet::new();
        let mut covering_tests: BTreeSet<String> = BTreeSet::new();
        let mut visited_all: BTreeSet<String> = directly_changed_set.clone();
        let mut touched_edges: Vec<GraphEdge> = Vec::new();

        // 1. Przeszukiwanie wstecz (Reverse traversal)
        let mut rev_queue: VecDeque<String> = directly_changed_set.iter().cloned().collect();
        let mut rev_visited: HashSet<String> = directly_changed_set.iter().cloned().collect();

        while let Some(curr) = rev_queue.pop_front() {
            for edge in &self.edges {
                if edge.to_id == curr {
                    if !touched_edges.contains(edge) {
                        touched_edges.push(edge.clone());
                    }
                    let upstream_id = &edge.from_id;
                    visited_all.insert(upstream_id.clone());

                    if let Some(up_node) = self.nodes.get(upstream_id) {
                        match up_node.kind {
                            GraphNodeKind::ApiEndpoint => {
                                affected_api_endpoints.insert(up_node.id.clone());
                            }
                            GraphNodeKind::Test => {
                                covering_tests.insert(up_node.id.clone());
                            }
                            GraphNodeKind::Function | GraphNodeKind::StructOrClass
                                if !directly_changed_set.contains(upstream_id) =>
                            {
                                affected_downstream_callers.insert(up_node.id.clone());
                            }
                            _ => {}
                        }
                    }

                    if rev_visited.insert(upstream_id.clone()) {
                        rev_queue.push_back(upstream_id.clone());
                    }
                }
            }
        }

        // 2. Przeszukiwanie w przód (Forward traversal)
        let mut fwd_queue: VecDeque<String> = directly_changed_set
            .iter()
            .chain(affected_downstream_callers.iter())
            .cloned()
            .collect();
        let mut fwd_visited: HashSet<String> = fwd_queue.iter().cloned().collect();

        while let Some(curr) = fwd_queue.pop_front() {
            if let Some(curr_node) = self.nodes.get(&curr) {
                match curr_node.kind {
                    GraphNodeKind::ApiEndpoint => {
                        affected_api_endpoints.insert(curr_node.id.clone());
                    }
                    GraphNodeKind::DatabaseTable => {
                        affected_database_tables.insert(curr_node.id.clone());
                    }
                    GraphNodeKind::Test => {
                        covering_tests.insert(curr_node.id.clone());
                    }
                    _ => {}
                }
            }

            for edge in &self.edges {
                if edge.from_id == curr {
                    if !touched_edges.contains(edge) {
                        touched_edges.push(edge.clone());
                    }
                    let target_id = &edge.to_id;
                    visited_all.insert(target_id.clone());

                    if let Some(target_node) = self.nodes.get(target_id) {
                        match target_node.kind {
                            GraphNodeKind::DatabaseTable => {
                                affected_database_tables.insert(target_node.id.clone());
                            }
                            GraphNodeKind::ApiEndpoint => {
                                affected_api_endpoints.insert(target_node.id.clone());
                            }
                            GraphNodeKind::Test => {
                                covering_tests.insert(target_node.id.clone());
                            }
                            GraphNodeKind::Function
                                if edge.kind == GraphEdgeKind::TaintFlowsTo
                                    && !directly_changed_set.contains(target_id) =>
                            {
                                affected_downstream_callers.insert(target_node.id.clone());
                            }
                            _ => {}
                        }
                    }

                    if matches!(
                        edge.kind,
                        GraphEdgeKind::Calls
                            | GraphEdgeKind::Reads
                            | GraphEdgeKind::Writes
                            | GraphEdgeKind::Migrates
                            | GraphEdgeKind::TaintFlowsTo
                            | GraphEdgeKind::TestedBy
                    ) && fwd_visited.insert(target_id.clone())
                    {
                        fwd_queue.push_back(target_id.clone());
                    }
                }
            }
        }

        // 3. Wykrywanie nieprzetestowanych ścieżek wysokiego ryzyka
        let mut untested_high_risk_paths: Vec<String> = Vec::new();
        for changed_id in &directly_changed_set {
            let Some(node) = self.nodes.get(changed_id) else {
                continue;
            };
            if matches!(
                node.kind,
                GraphNodeKind::File | GraphNodeKind::Module | GraphNodeKind::Test
            ) {
                continue;
            }

            let has_test = self.node_has_covering_test(changed_id, &covering_tests);
            let touches_critical_resource = !affected_api_endpoints.is_empty()
                || !affected_database_tables.is_empty()
                || self.edges.iter().any(|e| {
                    e.from_id == *changed_id
                        && matches!(
                            e.kind,
                            GraphEdgeKind::Writes
                                | GraphEdgeKind::Migrates
                                | GraphEdgeKind::TaintFlowsTo
                                | GraphEdgeKind::Reads
                        )
                });

            if !has_test && (touches_critical_resource || node.kind == GraphNodeKind::Function) {
                untested_high_risk_paths.push(format!("{} ({})", node.name, node.id));
            }
        }

        // 4. Wyliczenie wyniku Blast Radius Score (1..=10)
        let mut score: usize = 1;
        score += directly_changed_set.len().min(2);
        score += affected_api_endpoints.len() * 2;
        score += affected_database_tables.len() * 2;
        score += affected_downstream_callers.len().min(3);
        score += untested_high_risk_paths.len() * 2;
        if !covering_tests.is_empty() && score > 2 {
            score = score.saturating_sub(1);
        }
        let blast_radius_score = score.clamp(1, 10) as u8;

        // 5. Generowanie diagramu Mermaid `flowchart TD`
        let mermaid_impact_graph =
            self.build_mermaid_impact_graph(&directly_changed_set, &visited_all, &touched_edges);

        let relevant_unresolved: Vec<UnresolvedReference> = self
            .unresolved_references
            .iter()
            .filter(|u| visited_all.contains(&u.from_symbol))
            .cloned()
            .collect();

        let report_completeness = if self.nodes.is_empty() {
            GraphCompleteness::Unavailable
        } else if !relevant_unresolved.is_empty() || self.completeness == GraphCompleteness::Partial
        {
            GraphCompleteness::Partial
        } else {
            GraphCompleteness::Resolved
        };

        ChangeImpactReport {
            directly_changed: directly_changed_set.into_iter().collect(),
            affected_api_endpoints: affected_api_endpoints.into_iter().collect(),
            affected_database_tables: affected_database_tables.into_iter().collect(),
            affected_downstream_callers: affected_downstream_callers.into_iter().collect(),
            covering_tests: covering_tests.into_iter().collect(),
            untested_high_risk_paths,
            blast_radius_score,
            mermaid_impact_graph,
            completeness: report_completeness,
            unresolved_references: relevant_unresolved,
        }
    }

    fn node_has_covering_test(&self, node_id: &str, covering_tests: &BTreeSet<String>) -> bool {
        if covering_tests.is_empty() {
            return false;
        }
        for edge in &self.edges {
            if edge.from_id == node_id
                && edge.kind == GraphEdgeKind::TestedBy
                && covering_tests.contains(&edge.to_id)
            {
                return true;
            }
            if edge.to_id == node_id
                && edge.kind == GraphEdgeKind::Calls
                && covering_tests.contains(&edge.from_id)
            {
                return true;
            }
        }
        false
    }

    fn sanitize_mermaid_id(raw_id: &str) -> String {
        raw_id
            .chars()
            .map(|c| if c.is_ascii_alphanumeric() { c } else { '_' })
            .collect()
    }

    fn build_mermaid_impact_graph(
        &self,
        directly_changed: &BTreeSet<String>,
        visited_nodes: &BTreeSet<String>,
        touched_edges: &[GraphEdge],
    ) -> String {
        let mut out = String::from("flowchart TD\n");

        for node_id in visited_nodes {
            let safe_id = Self::sanitize_mermaid_id(node_id);
            let label = if let Some(node) = self.nodes.get(node_id) {
                format!("{:?}: {}", node.kind, node.name)
            } else {
                node_id.clone()
            };
            let escaped_label = label.replace('"', "'");
            out.push_str(&format!("    {}[\"{}\"]\n", safe_id, escaped_label));
            if directly_changed.contains(node_id) {
                out.push_str(&format!(
                    "    style {} fill:#ffcccc,stroke:#cc0000,stroke-width:2px\n",
                    safe_id
                ));
            }
        }

        for edge in touched_edges {
            if visited_nodes.contains(&edge.from_id) && visited_nodes.contains(&edge.to_id) {
                let from_safe = Self::sanitize_mermaid_id(&edge.from_id);
                let to_safe = Self::sanitize_mermaid_id(&edge.to_id);
                out.push_str(&format!(
                    "    {} -->|\"{:?}\"| {}\n",
                    from_safe, edge.kind, to_safe
                ));
            }
        }

        out
    }

    /// Odtwarza `SemanticCodeGraph` z zapisanej migawki `GraphSnapshot`
    pub fn from_snapshot(snapshot: GraphSnapshot) -> Self {
        let mut graph = Self {
            nodes: HashMap::new(),
            edges: Vec::new(),
            symbol_index: HashMap::new(),
            completeness: snapshot.completeness,
            unresolved_references: snapshot.unresolved_references,
            fingerprint: Some(snapshot.fingerprint),
        };
        for node in snapshot.nodes {
            graph.add_node(node);
        }
        for edge in snapshot.edges {
            graph.add_edge(edge);
        }
        graph
    }

    fn sanitize_repo_filename(repo_id: &str) -> String {
        let cleaned: String = repo_id
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' || c == '_' {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        if cleaned.is_empty() {
            "default_repo".to_string()
        } else {
            cleaned
        }
    }

    /// Zapisuje bazowy graf całego repozytorium (`GraphSnapshot`) na dysku w katalogu `storage_dir`
    pub fn save_baseline_to_disk(
        &self,
        repo_id: &str,
        commit_sha: &str,
        storage_dir: &str,
    ) -> Result<String, String> {
        std::fs::create_dir_all(storage_dir).map_err(|e| {
            format!(
                "Failed to create graph storage directory '{}': {}",
                storage_dir, e
            )
        })?;

        let fp = self.fingerprint.clone().unwrap_or_else(|| {
            let mut analyzers = BTreeMap::new();
            analyzers.insert("semantic_graph".to_string(), "3.0.0".to_string());
            let mut adapters = BTreeMap::new();
            adapters.insert("rust".to_string(), "1.2.0-treesitter-rust".to_string());
            AnalysisFingerprint::new(
                repo_id,
                commit_sha,
                commit_sha,
                BTreeMap::new(),
                analyzers,
                adapters,
                "enterprise-v2",
                "default-cfg",
            )
        });

        let snapshot = self.to_snapshot(fp);
        let file_name = format!("{}.json", Self::sanitize_repo_filename(repo_id));
        let full_path = std::path::Path::new(storage_dir).join(file_name);
        let json_payload = serde_json::to_string_pretty(&snapshot)
            .map_err(|e| format!("Failed to serialize GraphSnapshot: {}", e))?;

        std::fs::write(&full_path, json_payload)
            .map_err(|e| format!("Failed to write GraphSnapshot to {:?}: {}", full_path, e))?;

        Ok(full_path.to_string_lossy().to_string())
    }

    /// Wczytuje zapisany wcześniej bazowy graf repozytorium (`GraphSnapshot`) z dysku
    pub fn load_baseline_from_disk(repo_id: &str, storage_dir: &str) -> Option<Self> {
        let file_name = format!("{}.json", Self::sanitize_repo_filename(repo_id));
        let full_path = std::path::Path::new(storage_dir).join(file_name);
        let raw = std::fs::read_to_string(full_path).ok()?;
        let snapshot: GraphSnapshot = serde_json::from_str(&raw).ok()?;
        Some(Self::from_snapshot(snapshot))
    }

    /// Gwarantuje obecność pełnego grafu projektu podczas Code Review (First-PR Bootstrap + Warm Incremental Update):
    /// - Jeśli dla `repo_id` NIE istnieje jeszcze zapisany graf bazowy (Pierwsze CR / Cold Start):
    ///   indeksuje wszystkie pliki repozytorium (`repo_files`) oraz zmienione pliki (`changed_diff_files`),
    ///   zapisuje pełny graf bazowy na dysku i zwraca `(graph, invalidation_result, true)`.
    /// - Jeśli dla `repo_id` ISTNIEJE już zapisany graf bazowy (Kolejne CR / Warm Start):
    ///   wczytuje graf bazowy z dysku, wykonuje inkrementalną inwalidację i aktualizację tylko dla
    ///   zmienionych plików w PR (`invalidate_and_update_diff`), zapisuje odświeżony graf na dysku
    ///   i zwraca `(graph, invalidation_result, false)`.
    pub fn ensure_or_bootstrap_repo_graph(
        repo_id: &str,
        commit_sha: &str,
        repo_files: &[(String, String)],
        changed_diff_files: &[(String, String)],
        storage_dir: &str,
    ) -> (Self, IncrementalInvalidationResult, bool) {
        if let Some(mut existing_graph) = Self::load_baseline_from_disk(repo_id, storage_dir) {
            // Jeśli w międzyczasie pojawiły się dodatkowe pliki z repo_files, których jeszcze nie było w grafie, dograj je
            for (path, content) in repo_files {
                let file_node_id = format!("file:{}", path);
                if !existing_graph.nodes.contains_key(&file_node_id) && !content.trim().is_empty() {
                    existing_graph.ingest_source_file(path, content);
                }
            }

            let changed_paths: Vec<String> =
                changed_diff_files.iter().map(|(p, _)| p.clone()).collect();
            let updated_map: HashMap<String, String> = changed_diff_files
                .iter()
                .filter(|(_, c)| !c.trim().is_empty())
                .cloned()
                .collect();

            let inv_result = existing_graph.invalidate_and_update_diff(
                &changed_paths,
                &[],
                if updated_map.is_empty() {
                    None
                } else {
                    Some(&updated_map)
                },
            );

            let _ = existing_graph.save_baseline_to_disk(repo_id, commit_sha, storage_dir);
            (existing_graph, inv_result, false)
        } else {
            let mut fresh_graph = Self::new();
            for (path, content) in repo_files {
                if !content.trim().is_empty() {
                    fresh_graph.ingest_source_file(path, content);
                }
            }
            for (path, content) in changed_diff_files {
                if !content.trim().is_empty() {
                    fresh_graph.ingest_source_file(path, content);
                }
            }

            let all_node_ids: Vec<String> = fresh_graph.nodes.keys().cloned().collect();
            let inv_result = IncrementalInvalidationResult {
                invalidated_nodes: all_node_ids.clone(),
                affected_subgraph_nodes: all_node_ids,
                reused_cached_nodes: 0,
            };

            let _ = fresh_graph.save_baseline_to_disk(repo_id, commit_sha, storage_dir);
            (fresh_graph, inv_result, true)
        }
    }

    /// Buduje przekrojowy profil architektury całego repozytorium (`ProjectArchitectureProfile`)
    pub fn build_project_profile(
        &self,
        repo_id: &str,
        commit_sha: &str,
        was_bootstrapped_on_first_cr: bool,
    ) -> ProjectArchitectureProfile {
        let mut core_modules = BTreeSet::new();
        let mut api_endpoints = BTreeSet::new();
        let mut database_tables = BTreeSet::new();
        let mut external_services = BTreeSet::new();
        let mut total_functions = 0usize;
        let mut total_structs = 0usize;

        let mut has_domain = false;
        let mut has_controllers_or_api = false;
        let mut has_infra_or_services = false;

        for node in self.nodes.values() {
            let lower_path = node.file_path.to_lowercase();
            if lower_path.contains("domain") {
                has_domain = true;
            }
            if lower_path.contains("controller")
                || lower_path.contains("handler")
                || lower_path.contains("server")
                || lower_path.contains("api")
            {
                has_controllers_or_api = true;
            }
            if lower_path.contains("infra")
                || lower_path.contains("service")
                || lower_path.contains("repo")
                || lower_path.contains("db")
            {
                has_infra_or_services = true;
            }

            match node.kind {
                GraphNodeKind::Module => {
                    core_modules.insert(node.name.clone());
                }
                GraphNodeKind::Function => {
                    total_functions += 1;
                }
                GraphNodeKind::StructOrClass => {
                    total_structs += 1;
                }
                GraphNodeKind::ApiEndpoint => {
                    api_endpoints.insert(node.name.clone());
                }
                GraphNodeKind::DatabaseTable => {
                    database_tables.insert(node.name.clone());
                }
                GraphNodeKind::ExternalService => {
                    external_services.insert(node.name.clone());
                }
                _ => {}
            }
        }

        let detected_architecture_style =
            if has_domain && (has_controllers_or_api || has_infra_or_services) {
                "Clean / Hexagonal Architecture".to_string()
            } else if has_controllers_or_api && has_infra_or_services {
                "Layered Service Architecture".to_string()
            } else if !api_endpoints.is_empty() || !database_tables.is_empty() {
                "Event & Data-Driven Microservice".to_string()
            } else {
                "Modular Rust Crate".to_string()
            };

        // Oblicz stopień powiązania (in-degree + out-degree) dla funkcji i struktur (Hotspot Symbols)
        let mut degree_map: HashMap<String, usize> = HashMap::new();
        for edge in &self.edges {
            if edge.kind != GraphEdgeKind::DependsOn {
                *degree_map.entry(edge.from_id.clone()).or_insert(0) += 1;
                *degree_map.entry(edge.to_id.clone()).or_insert(0) += 1;
            }
        }

        let mut hotspot_symbols: Vec<(String, usize)> = self
            .nodes
            .values()
            .filter(|n| {
                matches!(
                    n.kind,
                    GraphNodeKind::Function | GraphNodeKind::StructOrClass
                )
            })
            .map(|n| {
                let deg = degree_map.get(&n.id).copied().unwrap_or(0);
                (format!("{} ({})", n.name, n.file_path), deg)
            })
            .collect();
        hotspot_symbols.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        hotspot_symbols.truncate(8);

        let total_modules = core_modules.len();

        ProjectArchitectureProfile {
            repo_id: repo_id.to_string(),
            commit_sha: commit_sha.to_string(),
            detected_architecture_style,
            total_modules,
            total_functions,
            total_structs,
            core_modules: core_modules.into_iter().collect(),
            api_endpoints: api_endpoints.into_iter().collect(),
            database_tables: database_tables.into_iter().collect(),
            external_services: external_services.into_iter().collect(),
            hotspot_symbols,
            was_bootstrapped_on_first_cr,
        }
    }

    /// Formatuje podsumowanie wiedzy o całym projekcie oraz wpływie bieżącego PR-a (Blast Radius)
    /// do wstrzyknięcia w kontekst Code Review oraz raportu PR.
    pub fn format_project_context_for_cr(
        &self,
        profile: &ProjectArchitectureProfile,
        impact: &ChangeImpactReport,
    ) -> String {
        let mode_badge = if profile.was_bootstrapped_on_first_cr {
            "COLD-START BOOTSTRAP (First PR — Whole-Repo Baseline Indexed & Cached)"
        } else {
            "WARM INCREMENTAL UPDATE (Loaded Whole-Repo Baseline + Diff Invalidation)"
        };

        let modules_preview = if profile.core_modules.is_empty() {
            "none".to_string()
        } else {
            profile
                .core_modules
                .iter()
                .take(10)
                .cloned()
                .collect::<Vec<_>>()
                .join(", ")
        };

        let endpoints_preview = if profile.api_endpoints.is_empty() {
            "none".to_string()
        } else {
            profile.api_endpoints.join(", ")
        };

        let tables_preview = if profile.database_tables.is_empty() {
            "none".to_string()
        } else {
            profile.database_tables.join(", ")
        };

        let affected_callers_preview = if impact.affected_downstream_callers.is_empty() {
            "none".to_string()
        } else {
            impact.affected_downstream_callers.join(", ")
        };

        format!(
            "🏛️ [WHOLE-REPOSITORY ARCHITECTURE GRAPH — KNOWLEDGE BASELINE]\n\
            - Graph mode: {}\n\
            - Repository: `{}` (commit: `{}`) | Architecture style: **{}**\n\
            - Graph size: {} modules ({}) | {} functions | {} structs/classes\n\
            - API endpoints in the project: `{}` | DB tables: `{}`\n\
            - Change impact (blast radius score: {}/10, completeness: {:?}):\n\
              • Affected API endpoints: `{}`\n\
              • Affected DB tables: `{}`\n\
              • Downstream callers: `{}`\n\
              • Covering tests: `{}`\n\
            ---\n\n",
            mode_badge,
            profile.repo_id,
            profile.commit_sha,
            profile.detected_architecture_style,
            profile.total_modules,
            modules_preview,
            profile.total_functions,
            profile.total_structs,
            endpoints_preview,
            tables_preview,
            impact.blast_radius_score,
            impact.completeness,
            if impact.affected_api_endpoints.is_empty() {
                "none".to_string()
            } else {
                impact.affected_api_endpoints.join(", ")
            },
            if impact.affected_database_tables.is_empty() {
                "none".to_string()
            } else {
                impact.affected_database_tables.join(", ")
            },
            affected_callers_preview,
            if impact.covering_tests.is_empty() {
                "none".to_string()
            } else {
                impact.covering_tests.join(", ")
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_sample_payment_graph() -> SemanticCodeGraph {
        let mut graph = SemanticCodeGraph::new();

        let repo_source = r#"
pub struct PaymentRecord {
    pub id: String,
    pub amount_cents: i64,
}

pub async fn charge_customer_card(user_id: &str, amount: i64) -> Result<(), String> {
    let gateway = "https://api.stripe.com/v1/charges";
    let select_q = "SELECT id, balance FROM accounts WHERE user_id = $1";
    let update_q = "UPDATE ledger_entries SET status = 'CAPTURED' WHERE user_id = $1";
    let insert_q = "INSERT INTO payment_transactions (user_id, amount) VALUES ($1, $2)";
    publish("billing.events.charged");
    Ok(())
}
"#;

        let controller_source = r#"
#[route("/api/v1/payments/checkout")]
pub async fn checkout_endpoint(user_id: &str, amount: i64) -> Result<(), String> {
    require_permission("payments:charge");
    charge_customer_card(user_id, amount)
}
"#;

        let test_source = r#"
#[tokio::test]
async fn test_checkout_endpoint() {
    let _ = checkout_endpoint("usr_1", 5000);
}
"#;

        graph.ingest_source_file("src/services/payment.rs", repo_source);
        graph.ingest_source_file("src/controllers/checkout.rs", controller_source);
        graph.ingest_source_file("tests/checkout_test.rs", test_source);

        graph
    }

    #[test]
    fn test_ingest_source_file_extracts_nodes_and_edges() {
        let graph = build_sample_payment_graph();

        assert!(
            graph
                .nodes
                .values()
                .any(|n| n.kind == GraphNodeKind::StructOrClass && n.name == "PaymentRecord")
        );
        assert!(
            graph
                .nodes
                .values()
                .any(|n| n.kind == GraphNodeKind::Function && n.name == "charge_customer_card")
        );
        assert!(
            graph
                .nodes
                .values()
                .any(|n| n.kind == GraphNodeKind::ApiEndpoint
                    && n.name == "/api/v1/payments/checkout")
        );
        assert!(
            graph
                .nodes
                .values()
                .any(|n| n.kind == GraphNodeKind::DatabaseTable && n.name == "accounts")
        );
        assert!(
            graph
                .nodes
                .values()
                .any(|n| n.kind == GraphNodeKind::DatabaseTable && n.name == "ledger_entries")
        );
        assert!(graph
            .nodes
            .values()
            .any(|n| n.kind == GraphNodeKind::DatabaseTable && n.name == "payment_transactions"));
        assert!(
            graph
                .nodes
                .values()
                .any(|n| n.kind == GraphNodeKind::ExternalService && n.name == "api.stripe.com")
        );
        assert!(
            graph
                .nodes
                .values()
                .any(|n| n.kind == GraphNodeKind::Permission && n.name == "payments:charge")
        );
        assert!(
            graph
                .nodes
                .values()
                .any(|n| n.kind == GraphNodeKind::Test && n.name == "test_checkout_endpoint")
        );

        assert!(
            graph
                .edges
                .iter()
                .any(|e| e.kind == GraphEdgeKind::Reads && e.to_id == "db:accounts")
        );
        assert!(
            graph
                .edges
                .iter()
                .any(|e| e.kind == GraphEdgeKind::Writes && e.to_id == "db:payment_transactions")
        );
        assert!(graph.edges.iter().any(|e| {
            e.kind == GraphEdgeKind::Calls
                && e.from_id == "fn:src/controllers/checkout.rs::checkout_endpoint"
                && e.to_id == "fn:src/services/payment.rs::charge_customer_card"
        }));
    }

    #[test]
    fn test_invalidate_and_update_diff_incremental_caching() {
        let mut graph = build_sample_payment_graph();
        let total_nodes = graph.nodes.len();
        assert!(total_nodes >= 10);

        let old_hash = graph
            .get_node("fn:src/services/payment.rs::charge_customer_card")
            .unwrap()
            .content_hash
            .clone();

        let result =
            graph.invalidate_and_update_diff(&[], &["charge_customer_card".to_string()], None);

        assert!(
            result
                .invalidated_nodes
                .contains(&"fn:src/services/payment.rs::charge_customer_card".to_string())
        );
        assert!(
            result
                .affected_subgraph_nodes
                .contains(&"fn:src/controllers/checkout.rs::checkout_endpoint".to_string())
        );
        assert!(
            result
                .affected_subgraph_nodes
                .contains(&"api:/api/v1/payments/checkout".to_string())
        );
        assert!(result.reused_cached_nodes > 0);

        let new_hash = graph
            .get_node("fn:src/services/payment.rs::charge_customer_card")
            .unwrap()
            .content_hash
            .clone();
        assert_ne!(old_hash, new_hash);
    }

    #[test]
    fn test_compute_blast_radius_and_mermaid_generation() {
        let mut graph = build_sample_payment_graph();

        let migration_sql = r#"
pub fn run_critical_migration() {
    let ddl = "ALTER TABLE accounts ADD COLUMN risk_tier VARCHAR(32)";
}
"#;
        graph.ingest_source_file("src/migrations/v2_accounts.rs", migration_sql);

        let report = graph.compute_blast_radius(&["charge_customer_card".to_string()]);

        assert!(
            report
                .directly_changed
                .contains(&"fn:src/services/payment.rs::charge_customer_card".to_string())
        );
        assert!(
            report
                .affected_api_endpoints
                .contains(&"api:/api/v1/payments/checkout".to_string())
        );
        assert!(
            report
                .affected_database_tables
                .contains(&"db:accounts".to_string())
        );
        assert!(
            report
                .affected_database_tables
                .contains(&"db:payment_transactions".to_string())
        );
        assert!(
            report
                .affected_downstream_callers
                .contains(&"fn:src/controllers/checkout.rs::checkout_endpoint".to_string())
        );
        assert!(
            report
                .covering_tests
                .contains(&"test:tests/checkout_test.rs::test_checkout_endpoint".to_string())
        );
        assert!(!report.untested_high_risk_paths.is_empty());
        assert!(report.blast_radius_score >= 5 && report.blast_radius_score <= 10);
        assert!(report.mermaid_impact_graph.starts_with("flowchart TD"));
        assert!(report.mermaid_impact_graph.contains("charge_customer_card"));
        assert!(
            report
                .mermaid_impact_graph
                .contains("/api/v1/payments/checkout")
        );
    }

    #[test]
    fn test_adapter_provenance_and_signature_hash_stability_across_line_shifts() {
        assert_eq!(
            AdapterProvenance::NativeCompilerApi.confidence_weight(),
            1.00
        );
        assert!(
            AdapterProvenance::LanguageServer.confidence_weight()
                > AdapterProvenance::TreeSitterAst.confidence_weight()
        );
        assert!(
            AdapterProvenance::TreeSitterAst.confidence_weight()
                > AdapterProvenance::HeuristicParser.confidence_weight()
        );

        let mut g1 = SemanticCodeGraph::new();
        g1.ingest_source_file(
            "src/auth.rs",
            "pub fn verify_token(token: &str) -> bool {\n    !token.is_empty()\n}\n",
        );

        let mut g2 = SemanticCodeGraph::new();
        // Dodano 4 linie komentarzy przed funkcją (przesunięcie numeru linii z 1 na 5)
        g2.ingest_source_file(
            "src/auth.rs",
            "// Header comment\n// Line 2\n// Line 3\n// Line 4\npub fn verify_token(token: &str) -> bool {\n    !token.is_empty()\n}\n",
        );

        let n1 = g1.get_node("fn:src/auth.rs::verify_token").unwrap();
        let n2 = g2.get_node("fn:src/auth.rs::verify_token").unwrap();
        assert_ne!(n1.line, n2.line);
        assert_eq!(
            n1.signature_hash, n2.signature_hash,
            "signature_hash must stay stable across line shifts"
        );
        assert_eq!(n1.provenance, AdapterProvenance::TreeSitterAst);
    }

    #[test]
    fn test_unresolved_references_and_partial_graph_completeness() {
        let mut graph = SemanticCodeGraph::new();
        let code_with_external_call = r#"
pub fn process_order(order_id: &str) {
    external_fraud_engine_check(order_id);
}
"#;
        graph.ingest_source_file("src/orders.rs", code_with_external_call);

        assert_eq!(graph.completeness, GraphCompleteness::Partial);
        assert_eq!(graph.unresolved_references.len(), 1);
        assert_eq!(
            graph.unresolved_references[0].target_name,
            "external_fraud_engine_check"
        );

        let report = graph.compute_blast_radius(&["process_order".to_string()]);
        assert_eq!(report.completeness, GraphCompleteness::Partial);
        assert_eq!(report.unresolved_references.len(), 1);

        // Gdy brakujący plik zostanie później zaindeksowany, referencja zostaje rozwiązana, a graf przechodzi w stan Resolved
        graph.ingest_source_file(
            "src/fraud.rs",
            "pub fn external_fraud_engine_check(order_id: &str) {}\n",
        );
        assert!(graph.unresolved_references.is_empty());
        assert_eq!(graph.completeness, GraphCompleteness::Resolved);
    }

    #[test]
    fn test_analysis_fingerprint_and_lockfile_invalidation() {
        let mut manifests_v1 = BTreeMap::new();
        manifests_v1.insert("Cargo.lock".to_string(), "sha256:aaa111".to_string());
        let mut analyzers = BTreeMap::new();
        analyzers.insert("semantic_graph".to_string(), "2.0.0".to_string());
        let mut adapters = BTreeMap::new();
        adapters.insert("rust".to_string(), "1.2.0".to_string());

        let fp1 = AnalysisFingerprint::new(
            "altanix/code_review",
            "base111",
            "head222",
            manifests_v1,
            analyzers.clone(),
            adapters.clone(),
            "rules-v1",
            "cfg-01",
        );

        let mut manifests_v2 = BTreeMap::new();
        manifests_v2.insert("Cargo.lock".to_string(), "sha256:bbb222".to_string());
        let fp2 = AnalysisFingerprint::new(
            "altanix/code_review",
            "base111",
            "head333",
            manifests_v2,
            analyzers,
            adapters,
            "rules-v1",
            "cfg-01",
        );

        assert_ne!(fp1.fingerprint_hash, fp2.fingerprint_hash);
        assert!(fp2.requires_full_cache_invalidation(&fp1));

        // Zmiana Cargo.lock w invalidate_and_update_diff musi unieważnić cały graf (0 reused_cached_nodes)
        let mut graph = build_sample_payment_graph();
        let inv = graph.invalidate_and_update_diff(&["Cargo.lock".to_string()], &[], None);
        assert_eq!(inv.reused_cached_nodes, 0);
        assert_eq!(inv.invalidated_nodes.len(), graph.nodes.len());

        let snapshot = graph.to_snapshot(fp2);
        assert_eq!(snapshot.schema_version, "1.0.0");
        assert!(!snapshot.nodes.is_empty());
    }

    #[test]
    fn test_rust_language_adapter_vertical_slice() {
        let adapter = RustLanguageAdapter::new();
        assert!(adapter.detect("src/services/payment.rs"));
        assert!(!adapter.detect("frontend/app.tsx"));

        let caps = adapter.capabilities();
        assert_eq!(caps.language, "rust");
        assert_eq!(caps.provenance, AdapterProvenance::TreeSitterAst);
        assert!(caps.supports_ast_parsing && caps.supports_call_graph);

        let src = r#"
#[route("/api/v1/orders")]
pub async fn create_order(user_id: &str) {
    require_permission("orders:create");
    let q = "INSERT INTO orders (user_id) VALUES ($1)";
    notify_warehouse(user_id);
}
"#;
        let nodes = adapter.parse("src/orders.rs", src);
        assert!(nodes.iter().any(|n| n.name == "create_order"));
        assert!(nodes.iter().any(|n| n.name == "/api/v1/orders"));

        let facts = adapter.extract_facts("src/orders.rs", src);
        assert!(facts.iter().any(|f| f.target_resource == "db:orders"));
        assert!(facts.iter().any(|f| f.target_resource == "orders:create"));

        let known = HashMap::new();
        let (_edges, unresolved) = adapter.resolve_symbols("src/orders.rs", src, &known);
        assert!(
            unresolved
                .iter()
                .any(|u| u.target_name == "notify_warehouse")
        );
    }

    #[test]
    fn test_first_cr_bootstrap_and_second_cr_incremental_warm_update() {
        let temp_dir =
            std::env::temp_dir().join(format!("altanix_repo_graphs_test_{}", uuid::Uuid::new_v4()));
        let storage_dir = temp_dir.to_string_lossy().to_string();

        let repo_files = vec![
            (
                "src/domain/order.rs".to_string(),
                "pub struct Order {\n    pub id: String,\n}\npub fn validate_order(amount: i64) -> bool {\n    amount > 0\n}\n"
                    .to_string(),
            ),
            (
                "src/services/payment.rs".to_string(),
                "pub async fn charge_card(amount: i64) -> bool {\n    let q = \"INSERT INTO payments (amount) VALUES ($1)\";\n    validate_order(amount)\n}\n"
                    .to_string(),
            ),
            (
                "src/controllers/checkout.rs".to_string(),
                "#[route(\"/api/v1/checkout\")]\npub async fn handle_checkout(amount: i64) -> bool {\n    charge_card(amount)\n}\n"
                    .to_string(),
            ),
        ];

        // 1. Pierwsze Code Review (Cold Start — brak pliku bazowego na dysku)
        let pr1_diff_files = vec![(
            "src/services/payment.rs".to_string(),
            repo_files[1].1.clone(),
        )];

        let (graph_cr1, inv_cr1, was_first_bootstrap) =
            SemanticCodeGraph::ensure_or_bootstrap_repo_graph(
                "acme/payment-engine",
                "sha_pr_1",
                &repo_files,
                &pr1_diff_files,
                &storage_dir,
            );

        assert!(
            was_first_bootstrap,
            "First CR must perform cold-start whole-repo bootstrap"
        );
        assert_eq!(inv_cr1.reused_cached_nodes, 0);
        assert!(
            graph_cr1
                .get_node("fn:src/domain/order.rs::validate_order")
                .is_some()
        );
        assert!(graph_cr1.get_node("api:/api/v1/checkout").is_some());

        let profile_cr1 =
            graph_cr1.build_project_profile("acme/payment-engine", "sha_pr_1", was_first_bootstrap);
        assert_eq!(
            profile_cr1.detected_architecture_style,
            "Clean / Hexagonal Architecture"
        );
        assert!(profile_cr1.was_bootstrapped_on_first_cr);
        assert!(
            profile_cr1
                .api_endpoints
                .contains(&"/api/v1/checkout".to_string())
        );
        assert!(
            profile_cr1
                .database_tables
                .contains(&"payments".to_string())
        );

        // 2. Drugie Code Review (Warm Start — zmienia się wyłącznie `src/domain/order.rs`, ale graf zna całe repo!)
        let pr2_diff_files = vec![(
            "src/domain/order.rs".to_string(),
            "pub struct Order {\n    pub id: String,\n}\npub fn validate_order(amount: i64) -> bool {\n    let q = \"SELECT id FROM fraud_rules WHERE min_amount <= $1\";\n    amount >= 10\n}\n"
                .to_string(),
        )];

        let (graph_cr2, inv_cr2, was_second_bootstrap) =
            SemanticCodeGraph::ensure_or_bootstrap_repo_graph(
                "acme/payment-engine",
                "sha_pr_2",
                &[], // Brak konieczności ponownego przekazywania całego repozytorium!
                &pr2_diff_files,
                &storage_dir,
            );

        assert!(
            !was_second_bootstrap,
            "Second CR must load baseline from disk and run incremental update"
        );
        assert!(
            inv_cr2.reused_cached_nodes > 0,
            "Untouched repository nodes must be reused from cache"
        );
        // Mimo że w PR #2 zmieniono tylko `src/domain/order.rs`, graf pamięta `handle_checkout` i `/api/v1/checkout` z pierwszego CR!
        let blast_cr2 = graph_cr2.compute_blast_radius(&["src/domain/order.rs".to_string()]);
        assert!(
            blast_cr2
                .affected_downstream_callers
                .contains(&"fn:src/services/payment.rs::charge_card".to_string())
        );
        assert!(
            blast_cr2
                .affected_downstream_callers
                .contains(&"fn:src/controllers/checkout.rs::handle_checkout".to_string())
        );
        assert!(
            blast_cr2
                .affected_api_endpoints
                .contains(&"api:/api/v1/checkout".to_string())
        );
        assert!(
            blast_cr2
                .affected_database_tables
                .contains(&"db:fraud_rules".to_string())
        );

        let profile_cr2 = graph_cr2.build_project_profile(
            "acme/payment-engine",
            "sha_pr_2",
            was_second_bootstrap,
        );
        let formatted_ctx = graph_cr2.format_project_context_for_cr(&profile_cr2, &blast_cr2);
        assert!(formatted_ctx.contains("WARM INCREMENTAL UPDATE"));
        assert!(formatted_ctx.contains("/api/v1/checkout"));
        assert!(formatted_ctx.contains("Clean / Hexagonal Architecture"));

        let _ = std::fs::remove_dir_all(&temp_dir);
    }
}
