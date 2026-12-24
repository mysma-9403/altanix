use axum::extract::{Query, State};
use axum::http::{HeaderMap, header};
use axum::response::Html;
use serde::Deserialize;

fn extract_client_ip(headers: &HeaderMap) -> Option<String> {
    if let Some(forwarded) = headers.get("x-forwarded-for").and_then(|v| v.to_str().ok()) {
        if let Some(first_ip) = forwarded.split(',').next() {
            let trimmed = first_ip.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.to_string());
            }
        }
    }
    if let Some(real_ip) = headers.get("x-real-ip").and_then(|v| v.to_str().ok()) {
        let trimmed = real_ip.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.to_string());
        }
    }
    None
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lang {
    En,
    Pl,
    De,
}

impl Lang {
    pub fn detect(param: Option<&str>, accept_header: Option<&str>) -> Self {
        if let Some(p) = param {
            let p_lower = p.to_lowercase();
            if p_lower.starts_with("pl") {
                return Lang::Pl;
            } else if p_lower.starts_with("de") {
                return Lang::De;
            } else if p_lower.starts_with("en") {
                return Lang::En;
            }
        }

        if let Some(accept) = accept_header {
            let accept_lower = accept.to_lowercase();
            if accept_lower.contains("pl") {
                return Lang::Pl;
            } else if accept_lower.contains("de") {
                return Lang::De;
            }
        }

        Lang::En
    }

    pub fn code(&self) -> &'static str {
        match self {
            Lang::En => "en",
            Lang::Pl => "pl",
            Lang::De => "de",
        }
    }
}

#[derive(Deserialize, Default)]
pub struct LandingQuery {
    pub lang: Option<String>,
}

pub async fn render_landing_page(
    State(state): State<crate::server::AppState>,
    headers: HeaderMap,
    Query(query): Query<LandingQuery>,
) -> Html<String> {
    let accept = headers
        .get(header::ACCEPT_LANGUAGE)
        .and_then(|h| h.to_str().ok());
    let lang = Lang::detect(query.lang.as_deref(), accept);
    let ip = extract_client_ip(&headers);
    let _ = state.visit_tracker.record_visit("/", ip.as_deref()).await;
    Html(generate_landing_html(lang))
}

pub async fn render_landing_page_en(
    State(state): State<crate::server::AppState>,
    headers: HeaderMap,
) -> Html<String> {
    let ip = extract_client_ip(&headers);
    let _ = state.visit_tracker.record_visit("/en", ip.as_deref()).await;
    Html(generate_landing_html(Lang::En))
}

pub async fn render_landing_page_pl(
    State(state): State<crate::server::AppState>,
    headers: HeaderMap,
) -> Html<String> {
    let ip = extract_client_ip(&headers);
    let _ = state.visit_tracker.record_visit("/pl", ip.as_deref()).await;
    Html(generate_landing_html(Lang::Pl))
}

pub async fn render_landing_page_de(
    State(state): State<crate::server::AppState>,
    headers: HeaderMap,
) -> Html<String> {
    let ip = extract_client_ip(&headers);
    let _ = state.visit_tracker.record_visit("/de", ip.as_deref()).await;
    Html(generate_landing_html(Lang::De))
}

struct I18nContent {
    page_title: &'static str,
    meta_desc: &'static str,
    nav_features: &'static str,
    nav_arch: &'static str,
    nav_standards: &'static str,
    nav_pricing: &'static str,
    nav_try: &'static str,
    nav_audit: &'static str,
    nav_faq: &'static str,
    nav_login: &'static str,
    nav_register: &'static str,
    hero_pill: &'static str,
    hero_title_line1: &'static str,
    hero_title_gradient: &'static str,
    hero_desc: &'static str,
    cta_trial: &'static str,
    cta_try: &'static str,
    cta_audit: &'static str,
    cta_github_install: &'static str,
    cta_how_it_works: &'static str,
    stat_time: &'static str,
    stat_owasp: &'static str,
    stat_byok: &'static str,
    stat_noise: &'static str,
    demo_pr_title: &'static str,
    demo_gate_status: &'static str,
    demo_diff_header: &'static str,
    demo_diff_comment: &'static str,
    demo_vuln_badge: &'static str,
    demo_vuln_title: &'static str,
    demo_vuln_desc: &'static str,
    demo_patch_label: &'static str,
    stats_atomic_val: &'static str,
    stats_atomic_lbl: &'static str,
    stats_vuln_val: &'static str,
    stats_vuln_lbl: &'static str,
    stats_conf_val: &'static str,
    stats_conf_lbl: &'static str,
    stats_debounce_val: &'static str,
    stats_debounce_lbl: &'static str,
    pillars_title: &'static str,
    pillars_subtitle: &'static str,
    p1_title: &'static str,
    p1_desc: &'static str,
    p2_title: &'static str,
    p2_desc: &'static str,
    p3_title: &'static str,
    p3_desc: &'static str,
    feat_pill: &'static str,
    feat_title: &'static str,
    feat_subtitle: &'static str,
    f1_tag: &'static str,
    f1_title: &'static str,
    f1_desc: &'static str,
    f2_tag: &'static str,
    f2_title: &'static str,
    f2_desc: &'static str,
    f3_tag: &'static str,
    f3_title: &'static str,
    f3_desc: &'static str,
    f4_tag: &'static str,
    f4_title: &'static str,
    f4_desc: &'static str,
    f5_tag: &'static str,
    f5_title: &'static str,
    f5_desc: &'static str,
    f6_tag: &'static str,
    f6_title: &'static str,
    f6_desc: &'static str,
    f7_tag: &'static str,
    f7_title: &'static str,
    f7_desc: &'static str,
    f8_tag: &'static str,
    f8_title: &'static str,
    f8_desc: &'static str,
    f9_tag: &'static str,
    f9_title: &'static str,
    f9_desc: &'static str,
    f10_tag: &'static str,
    f10_title: &'static str,
    f10_desc: &'static str,
    f11_tag: &'static str,
    f11_title: &'static str,
    f11_desc: &'static str,
    f12_tag: &'static str,
    f12_title: &'static str,
    f12_desc: &'static str,
    f13_tag: &'static str,
    f13_title: &'static str,
    f13_desc: &'static str,
    f14_tag: &'static str,
    f14_title: &'static str,
    f14_desc: &'static str,
    f15_tag: &'static str,
    f15_title: &'static str,
    f15_desc: &'static str,
    f16_tag: &'static str,
    f16_title: &'static str,
    f16_desc: &'static str,
    f17_tag: &'static str,
    f17_title: &'static str,
    f17_desc: &'static str,
    modes_tag: &'static str,
    modes_title: &'static str,
    modes_subtitle: &'static str,
    mode1_tag: &'static str,
    mode1_title: &'static str,
    mode1_desc: &'static str,
    mode1_cmd: &'static str,
    mode1_btn: &'static str,
    mode2_tag: &'static str,
    mode2_title: &'static str,
    mode2_desc: &'static str,
    mode2_cmd: &'static str,
    mode3_tag: &'static str,
    mode3_title: &'static str,
    mode3_desc: &'static str,
    mode3_cmd: &'static str,
    demo_memory_badge: &'static str,
    demo_memory_cmd: &'static str,
    demo_memory_reply: &'static str,
    pricing_title: &'static str,
    pricing_subtitle: &'static str,
    founding_banner_title: &'static str,
    founding_banner_desc: &'static str,
    founding_apply_btn: &'static str,
    founding_trial_btn: &'static str,
    tier1_badge: &'static str,
    tier1_name: &'static str,
    tier1_price: &'static str,
    tier1_unit: &'static str,
    tier1_desc: &'static str,
    tier1_f1: &'static str,
    tier1_f2: &'static str,
    tier1_f3: &'static str,
    tier1_f4: &'static str,
    tier1_f5: &'static str,
    tier1_f6: &'static str,
    tier1_cta: &'static str,
    tier2_badge: &'static str,
    tier2_name: &'static str,
    tier2_price: &'static str,
    tier2_unit: &'static str,
    tier2_desc: &'static str,
    tier2_f1: &'static str,
    tier2_f2: &'static str,
    tier2_f3: &'static str,
    tier2_f4: &'static str,
    tier2_f5: &'static str,
    tier2_f6: &'static str,
    tier2_f7: &'static str,
    tier2_cta: &'static str,
    tier3_badge: &'static str,
    tier3_name: &'static str,
    tier3_price: &'static str,
    tier3_unit: &'static str,
    tier3_desc: &'static str,
    tier3_f1: &'static str,
    tier3_f2: &'static str,
    tier3_f3: &'static str,
    tier3_f4: &'static str,
    tier3_f5: &'static str,
    tier3_cta: &'static str,
    fair_use_title: &'static str,
    fair_use_desc: &'static str,
    fair_use_sub: &'static str,
    faq_title: &'static str,
    faq1_q: &'static str,
    faq1_a: &'static str,
    faq2_q: &'static str,
    faq2_a: &'static str,
    faq3_q: &'static str,
    faq3_a: &'static str,
    footer_setup: &'static str,
    footer_try: &'static str,
    footer_health: &'static str,
    footer_market: &'static str,
    footer_copy: &'static str,
    eco_tag: &'static str,
    eco_title: &'static str,
    eco_subtitle: &'static str,
    eco1_tag: &'static str,
    eco1_title: &'static str,
    eco1_desc: &'static str,
    eco1_btn: &'static str,
    eco2_tag: &'static str,
    eco2_title: &'static str,
    eco2_desc: &'static str,
    eco3_tag: &'static str,
    eco3_title: &'static str,
    eco3_desc: &'static str,
    eco4_tag: &'static str,
    eco4_title: &'static str,
    eco4_desc: &'static str,
    eco5_tag: &'static str,
    eco5_title: &'static str,
    eco5_desc: &'static str,
    eco6_tag: &'static str,
    eco6_title: &'static str,
    eco6_desc: &'static str,
}

fn get_content(lang: Lang) -> I18nContent {
    match lang {
        Lang::Pl => I18nContent {
            page_title: "Altanix — Architektoniczny Code Review & Ciągły Audyt AppSec dla GitHub",
            meta_desc: "Altanix to inspirowany naturą, pedantyczny asystent architektoniczny i audytor bezpieczeństwa PR z autorskim silnikiem analizy.",
            nav_features: "Funkcje",
            nav_arch: "Architektura",
            nav_standards: "Standardy Jakości",
            nav_pricing: "Cennik",
            nav_try: "Live Skaner",
            nav_audit: "Darmowy Audyt",
            nav_faq: "FAQ",
            nav_login: "Zaloguj",
            nav_register: "Zarejestruj się",
            hero_pill: "WNIKLIWOŚĆ ALTANNIKA • LIVE CVE INTEL (OSV.DEV & CISA KEV)",
            hero_title_line1: "Architektoniczny Code Review.",
            hero_title_gradient: "Żadnych kompromisów w kodzie.",
            hero_desc: "<strong>Altanix</strong> oddziela lekki <strong>Control Plane</strong> od odizolowanego <strong>Ephemeral Sandboxed Runnera</strong> (brak wykonywania niezaufanego kodu w API, blokada egressu sieciowego, limity CPU/RAM, redakcja sekretów). Łączy <strong>Semantic Code Graph (Blast Radius &amp; Adapter Provenance: NativeCompilerApi / LanguageServer / TreeSitterAst)</strong>, <strong>7-Wymiarowy Model Ryzyka AppSec</strong> oraz <strong>Kontrakty Architektoniczne (observe-only / warning / enforce)</strong>. Zamiast obiecywać „zero false positives”, mierzalnie redukujemy szum na wersjonowanym benchmarku (<strong>Dev vs Holdout Split, p50/p95</strong>) i rozróżniamy hipotezę od potwierdzonej ścieżki (<code>candidate → path_confirmed → reproduced → regression_tested</code>).",
            cta_trial: "Wypróbuj przez 14 Dni za Darmo",
            cta_try: "Przetestuj Live PR Skaner (0 rejestracji)",
            cta_audit: "Zamów Darmowy Audyt Repozytorium",
            cta_github_install: "Zainstaluj w GitHub ↗",
            cta_how_it_works: "Zobacz jak to działa",
            stat_time: "⚡ Latencja silnika: <strong>p50 / p95 (µs)</strong>",
            stat_owasp: "🛡️ Cykl Dowodu: <strong>candidate → path_confirmed → reproduced</strong>",
            stat_byok: "🔒 Sandbox Runner: <strong>No-Egress &amp; Secret Redaction</strong>",
            stat_noise: "📊 Benchmark: <strong>Dev vs Holdout Split (SARIF 2.1.0)</strong>",
            demo_pr_title: "Pull Request #142: feat(auth): add JWT validator and refresh token",
            demo_gate_status: "Altanix Gate: Przeanalizowano",
            demo_diff_header: "// Unified Diff z precyzyjnym LineMapperem:",
            demo_diff_comment: "// <-- ZMIANA W PR",
            demo_vuln_badge: "Status: path_confirmed • Provenance: NativeCompilerApi",
            demo_vuln_title: "🚨 Podatność Krytyczna: CWE-347 (Brak Weryfikacji Podpisu JWT) — Wykryte przez Altanix",
            demo_vuln_desc: "Wywołanie <code>insecure_disable_signature_validation()</code> całkowicie wyłącza sprawdzanie podpisu kryptograficznego JWT. Dowolny nieuwierzytelniony użytkownik może sfałszować token i przejąć konto administratora.",
            demo_patch_label: "Zweryfikowana poprawka z zamkniętej pętli Sandbox Runnera (Human Approval Ready):",
            stats_atomic_val: "4 Etapy",
            stats_atomic_lbl: "candidate → path_confirmed → reproduced → regression_tested",
            stats_vuln_val: "7 Wymiarów",
            stats_vuln_lbl: "Model Ryzyka (Reachability, Input Control, Exposure, Blast Radius)",
            stats_conf_val: "3 Tryby",
            stats_conf_lbl: "Kontrakty: observe-only → warning → enforce",
            stats_debounce_val: "Dev/Holdout",
            stats_debounce_lbl: "Wersjonowany Benchmark (p50/p95 & jawna metodologia)",
            pillars_title: "Trzy Filary Architektury Docelowej Altanix",
            pillars_subtitle: "Zaprojektowany zgodnie z rygorem inżynieryjnym: separacja Control Plane od Sandboxed Runnera, jawna proweniencja faktów i weryfikowalne dowody.",
            p1_title: "Control Plane, Sandboxed Runner & Whole-Repo Graph Bootstrap",
            p1_desc: "Żaden niezaufany kod ani test nie wykonuje się w procesie API. Weryfikacja działa w <strong>Ephemeral Sandboxed Runnerze</strong> (no-egress, limity CPU/RAM, redakcja sekretów). Podczas <strong>pierwszego PR-a (First-PR Whole-Repo Graph Bootstrap)</strong> lub pełnego audytu (<strong>Full-Repository Audit</strong>) Altanix buduje i utrwala bazowy <code>SemanticCodeGraph</code> całego projektu, dzięki czemu każdy kolejny Code Review aktualizuje graf inkrementalnie z pełną wiedzą o całym repozytorium.",
            p2_title: "7-Wymiarowy Model Ryzyka & Adapter Provenance",
            p2_desc: "Sama podatna wersja w lockfile nie oznacza błędu krytycznego. Oceniamy 7 wymiarów: <strong>Known Vulnerability, Reachability, Input Control, Exposure, Mitigations, Fix Availability i Blast Radius</strong>, przypisując każdemu faktowi proweniencję (<code>NativeCompilerApi</code>, <code>LanguageServer</code>, <code>TreeSitterAst</code>) oraz jawny stan kompletności grafu (<code>Resolved / Partial</code>).",
            p3_title: "Kontrakty Architektoniczne & Cykl Życia Dowodu",
            p3_desc: "Reguły w <code>.altanix/rules.yaml</code> wdrażasz bezpiecznie od <code>observe-only</code> przez <code>warning</code> do <code>enforce</code> z wygasającymi wyjątkami (<code>expires_at</code>). Każde znalezisko oddziela <code>severity</code> od <code>confidence</code> i przechodzi przez cykl <code>candidate → path_confirmed → reproduced → regression_tested</code>.",
            feat_pill: "✨ STANDARDY JAKOŚCI & BEZPIECZEŃSTWA",
            feat_title: "Co Wyróżnia Platformę Altanix?",
            feat_subtitle: "Zestaw unikalnych możliwości inżynieryjnych wbudowanych natywnie w każdy audyt.",
            f1_tag: "INSTYNKT ARCHITEKTA",
            f1_title: "Wnikliwość Altannika & Zero Szumu",
            f1_desc: "Pedantyczna selekcja. Żadnych uwag o spacjach czy przecinkach. Analizujemy wyłącznie poprawność logiczną, spójność architektury i ryzyko bezpieczeństwa (próg pewności ≥ 80%).",
            f2_tag: "WBUDOWANE",
            f2_title: "Bieżące Bazy Podatności na Żywo",
            f2_desc: "Automatyczne odpytywanie globalnych rejestrów OSV.dev, GHSA oraz CISA KEV przy każdym otwarciu PR w czasie rzeczywistym.",
            f3_tag: "WBUDOWANE",
            f3_title: "Analiza Osiągalności w AST (Reachability)",
            f3_desc: "Weryfikacja w drzewie AST czy podatny symbol lub funkcja są rzeczywiście wywoływane w diffie. Koniec z zalewaniem fałszywymi alarmami.",
            f4_tag: "WBUDOWANE",
            f4_title: "Model BYOK (Bring Your Own Key)",
            f4_desc: "Możliwość podpięcia własnego klucza API z gwarancją Zero Data Retention i pełną kontrolą nad polityką bezpieczeństwa danych.",
            f5_tag: "WBUDOWANE",
            f5_title: "AI Tester & Auto-Regression Suite",
            f5_desc: "Generowanie gotowych testów jednostkowych i regresyjnych dowodzących istnienia błędów i weryfikujących poprawki.",
            f6_tag: "WBUDOWANE",
            f6_title: "Atomowa Publikacja & Debounce",
            f6_desc: "Publikacja całego review w 1 żądaniu HTTP (odporność na limity GitHuba) oraz wywłaszczanie starych commitów przy push-force.",
            f7_tag: "NOWOŚĆ • KILLER FEATURE",
            f7_title: "Neural Repo Memory™ (@altanix-bot learn)",
            f7_desc: "Trwała pamięć instytucjonalna projektu. Napisz w komentarzu PR @altanix-bot learn: <reguła>, a bot zapamięta inwarianty Twojej architektury na zawsze.",
            f8_tag: "NOWOŚĆ • ZERO-COPY",
            f8_title: "Hot-Path & Allocation Radar",
            f8_desc: "Deterministyczny skaner gorących ścieżek: wykrywa ukryte alokacje na stercie w pętlach (.clone(), format!), blokady Mutex przez .await i niebuforowane I/O.",
            f9_tag: "NOWOŚĆ • AST GRAPH",
            f9_title: "Mapa Promienia Rażenia (Blast-Radius)",
            f9_desc: "Automatyczne generowanie w każdym PR wizualnych diagramów Mermaid pokazujących zmodyfikowane moduły, symbole AST, Risk Score i gorące ścieżki.",
            f10_tag: "NOWOŚĆ • SELF-HOSTED",
            f10_title: "Private GitHub Action & CI Gate",
            f10_desc: "Uruchamiaj Altanix bezpośrednio w GitHub Actions lub prywatnym VPC. Żaden kod nie opuszcza Twojej infrastruktury; automatyczny gatekeeper blokuje deploy przy podatnościach CRITICAL.",
            f11_tag: "NOWOŚĆ • 24/7 SENTINEL",
            f11_title: "Post-Merge CVE Sentinel",
            f11_desc: "Ciągły strażnik repozytorium po scaleniu. Monitoruje Cargo.lock i package-lock.json w bazach OSV.dev i CISA KEV oraz generuje gotowe Pull Requesty z łatami bezpieczeństwa.",
            f12_tag: "NOWOŚĆ • TESTGEN-LLM",
            f12_title: "Differential Test Engine (Meta AI)",
            f12_desc: "Inspirowana badaniami Meta weryfikacja różnicowa: generowany test MUSI zawieść na kodzie bazowym i przejść na kodzie z PR. Deterministyczna eliminacja fałszywych i niestabilnych testów.",
            f13_tag: "NOWOŚĆ • SYMBOLIC TAINT",
            f13_title: "Symbolic Taint Analysis",
            f13_desc: "Śledzenie niebezpiecznych przepływów danych od wejść HTTP/CLI do ujść SQL, fs i powłoki (Command Execution) z wykrywaniem ścieżek podatności bez wycieku kodu.",
            f14_tag: "NOWOŚĆ • CONCURRENCY",
            f14_title: "Async Deadlock Radar",
            f14_desc: "Wykrywanie inwersji kolejności blokad (AB-BA Deadlock) oraz trzymania synchronicznych blokad Mutex ponad punktami .await w asynchronicznym środowisku Tokio.",
            f15_tag: "NOWOŚĆ • MUTATION TESTING",
            f15_title: "Mutation Testing Engine",
            f15_desc: "Ocena odporności testów jednostkowych poprzez celowe wstrzykiwanie mutacji logicznych AST. Bezwzględne odrzucanie pustych asercji i pozornych testów.",
            f16_tag: "NOWOŚĆ • RED vs BLUE",
            f16_title: "Adversarial Multi-Agent Consensus",
            f16_desc: "Dwuetapowa narada agentów: Agent Czerwony (szukający wektora exploita) kontra Agent Niebieski (weryfikujący obronę i system typów). 95% mniej szumu.",
            f17_tag: "NOWOŚĆ • SEMVER GUARD",
            f17_title: "SemVer Guard & API Drift Radar",
            f17_desc: "Porównanie publicznych sygnatur funkcji i typów z gałęzią bazową. Automatyczne ostrzeganie przed cichymi Breaking Changes łamiącymi kompatybilność wsteczną.",
            modes_tag: "🚀 ELASTYCZNE WDROŻENIE",
            modes_title: "Trzy Sposoby Używania Altanix",
            modes_subtitle: "Dopasuj platformę do wymagań bezpieczeństwa i kultury pracy Twojego zespołu inżynieryjnego.",
            mode1_tag: "CHMURA & ZERO SETUP",
            mode1_title: "1. GitHub App (Automatyczny Bot)",
            mode1_desc: "Instalacja jednym kliknięciem z GitHub Marketplace. Bot samoczynnie recenzuje każdy otwarty PR i umieszcza precyzyjne komentarze w liniach kodu.",
            mode1_cmd: "Kliknij 'Zainstaluj w GitHub' -> Wybierz repozytoria -> Gotowe",
            mode1_btn: "Zainstaluj w GitHub (1 Kliknięcie)",
            mode2_tag: "ON-PREM & PRYWATNE VPC",
            mode2_title: "2. GitHub Action & CI Gatekeeper",
            mode2_desc: "Uruchamianie bezpośrednio w Twoim firmowym pipeline GitHub Actions. Żaden kod nie opuszcza Twojej infrastruktury (Zero Code Exfiltration).",
            mode2_cmd: "uses: altanix/action@v1\nwith: fail_on_critical: true",
            mode3_tag: "MAC • LINUX • WINDOWS",
            mode3_title: "3. Lokalne CLI Dewelopera (Homebrew / APT / Winget)",
            mode3_desc: "Zainstaluj natywną binarkę 1 komendą na macOS, Linuxie lub Windowsie. Audytuj całe repozytorium (`audit-repo`) lub niezacommitowane zmiany przed pushem (`scan --local`).",
            mode3_cmd: "brew install mysma-9403/tap/altanix | curl -fsSL https://altanix.dev/install.sh | sh | sudo apt install altanix | irm https://altanix.dev/install.ps1 | iex -> altanix audit-repo --path . --open",
            demo_memory_badge: "🧠 Neural Repo Memory™ + ⚡ Hot-Path Radar",
            demo_memory_cmd: "@altanix-bot learn: PacketIter używa zero-copy Cow::Borrowed<'a, [u8]>; nigdy nie proponuj Box<dyn Read>.",
            demo_memory_reply: "🚀 Zapamiętano inwariant architektoniczny dla tego repozytorium. Będzie egzekwowany we wszystkich przyszłych PR-ach.",
            pricing_title: "Przejrzysty Cennik. Zero Ukrytych Kosztów.",
            pricing_subtitle: "Wybierz plan dopasowany do skali Twojego projektu — od solowych twórców i projektów open source po zespoły enterprise.",
            founding_banner_title: "Founding Customers Program — First 10 Altanix Teams",
            founding_banner_desc: "Dołącz do pierwszych 10 zespołów: 30 dni bezpłatnego testowania, osobisty onboarding, darmowy audyt wybranego repozytorium oraz preferencyjna cena przez pierwsze 12 miesięcy.",
            founding_apply_btn: "Zgłoś Repozytorium do Programu ↗",
            founding_trial_btn: "14 Dni Próbnych",
            tier1_badge: "Dla Inżynierów",
            tier1_name: "Developer",
            tier1_price: "$12",
            tier1_unit: "/ miesiąc",
            tier1_desc: "Dla pojedynczych inżynierów, twórców narzędzi i autorów projektów open source.",
            tier1_f1: "✅ Do 3 repozytoriów (publiczne i prywatne)",
            tier1_f2: "✅ Concurrency Radar (Tokio & Mutex over .await)",
            tier1_f3: "✅ One-Click GitHub Suggested Changes",
            tier1_f4: "✅ Pełny Live Vuln Intel (OSV.dev)",
            tier1_f5: "✅ Diagramy architektury Mermaid",
            tier1_f6: "✅ 14 dni darmowego okresu próbnego",
            tier1_cta: "Zarejestruj (Plan Developer)",
            tier2_badge: "NAJPOPULARNIEJSZY",
            tier2_name: "Pro Team",
            tier2_price: "$15",
            tier2_unit: "/ dewelopera / mies.",
            tier2_desc: "Dla software house'ów, zespołów produktowych i szybko rosnących startupów.",
            tier2_f1: "✅ Wszystko z planu Developer",
            tier2_f2: "✅ Nielimitowane repozytoria prywatne",
            tier2_f3: "✅ Detektor blokujących migracji SQL (Migration Guard)",
            tier2_f4: "✅ Walidacja intencji PR vs rzeczywisty kod",
            tier2_f5: "✅ Inkrementalny sub-sekundowy Cache AST",
            tier2_f6: "✅ AI Tester & Testy Regresyjne",
            tier2_f7: "✅ Priorytetowa kolejka analizy",
            tier2_cta: "Zarejestruj (14 Dni Próbnych)",
            tier3_badge: "First 10 Teams (Beta)",
            tier3_name: "Founding Team",
            tier3_price: "$99",
            tier3_unit: "/ firmę / mies.",
            tier3_desc: "Ekskluzywny pakiet beta: 30 dni bezpłatnych testów, osobisty onboarding i audyt z twórcą Altanix.",
            tier3_f1: "🧠 Semantyczna pamięć repozytorium w Qdrant",
            tier3_f2: "🏛️ Architektoniczny Drift Guard (Clean Architecture)",
            tier3_f3: "🛡️ Gwarancja Zero Data Retention & SOC2/PCI-DSS",
            tier3_f4: "🤝 Bezpośredni kontakt z twórcą & osobisty onboarding",
            tier3_f5: "🔒 Gwarancja stałej ceny $99 przez pierwsze 12 miesięcy",
            tier3_cta: "Aplikuj do Founding Teams ($99)",
            fair_use_title: "🛡️ Polityka Jednorazowego Okresu Próbnego (Fair Use Policy)",
            fair_use_desc: "Każdy plan wymaga rejestracji konta. Bezpłatny 14-dniowy okres próbny przysługuje <strong>ściśle raz na zweryfikowany adres e-mail oraz organizację</strong>.",
            fair_use_sub: "Nasz system automatycznie normalizuje adresy i blokuje aliasy pocztowe (+alias, kropki Gmail) oraz domeny tymczasowe, chroniąc przed ponownym pobieraniem triala co 14 dni na ten sam adres.",
            faq_title: "Najczęściej Zadawane Pytania",
            faq1_q: "Czy Altanix trenuje modele AI na moim kodzie źródłowym?",
            faq1_a: "<strong>Absolutnie nie.</strong> W modelu komercyjnym wykorzystujemy bezpieczne API z gwarancją Zero Data Retention. Twój kod nigdy nie jest używany do douczania modeli. Dodatkowo w pakiecie Enterprise możesz użyć własnych kluczy BYOK.",
            faq2_q: "Czym Altanix różni się od Dependabota i CodeRabbita?",
            faq2_a: "Podczas gdy inne narzędzia skaczą powierzchownie po diffie lub zalewają PR setkami fałszywych alarmów o formatowaniu, <strong>Altanix zachowuje się jak altannik</strong>: weryfikuje nośność całej konstrukcji. Sprawdza w grafie AST czy podatna funkcja z lockfile jest rzeczywiście wywoływana, odrzuca nieosiągalne alarmy i generuje gotowe testy jednostkowe.",
            faq3_q: "Jak wygląda wdrożenie?",
            faq3_a: "Wdrożenie zajmuje 60 sekund: wystarczy kliknąć przycisk \"Zainstaluj w GitHub\", wybrać organizację lub wybrane repozytoria, a Altanix automatycznie zacznie weryfikować nowo otwierane Pull Requesty.",
            footer_setup: "Konfiguracja GitHub App",
            footer_try: "Live Skaner (/try)",
            footer_health: "Status Systemu (Health)",
            footer_market: "GitHub Marketplace",
            footer_copy: "© 2026 Altanix Inc. Wszelkie prawa zastrzeżone. Inspirowane architekturą natury.",
            eco_tag: "⚡ NOWOŚĆ: EKOSYSTEM 2026",
            eco_title: "6 Nowych Silników: Zero Rejestracji, Ochrona AI, MCP & Zgodność UE",
            eco_subtitle: "Od natychmiastowego skanera publicznych PR-ów w 5 sekund, przez wykrywanie halucynacji LLM (slopsquatting), aż po natywny serwer MCP, GitLab MR i zgodność z CRA/NIS2/DORA.",
            eco1_tag: "BEZ LOGOWANIA",
            eco1_title: "Instant Public PR / Repo Live Scanner (/try)",
            eco1_desc: "Wklej publiczny link GitHub/GitLab PR lub surowy git diff i otrzymaj natychmiastową ocenę ryzyka, analizę Taint, Deadlock oraz eksport SARIF 2.1.0 dla CI.",
            eco1_btn: "Otwórz Live Skaner →",
            eco2_tag: "BADGE SVG",
            eco2_title: "Dynamiczne Badge Bezpieczeństwa README",
            eco2_desc: "Osadź żywą odznakę /badge/owner/repo.svg w swoim README.md (oceny A+..F). Odświeżana automatycznie po każdym skanie /try lub PR.",
            eco3_tag: "ANTI-SLOP",
            eco3_title: "AI-Code Guard & Detektor Slopsquatting",
            eco3_desc: "Wykrywa halucynowane pakiety AI na crates.io / npm / PyPI (literówki typu tokiio/reqwests), puste testy assert!(true), placeholdery oraz sekrety w kodzie z Vibe-Codingu.",
            eco4_tag: "STDIO MCP",
            eco4_title: "Lokalny Serwer MCP dla Cursor i Claude Code",
            eco4_desc: "Jedna komenda `altanix mcp` udostępnia 6 deterministycznych narzędzi analizy (taint, deadlock, slopsquatting, SemVer, CVE, EU compliance) bezpośrednio Twojemu agentowi AI w IDE.",
            eco5_tag: "GITLAB MR & CI",
            eco5_title: "Natywna Obsługa GitLab & Self-Hosted",
            eco5_desc: "Pełny webhook /api/webhooks/gitlab, gotowy szablon .gitlab-ci.yml oraz komenda `altanix review-mr` komentarzy inline dla gitlab.com i instancji prywatnych.",
            eco6_tag: "OLLAMA + EU CRA/NIS2/DORA",
            eco6_title: "100% Lokalny LLM + Raport Zgodności UE",
            eco6_desc: "Podłącz lokalny Ollama/vLLM przez `LLM_BASE_URL` (zero wycieku kodu) i generuj gotowe dla audytora raporty Cyber Resilience Act (CRA), NIS2 oraz DORA.",
        },
        Lang::En => I18nContent {
            page_title: "Altanix — Architectural Code Review & Continuous AppSec Gatekeeper for GitHub",
            meta_desc: "Altanix is a nature-inspired, meticulous architectural assistant and PR security auditor powered by our proprietary analysis engine.",
            nav_features: "Features",
            nav_arch: "Architecture",
            nav_standards: "Quality Standards",
            nav_pricing: "Pricing",
            nav_try: "Live Scanner",
            nav_audit: "Free Audit",
            nav_faq: "FAQ",
            nav_login: "Log In",
            nav_register: "Start Free Trial",
            hero_pill: "BOWERBIRD PRECISION • LIVE CVE INTEL (OSV.DEV & CISA KEV)",
            hero_title_line1: "Architectural Code Review.",
            hero_title_gradient: "Zero Compromises in Your Code.",
            hero_desc: "<strong>Altanix</strong> separates a lightweight <strong>Control Plane</strong> from an isolated <strong>Ephemeral Sandboxed Runner</strong> (zero untrusted code execution in the API, blocked network egress, CPU/RAM limits, automatic secret redaction). Powered by <strong>Semantic Code Graph (Blast Radius &amp; Adapter Provenance: NativeCompilerApi / LanguageServer / TreeSitterAst)</strong>, a <strong>7-Dimensional Security Risk Model</strong>, and <strong>Architectural Contracts (observe-only / warning / enforce)</strong>. Rather than promising 'zero false positives', we measurably reduce alert fatigue on a versioned benchmark (<strong>Dev vs Holdout Split, p50/p95 latency</strong>) and distinguish hypotheses from verified lifecycle stages (<code>candidate → path_confirmed → reproduced → regression_tested</code>).",
            cta_trial: "Start 14-Day Free Trial",
            cta_try: "Try Live PR Scanner (No Login)",
            cta_audit: "Get Free Repository Audit",
            cta_github_install: "Install on GitHub ↗",
            cta_how_it_works: "See How It Works",
            stat_time: "⚡ Engine latency: <strong>p50 / p95 (µs)</strong>",
            stat_owasp: "🛡️ Lifecycle: <strong>candidate → path_confirmed → reproduced</strong>",
            stat_byok: "🔒 Sandbox Runner: <strong>No-Egress &amp; Secret Redaction</strong>",
            stat_noise: "📊 Benchmark: <strong>Dev vs Holdout Split (SARIF 2.1.0)</strong>",
            demo_pr_title: "Pull Request #142: feat(auth): add JWT validator and refresh token",
            demo_gate_status: "Altanix Gate: Analyzed",
            demo_diff_header: "// Unified Diff with precise LineMapper:",
            demo_diff_comment: "// <-- CHANGE IN PR",
            demo_vuln_badge: "Status: path_confirmed • Provenance: NativeCompilerApi",
            demo_vuln_title: "🚨 Critical Vulnerability: CWE-347 (Missing JWT Signature Verification) — Caught by Altanix",
            demo_vuln_desc: "Calling <code>insecure_disable_signature_validation()</code> completely bypasses cryptographic JWT signature checks. Any unauthenticated attacker can forge arbitrary tokens and claim admin privileges.",
            demo_patch_label: "Closed-Loop Sandboxed Fix (Human Approval Ready):",
            stats_atomic_val: "4 Stages",
            stats_atomic_lbl: "candidate → path_confirmed → reproduced → regression_tested",
            stats_vuln_val: "7 Dimensions",
            stats_vuln_lbl: "Security Risk Model (Reachability, Input Control, Exposure, Blast Radius)",
            stats_conf_val: "3 Modes",
            stats_conf_lbl: "Contracts: observe-only → warning → enforce",
            stats_debounce_val: "Dev/Holdout",
            stats_debounce_lbl: "Versioned Benchmark (p50/p95 & transparent methodology)",
            pillars_title: "The Three Pillars of Altanix Target Architecture",
            pillars_subtitle: "Engineered with strict control/execution separation, explicit adapter provenance, and verifiable proof artifacts.",
            p1_title: "Control Plane, Sandboxed Runner & Whole-Repo Graph Bootstrap",
            p1_desc: "No untrusted repository code or test ever runs inside the API server. Verification runs in an isolated <strong>Ephemeral Sandboxed Runner</strong> (blocked egress, CPU/RAM quotas, secret redaction). On your <strong>first PR (First-PR Whole-Repo Graph Bootstrap)</strong> or on-demand <strong>Full-Repository Audit</strong>, Altanix builds and caches the whole-repository <code>SemanticCodeGraph</code> baseline, so every subsequent PR review runs incremental updates with full project knowledge.",
            p2_title: "7-Dimensional Risk Model & Adapter Provenance",
            p2_desc: "A vulnerable dependency version alone is not automatically exploitable. We evaluate 7 dimensions: <strong>Known Vulnerability, Reachability, Input Control, Exposure, Mitigations, Fix Availability, and Blast Radius</strong>, tagging every graph fact with provenance (<code>NativeCompilerApi</code>, <code>LanguageServer</code>, <code>TreeSitterAst</code>) and graph completeness (<code>Resolved / Partial</code>).",
            p3_title: "Architectural Contracts & Verification Lifecycle",
            p3_desc: "Roll out <code>.altanix/rules.yaml</code> contracts safely from <code>observe-only</code> to <code>warning</code> and <code>enforce</code> with time-bounded exceptions (<code>expires_at</code>). Every finding separates <code>severity</code> from <code>confidence</code> and advances through <code>candidate → path_confirmed → reproduced → regression_tested</code>.",
            feat_pill: "✨ QUALITY & APPSEC STANDARDS",
            feat_title: "What Sets Altanix Apart?",
            feat_subtitle: "A suite of purpose-built engineering capabilities natively integrated into every audit.",
            f1_tag: "ARCHITECT'S INSTINCT",
            f1_title: "Bowerbird Precision & Zero Noise",
            f1_desc: "Meticulous triage. No nitpicks about whitespace or commas. We focus strictly on logical correctness, architectural soundness, and security posture (confidence threshold ≥ 80%).",
            f2_tag: "NATIVE",
            f2_title: "Real-Time Live CVE Streams",
            f2_desc: "Instant automated querying of global databases: OSV.dev, GHSA, and CISA KEV on every newly opened PR in real-time.",
            f3_tag: "NATIVE",
            f3_title: "AST Reachability Analysis",
            f3_desc: "Tree-sitter AST validation confirming whether the vulnerable symbol is executed in your code path. Wave goodbye to alert fatigue.",
            f4_tag: "NATIVE",
            f4_title: "BYOK (Bring Your Own Key)",
            f4_desc: "Optionally connect your enterprise API key with guaranteed Zero Data Retention and full compliance sovereignty.",
            f5_tag: "NATIVE",
            f5_title: "AI Tester & Auto-Regression Suite",
            f5_desc: "Automated generation of executable unit and regression tests reproducing flaws and verifying fixes.",
            f6_tag: "NATIVE",
            f6_title: "Atomic Publishing & Debounce",
            f6_desc: "Full PR review submitted in a single atomic batch (rate-limit immune) with smart preemption for push-force updates.",
            f7_tag: "NEW • KILLER FEATURE",
            f7_title: "Neural Repo Memory™ (@altanix-bot learn)",
            f7_desc: "Persistent institutional memory per repository. Comment @altanix-bot learn: <rule> on any PR and Altanix permanently enforces your architectural invariants.",
            f8_tag: "NEW • ZERO-COPY",
            f8_title: "Hot-Path & Allocation Radar",
            f8_desc: "Deterministic performance scanner catching hidden heap allocations inside loops (.clone(), format!), async Mutex locks held across .await, and unbuffered I/O.",
            f9_tag: "NEW • AST GRAPH",
            f9_title: "Mermaid Blast-Radius Visualizer",
            f9_desc: "Every PR automatically receives an AST-driven Mermaid flowchart mapping modified files, functions, Risk Scores, and Hot-Path alerts.",
            f10_tag: "NEW • SELF-HOSTED",
            f10_title: "Private GitHub Action & CI Gate",
            f10_desc: "Run Altanix natively in your GitHub Actions workflows or private VPC runners. Zero code exfiltration; enforce pull request security gating and fail CI builds on CRITICAL vulnerabilities.",
            f11_tag: "NEW • 24/7 SENTINEL",
            f11_title: "Post-Merge CVE Sentinel",
            f11_desc: "Continuous repository watchdog. Automatically monitors Cargo.lock and package-lock.json against real-time OSV.dev & CISA KEV zero-days and automatically opens auto-patch Pull Requests.",
            f12_tag: "NEW • TESTGEN-LLM",
            f12_title: "Differential Test Engine (Meta AI)",
            f12_desc: "Meta TestGen-LLM inspired differential verification: synthetic tests MUST fail on baseline code and pass on target PR code, with automated flakiness filtering and AST compilation checks.",
            f13_tag: "NEW • SYMBOLIC TAINT",
            f13_title: "Symbolic Taint Analysis",
            f13_desc: "Inter-procedural data-flow tracking from HTTP/CLI sources to SQL, filesystem, and shell execution sinks with zero code exfiltration.",
            f14_tag: "NEW • CONCURRENCY",
            f14_title: "Async Deadlock Radar",
            f14_desc: "Deterministic detection of lock acquisition order inversions (AB-BA) and synchronous MutexGuards held across async .await yields in Tokio.",
            f15_tag: "NEW • MUTATION TESTING",
            f15_title: "Mutation Testing Engine",
            f15_desc: "Evaluation of test suite resilience by injecting synthetic AST mutants and rejecting hollow or vacuous test assertions.",
            f16_tag: "NEW • RED vs BLUE",
            f16_title: "Adversarial Multi-Agent Consensus",
            f16_desc: "Two-stage agent deliberation: Red Team (exploit hunter) versus Blue Team (architectural defender). 95% false-positive reduction.",
            f17_tag: "NEW • SEMVER GUARD",
            f17_title: "SemVer Guard & API Drift Radar",
            f17_desc: "Comparison of public function and type signatures against baseline. Automatic alerts preventing silent breaking API changes.",
            modes_tag: "🚀 FLEXIBLE DEPLOYMENT",
            modes_title: "Three Ways to Use Altanix",
            modes_subtitle: "Tailor the platform to your team's security standards and engineering workflow.",
            mode1_tag: "CLOUD & ZERO SETUP",
            mode1_title: "1. GitHub App (Automated Bot)",
            mode1_desc: "One-click install from GitHub Marketplace. The bot autonomously reviews every PR in real-time with precise inline comments.",
            mode1_cmd: "Click 'Install on GitHub' -> Select Repos -> Done",
            mode1_btn: "Install on GitHub (1-Click)",
            mode2_tag: "ON-PREM & PRIVATE VPC",
            mode2_title: "2. GitHub Action & CI Gatekeeper",
            mode2_desc: "Run directly inside your company's GitHub Actions pipeline. Zero code exfiltration ensures proprietary code never leaves your VPC.",
            mode2_cmd: "uses: altanix/action@v1\nwith: fail_on_critical: true",
            mode3_tag: "MAC • LINUX • WINDOWS",
            mode3_title: "3. Developer Local CLI (Homebrew / APT / Winget)",
            mode3_desc: "Install the native Rust binary in 1 command on macOS, Linux, or Windows. Run a Full-Repository Audit (`audit-repo`) or check uncommitted changes before pushing (`scan --local`).",
            mode3_cmd: "brew install mysma-9403/tap/altanix | curl -fsSL https://altanix.dev/install.sh | sh | sudo apt install altanix | irm https://altanix.dev/install.ps1 | iex -> altanix audit-repo --path . --open",
            demo_memory_badge: "🧠 Neural Repo Memory™ + ⚡ Hot-Path Radar",
            demo_memory_cmd: "@altanix-bot learn: PacketIter uses zero-copy Cow::Borrowed<'a, [u8]>; never suggest Box<dyn Read>.",
            demo_memory_reply: "🚀 Architectural invariant permanently saved for this repository and enforced on all future Pull Requests.",
            pricing_title: "Transparent Pricing. Zero Hidden Fees.",
            pricing_subtitle: "Select the tier tailored to your engineering scale — from solo developers to enterprise engineering organizations.",
            founding_banner_title: "Founding Customers Program — First 10 Altanix Teams",
            founding_banner_desc: "Join the first 10 engineering teams: 30 days of free testing, personal onboarding with the founder, free architecture audit, and grandfathered preferential pricing for 12 months.",
            founding_apply_btn: "Apply Your Repository to Program ↗",
            founding_trial_btn: "14-Day Free Trial",
            tier1_badge: "Solo Developers",
            tier1_name: "Developer",
            tier1_price: "$12",
            tier1_unit: "/ month",
            tier1_desc: "For individual software engineers, indie hackers, and open-source creators.",
            tier1_f1: "✅ Up to 3 repositories (public & private)",
            tier1_f2: "✅ Concurrency Radar (Tokio & Mutex over .await)",
            tier1_f3: "✅ One-Click GitHub Suggested Changes",
            tier1_f4: "✅ Full Live Vuln Intel (OSV.dev)",
            tier1_f5: "✅ Mermaid architecture diagrams",
            tier1_f6: "✅ 14-day free trial included",
            tier1_cta: "Choose Developer Plan",
            tier2_badge: "MOST POPULAR",
            tier2_name: "Pro Team",
            tier2_price: "$15",
            tier2_unit: "/ dev / month",
            tier2_desc: "For software houses, product teams, and high-growth engineering startups.",
            tier2_f1: "✅ Everything in Developer Plan",
            tier2_f2: "✅ Unlimited private repositories",
            tier2_f3: "✅ SQL Migration Lock Detector (Migration Guard)",
            tier2_f4: "✅ PR Intent Alignment & Semantic Validation",
            tier2_f5: "✅ Incremental Sub-second AST Cache",
            tier2_f6: "✅ AI Tester & Regression suite",
            tier2_f7: "✅ Priority audit queue",
            tier2_cta: "Start 14-Day Free Trial",
            tier3_badge: "First 10 Teams (Beta)",
            tier3_name: "Founding Team",
            tier3_price: "$99",
            tier3_unit: "/ company / month",
            tier3_desc: "Exclusive beta package: 30-day trial, founder onboarding, and deep repo audit.",
            tier3_f1: "🧠 Semantic Repository Memory in Qdrant",
            tier3_f2: "🏛️ Architectural Drift Guard (Clean Architecture)",
            tier3_f3: "🛡️ Zero Data Retention & SOC2/GDPR compliance",
            tier3_f4: "🤝 Direct founder onboarding & priority feedback loop",
            tier3_f5: "🔒 Grandfathered $99/mo rate for 12 months",
            tier3_cta: "Apply for Founding Team ($99)",
            fair_use_title: "🛡️ Single Free Trial Policy (Fair Use)",
            fair_use_desc: "All plans require an account. The 14-day free trial is strictly limited to <strong>one trial per verified corporate email domain and organization</strong>.",
            fair_use_sub: "Our system automatically normalizes email addresses and blocks aliases (+alias, Gmail dots) and disposable domains, preventing trial abuse.",
            faq_title: "Frequently Asked Questions",
            faq1_q: "Does Altanix train AI models on my proprietary source code?",
            faq1_a: "<strong>Never.</strong> In our commercial SaaS, we use enterprise-grade APIs with contractual Zero Data Retention guarantees. Your code is never retained, trained upon, or stored. Enterprise teams can also leverage their own BYOK credentials.",
            faq2_q: "How is Altanix different from Dependabot or CodeRabbit?",
            faq2_a: "While standard tools skim diffs superficially or spam PRs with trivial linter nitpicks, <strong>Altanix operates like a master architect</strong>: it verifies structural integrity. It traces the AST graph to verify whether a vulnerable dependency is reachable, eliminates 85% of false alarms, and generates regression test cases.",
            faq3_q: "How fast is onboarding?",
            faq3_a: "Setup takes under 60 seconds: simply click \"Install on GitHub\", authorize your organization or select repos, and Altanix instantly starts auditing every incoming PR.",
            footer_setup: "GitHub App Setup",
            footer_try: "Live Scanner (/try)",
            footer_health: "System Status (Health)",
            footer_market: "GitHub Marketplace",
            footer_copy: "© 2026 Altanix Inc. All rights reserved. Nature-inspired architecture, engineered for perfection.",
            eco_tag: "⚡ NEW: 2026 ECOSYSTEM",
            eco_title: "6 New Engines: Zero-Login Scanner, AI Guard, MCP & EU Compliance",
            eco_subtitle: "From 5-second public PR scanning and LLM slopsquatting defense to native stdio MCP for AI coding agents, GitLab MRs, local Ollama, and EU CRA/NIS2/DORA.",
            eco1_tag: "ZERO LOGIN",
            eco1_title: "Instant Public PR / Repo Live Scanner (/try)",
            eco1_desc: "Paste any public GitHub/GitLab PR URL or raw git diff and get immediate risk scoring, Taint, Deadlock, AI Guard findings, and SARIF 2.1.0 download.",
            eco1_btn: "Launch Live Scanner →",
            eco2_tag: "SVG BADGE",
            eco2_title: "Dynamic README Security Badges",
            eco2_desc: "Embed live /badge/owner/repo.svg grades (A+ to F) in your README.md — automatically updated after every /try or PR security scan.",
            eco3_tag: "ANTI-SLOP",
            eco3_title: "AI-Code Guard & Slopsquatting Detector",
            eco3_desc: "Catches LLM-hallucinated packages across crates.io / npm / PyPI (typosquats like tokiio), vacuous assert!(true) tests, placeholders, and secrets.",
            eco4_tag: "STDIO MCP",
            eco4_title: "Local MCP Server for Claude Code & Cursor",
            eco4_desc: "Run `altanix mcp` to expose 6 deterministic Rust static-analysis tools directly inside Claude Code, Cursor, Windsurf, or Antigravity.",
            eco5_tag: "GITLAB MR & CI",
            eco5_title: "Native GitLab Merge Requests & CI",
            eco5_desc: "Built-in /api/webhooks/gitlab endpoint, ready-to-use /gitlab-ci.yml template, and `altanix review-mr` for gitlab.com and self-hosted instances.",
            eco6_tag: "OLLAMA + EU CRA/NIS2/DORA",
            eco6_title: "100% Local LLM + EU Compliance Reports",
            eco6_desc: "Point `LLM_BASE_URL` at Ollama or vLLM for zero-egress air-gapped reviews, and export Cyber Resilience Act (CRA), NIS2 & DORA readiness reports.",
        },
        Lang::De => I18nContent {
            page_title: "Altanix — Architektur-Code-Review & Kontinuierliche AppSec-Prüfung für GitHub",
            meta_desc: "Altanix ist ein von der Natur inspirierter, akribischer Architektur-Assistent und PR-Sicherheitsprüfer mit unserer proprietären Analyse-Engine.",
            nav_features: "Funktionen",
            nav_arch: "Architektur",
            nav_standards: "Qualitätsstandards",
            nav_pricing: "Preise",
            nav_try: "Live-Scanner",
            nav_audit: "Kostenloses Audit",
            nav_faq: "FAQ",
            nav_login: "Anmelden",
            nav_register: "Kostenlos starten",
            hero_pill: "PRÄZISION DES LAUBENVOGELS • LIVE CVE INTEL (OSV.DEV & CISA KEV)",
            hero_title_line1: "Architektonisches Code-Review.",
            hero_title_gradient: "Keine Kompromisse in Ihrem Code.",
            hero_desc: "<strong>Altanix</strong> trennt eine leichtgewichtige <strong>Control Plane</strong> von einem isolierten <strong>Ephemeral Sandboxed Runner</strong> (keine Ausführung von fremdem Code im API-Prozess, blockierter Netzwerk-Egress, CPU/RAM-Limits, Secret-Redaction). Vereint <strong>Semantic Code Graph (Blast Radius &amp; Adapter Provenance: NativeCompilerApi / LanguageServer / TreeSitterAst)</strong>, ein <strong>7-dimensionales Sicherheitsrisikomodell</strong> und <strong>Architektur-Verträge (observe-only / warning / enforce)</strong>. Statt „null Fehlalarme“ zu versprechen, reduzieren wir Rauschen messbar auf einem versionierten Benchmark (<strong>Dev vs Holdout Split, p50/p95</strong>) und trennen Hypothesen strikt von verifizierten Stufen (<code>candidate → path_confirmed → reproduced → regression_tested</code>).",
            cta_trial: "14 Tage kostenlos testen",
            cta_try: "Live-PR-Scanner testen (ohne Login)",
            cta_audit: "Kostenloses Repository-Audit anfordern",
            cta_github_install: "In GitHub installieren ↗",
            cta_how_it_works: "Funktionsweise ansehen",
            stat_time: "⚡ Engine-Latenz: <strong>p50 / p95 (µs)</strong>",
            stat_owasp: "🛡️ Lebenszyklus: <strong>candidate → path_confirmed → reproduced</strong>",
            stat_byok: "🔒 Sandbox Runner: <strong>No-Egress &amp; Secret Redaction</strong>",
            stat_noise: "📊 Benchmark: <strong>Dev vs Holdout Split (SARIF 2.1.0)</strong>",
            demo_pr_title: "Pull Request #142: feat(auth): add JWT validator and refresh token",
            demo_gate_status: "Altanix Gate: Geprüft",
            demo_diff_header: "// Unified Diff mit präzisem LineMapper:",
            demo_diff_comment: "// <-- ÄNDERUNG IM PR",
            demo_vuln_badge: "Status: path_confirmed • Provenance: NativeCompilerApi",
            demo_vuln_title: "🚨 Kritische Sicherheitslücke: CWE-347 (Fehlende JWT-Signaturprüfung) — Erkannt von Altanix",
            demo_vuln_desc: "Der Aufruf von <code>insecure_disable_signature_validation()</code> deaktiviert die kryptografische Prüfung von JWT-Signaturen vollständig. Jeder nicht authentifizierte Angreifer kann beliebige Token fälschen und Administratorrechte erlangen.",
            demo_patch_label: "Verifizierter Sandbox-Fix (Human Approval Ready):",
            stats_atomic_val: "4 Stufen",
            stats_atomic_lbl: "candidate → path_confirmed → reproduced → regression_tested",
            stats_vuln_val: "7 Dimensionen",
            stats_vuln_lbl: "Risikomodell (Reachability, Input Control, Exposure, Blast Radius)",
            stats_conf_val: "3 Modi",
            stats_conf_lbl: "Verträge: observe-only → warning → enforce",
            stats_debounce_val: "Dev/Holdout",
            stats_debounce_lbl: "Versionierter Benchmark (p50/p95 & transparente Methodik)",
            pillars_title: "Die Drei Säulen der Altanix-Zielarchitektur",
            pillars_subtitle: "Entwickelt mit strikter Trennung von Control Plane und Sandboxed Runner, expliziter Adapter-Provenienz und verifizierbaren Beweisen.",
            p1_title: "Control Plane, Sandboxed Runner & Whole-Repo Graph Bootstrap",
            p1_desc: "Kein nicht vertrauenswürdiger Code wird jemals im API-Server ausgeführt. Die Verifikation läuft im <strong>Ephemeral Sandboxed Runner</strong> (blockierter Egress, CPU/RAM-Limits, Secret-Redaction). Beim <strong>ersten PR (First-PR Whole-Repo Graph Bootstrap)</strong> oder einem <strong>Full-Repository Audit</strong> erstellt und speichert Altanix den gesamten <code>SemanticCodeGraph</code> des Projekts als Baseline für alle folgenden inkrementellen PR-Reviews.",
            p2_title: "7-Dimensionales Risikomodell & Adapter Provenance",
            p2_desc: "Eine verwundbare Paketversion allein ist nicht automatisch ausnutzbar. Wir bewerten 7 Dimensionen: <strong>Known Vulnerability, Reachability, Input Control, Exposure, Mitigations, Fix Availability und Blast Radius</strong> mit expliziter Provenienz (<code>NativeCompilerApi</code>, <code>LanguageServer</code>, <code>TreeSitterAst</code>) und Graph-Vollständigkeit (<code>Resolved / Partial</code>).",
            p3_title: "Architektur-Verträge & Verifikations-Lebenszyklus",
            p3_desc: "Führen Sie <code>.altanix/rules.yaml</code>-Verträge sicher von <code>observe-only</code> über <code>warning</code> bis <code>enforce</code> mit ablaufenden Ausnahmen (<code>expires_at</code>) ein. Jeder Befund trennt <code>severity</code> von <code>confidence</code> und durchläuft <code>candidate → path_confirmed → reproduced → regression_tested</code>.",
            feat_pill: "✨ QUALITÄTS- & SICHERHEITSSTANDARDS",
            feat_title: "Was Zeichnet Altanix Aus?",
            feat_subtitle: "Erstklassige Engineering-Funktionen, nativ in jedes Audit integriert.",
            f1_tag: "INSTINKT DES ARCHITEKTEN",
            f1_title: "Präzision & Null Rauschen",
            f1_desc: "Akribische Triage. Keine irrelevanten Bemerkungen zu Leerzeichen. Wir fokussieren uns ausschließlich auf logische Korrektheit, Architektur und Sicherheit (Konfidenzschwelle ≥ 80%).",
            f2_tag: "NATIV INTEGRIERT",
            f2_title: "Echtzeit-Sicherheitsdatenbanken",
            f2_desc: "Automatische Live-Abfrage von OSV.dev, GHSA und CISA KEV bei jedem eröffneten Pull Request in Echtzeit.",
            f3_tag: "NATIV INTEGRIERT",
            f3_title: "AST-Erreichbarkeitsanalyse",
            f3_desc: "Prüfung im Syntaxbaum, ob gefährdete Symbole im ausgeführten Codepfad liegen. Keine Ermüdung durch Fehlalarme.",
            f4_tag: "NATIV INTEGRIERT",
            f4_title: "BYOK-Modell (Bring Your Own Key)",
            f4_desc: "Verwenden Sie Ihren eigenen Unternehmensschlüssel mit garantierter Zero Data Retention und voller Datenhoheit.",
            f5_tag: "NATIV INTEGRIERT",
            f5_title: "KI-Tester & Auto-Regressions-Suite",
            f5_desc: "Automatische Erstellung lauffähiger Unit- und Regressionstests, die Fehler reproduzieren und Korrekturen absichern.",
            f6_tag: "NATIV INTEGRIERT",
            f6_title: "Atomare Veröffentlichung & Debounce",
            f6_desc: "Einreichung des gesamten Reviews in einem einzigen atomaren Aufruf, kombiniert mit automatischem Abbruch veralteter Commits.",
            f7_tag: "NEU • KILLER-FEATURE",
            f7_title: "Neural Repo Memory™ (@altanix-bot learn)",
            f7_desc: "Dauerhaftes Architektur-Gedächtnis pro Repository. Kommentieren Sie @altanix-bot learn: <Regel> im PR und Altanix setzt Ihre Konventionen dauerhaft durch.",
            f8_tag: "NEU • ZERO-COPY",
            f8_title: "Hot-Path- & Allokations-Radar",
            f8_desc: "Deterministischer Performance-Scanner für versteckte Heap-Allokationen in Schleifen (.clone(), format!), Async-Mutex-Locks über .await und ungepuffertes I/O.",
            f9_tag: "NEU • AST-GRAPH",
            f9_title: "Mermaid Blast-Radius-Visualizer",
            f9_desc: "Jeder PR erhält automatisch ein AST-basiertes Mermaid-Diagramm der geänderten Module, Symbole, Risikowerte und Hot-Path-Warnungen.",
            f10_tag: "NEU • SELF-HOSTED",
            f10_title: "Private GitHub Action & CI Gate",
            f10_desc: "Führen Sie Altanix direkt in Ihren GitHub Actions Workflows oder VPC-Runnern aus. Kein Code verlässt Ihre Infrastruktur; blockieren Sie CI-Pipelines bei KRITISCHEN Sicherheitslücken.",
            f11_tag: "NEU • 24/7 SENTINEL",
            f11_title: "Post-Merge CVE Sentinel",
            f11_desc: "Kontinuierlicher 24/7-Repository-Wächter. Überwacht Cargo.lock und package-lock.json in OSV.dev & CISA KEV und erstellt vollautomatisch Pull Requests mit Sicherheits-Patches.",
            f12_tag: "NEU • TESTGEN-LLM",
            f12_title: "Differential Test Engine (Meta AI)",
            f12_desc: "Nach dem Vorbild von Meta TestGen-LLM: Generierte Tests MÜSSEN auf dem Basis-Code fehlschlagen und auf dem PR-Zielcode bestehen. Vollständige Filterung instabiler Flaky-Tests.",
            f13_tag: "NEU • SYMBOLIC TAINT",
            f13_title: "Symbolische Taint-Analyse",
            f13_desc: "Modulübergreifendes Datenfluss-Tracking von HTTP/CLI-Eingaben bis zu SQL-, Dateisystem- und Shell-Sinks ohne externe Datenübertragung.",
            f14_tag: "NEU • CONCURRENCY",
            f14_title: "Async-Deadlock-Radar",
            f14_desc: "Deterministische Erkennung von Sperrhierarchie-Inversionen (AB-BA) und synchronen Mutex-Sperren über .await-Punkte in Tokio.",
            f15_tag: "NEU • MUTATION TESTING",
            f15_title: "Mutations-Test-Engine",
            f15_desc: "Bewertung der Test-Resilienz durch synthetische AST-Mutationen und automatische Ausmusterung wirkungsloser Tests.",
            f16_tag: "NEU • RED vs BLUE",
            f16_title: "Adversarial Multi-Agent Konsens",
            f16_desc: "Zweistufige Agenten-Beratung: Rotes Team (Exploit-Jäger) gegen Blaues Team (Architektur-Verteidiger). 95% weniger Fehlalarme.",
            f17_tag: "NEU • SEMVER GUARD",
            f17_title: "SemVer Guard & API-Drift-Radar",
            f17_desc: "Vergleich öffentlicher Funktions- und Typsignaturen mit der Basis-Branch. Automatische Warnung vor unbemerkten Breaking Changes.",
            modes_tag: "🚀 FLEXIBLE BEREITSTELLUNG",
            modes_title: "Drei Nutzungsmodelle für Altanix",
            modes_subtitle: "Wählen Sie das Modell, das am besten zu den Sicherheitsrichtlinien Ihres Teams passt.",
            mode1_tag: "CLOUD & ZERO SETUP",
            mode1_title: "1. GitHub App (Automatischer Bot)",
            mode1_desc: "1-Klick-Installation im GitHub Marketplace. Der Bot prüft jeden Pull Request automatisch in Echtzeit mit präzisen Inline-Kommentaren.",
            mode1_cmd: "Klick 'In GitHub installieren' -> Repos auswählen -> Fertig",
            mode1_btn: "In GitHub installieren (1-Klick)",
            mode2_tag: "ON-PREM & PRIVATE VPC",
            mode2_title: "2. GitHub Action & CI Gatekeeper",
            mode2_desc: "Ausführung direkt in Ihrer GitHub Actions CI-Pipeline. Zero Code Exfiltration stellt sicher, dass kein Code Ihr VPC verlässt.",
            mode2_cmd: "uses: altanix/action@v1\nwith: fail_on_critical: true",
            mode3_tag: "MAC • LINUX • WINDOWS",
            mode3_title: "3. Lokales Entwickler-CLI (Homebrew / APT / Winget)",
            mode3_desc: "Installieren Sie das native Binary mit 1 Befehl unter macOS, Linux oder Windows. Prüfen Sie das gesamte Repository (`audit-repo`) oder lokale Änderungen vor dem Push (`scan --local`).",
            mode3_cmd: "brew install mysma-9403/tap/altanix | curl -fsSL https://altanix.dev/install.sh | sh | sudo apt install altanix | irm https://altanix.dev/install.ps1 | iex -> altanix audit-repo --path . --open",
            demo_memory_badge: "🧠 Neural Repo Memory™ + ⚡ Hot-Path Radar",
            demo_memory_cmd: "@altanix-bot learn: PacketIter nutzt Zero-Copy Cow::Borrowed<'a, [u8]>; niemals Box<dyn Read> vorschlagen.",
            demo_memory_reply: "🚀 Architektur-Invariante dauerhaft für dieses Repository gespeichert und bei künftigen PRs aktiv.",
            pricing_title: "Transparente Preise. Keine versteckten Kosten.",
            pricing_subtitle: "Wählen Sie das passende Modell für Ihre Anforderungen — vom Einzelforscher bis zum Großunternehmen.",
            founding_banner_title: "Founding Customers Program — Erste 10 Altanix Teams",
            founding_banner_desc: "Treten Sie den ersten 10 Entwicklungsteams bei: 30 Tage kostenloser Test, persönliches Onboarding, kostenloses Repository-Audit und Vorzugspreise für 12 Monate.",
            founding_apply_btn: "Repository für das Programm anmelden ↗",
            founding_trial_btn: "14 Tage kostenlos testen",
            tier1_badge: "Für Entwickler",
            tier1_name: "Developer",
            tier1_price: "$12",
            tier1_unit: "/ Monat",
            tier1_desc: "Für einzelne Softwareentwickler, Solo-Gründer und Open-Source-Maintainer.",
            tier1_f1: "✅ Bis zu 3 Repositories (öffentlich & privat)",
            tier1_f2: "✅ Concurrency Radar (Tokio & Mutex over .await)",
            tier1_f3: "✅ One-Click GitHub Suggested Changes",
            tier1_f4: "✅ Volles Live Vuln Intel (OSV.dev)",
            tier1_f5: "✅ Mermaid-Architekturdiagramme",
            tier1_f6: "✅ 14 Tage kostenloser Testzeitraum inklusive",
            tier1_cta: "Developer-Plan wählen",
            tier2_badge: "AM BELIEBTESTEN",
            tier2_name: "Pro Team",
            tier2_price: "$15",
            tier2_unit: "/ Entwickler / Monat",
            tier2_desc: "Für schnell wachsende Engineering-Teams und Scale-Ups.",
            tier2_f1: "✅ Alles aus dem Developer-Plan",
            tier2_f2: "✅ Unbegrenzte private Repositories",
            tier2_f3: "✅ SQL Migration Lock Detector (Migration Guard)",
            tier2_f4: "✅ PR Intent-Validierung & semantische Prüfung",
            tier2_f5: "✅ Inkrementeller Sub-Sekunden AST Cache",
            tier2_f6: "✅ KI-Tester & Regressions-Suite",
            tier2_f7: "✅ Priorisierte Prüfwarteschlange",
            tier2_cta: "14 Tage kostenlos testen",
            tier3_badge: "Erste 10 Teams (Beta)",
            tier3_name: "Founding Team",
            tier3_price: "$99",
            tier3_unit: "/ Firma / Monat",
            tier3_desc: "Exklusives Beta-Paket: 30 Tage kostenloser Test, persönliches Onboarding und tiefes Audit.",
            tier3_f1: "🧠 Semantischer Repository-Speicher in Qdrant",
            tier3_f2: "🏛️ Architectural Drift Guard (Clean Architecture)",
            tier3_f3: "🛡️ Zero Data Retention Garantie & SOC2/PCI-DSS",
            tier3_f4: "🤝 Direktes Onboarding durch den Gründer",
            tier3_f5: "🔒 Fester Preis von $99/Monat für 12 Monate garantiert",
            tier3_cta: "Für Founding Team bewerben ($99)",
            fair_use_title: "🛡️ Einmalige Testphasen-Richtlinie (Fair Use)",
            fair_use_desc: "Jeder Plan erfordert eine Registrierung. Der kostenlose 14-tägige Testzeitraum gilt streng einmalig pro <strong>verifizierter Geschäfts-E-Mail und Organisation</strong>.",
            fair_use_sub: "Unser System normalisiert E-Mail-Adressen automatisch und blockiert Aliase (+alias, Gmail-Punkte) sowie Wegwerf-E-Mails, um Missbrauch zu verhindern.",
            faq_title: "Häufig Gestellte Fragen",
            faq1_q: "Trainiert Altanix KI-Modelle auf meinem Quellcode?",
            faq1_a: "<strong>Niemals.</strong> Im kommerziellen SaaS nutzen wir Unternehmens-APIs mit vertraglicher Zero Data Retention Garantie. Ihr Code wird weder gespeichert noch zu Trainingszwecken verwendet. Enterprise-Kunden können zudem eigene BYOK-Schlüssel einsetzen.",
            faq2_q: "Wie unterscheidet sich Altanix von Dependabot oder CodeRabbit?",
            faq2_a: "Während andere Tools Diffs oberflächlich scannen oder PRs mit Linter-Meldungen überfluten, <strong>handelt Altanix wie ein Baumeister</strong>: Es prüft die strukturelle Tragfähigkeit. Es analysiert im AST-Baum, ob eine verwundbare Abhängigkeit tatsächlich aufgerufen wird, eliminiert 85% der Fehlalarme und generiert Regressions-Testfälle.",
            faq3_q: "Wie schnell erfolgt die Einrichtung?",
            faq3_a: "Die Einrichtung dauert unter 60 Sekunden: Klicken Sie auf \"In GitHub installieren\", wählen Sie Ihre Organisation oder Repositories aus, und Altanix prüft automatisch jeden neuen Pull Request.",
            footer_setup: "GitHub App Einrichtung",
            footer_try: "Live-Scanner (/try)",
            footer_health: "Systemstatus (Health)",
            footer_market: "GitHub Marketplace",
            footer_copy: "© 2026 Altanix Inc. Alle Rechte vorbehalten. Inspiriert von natürlicher Architektur, gebaut für höchste Ingenieurskunst.",
            eco_tag: "⚡ NEU: ÖKOSYSTEM 2026",
            eco_title: "6 Neue Engines: Zero-Login Scanner, KI-Schutz, MCP & EU-Compliance",
            eco_subtitle: "Vom 5-Sekunden-Live-Scan für öffentliche PRs über Slopsquatting-Erkennung bis hin zu nativem MCP-Server, GitLab MRs, lokalem Ollama und CRA/NIS2/DORA.",
            eco1_tag: "OHNE LOGIN",
            eco1_title: "Instant Public PR / Repo Live Scanner (/try)",
            eco1_desc: "Fügen Sie eine öffentliche GitHub/GitLab PR-URL oder einen Raw-Diff ein und erhalten Sie sofort Risikobewertung, Taint-, Deadlock-Analyse und SARIF-Download.",
            eco1_btn: "Live-Scanner öffnen →",
            eco2_tag: "SVG BADGE",
            eco2_title: "Dynamische README-Sicherheits-Badges",
            eco2_desc: "Betten Sie Live-Badges /badge/owner/repo.svg (Note A+ bis F) direkt in Ihre README.md ein – automatisch aktualisiert nach jedem Scan.",
            eco3_tag: "ANTI-SLOP",
            eco3_title: "AI-Code Guard & Slopsquatting-Detektor",
            eco3_desc: "Erkennt halluzinierte Pakete auf crates.io / npm / PyPI (z. B. tokiio), leere Tests, Platzhalter sowie versehentliche Secrets aus Vibe-Coding.",
            eco4_tag: "STDIO MCP",
            eco4_title: "Lokaler MCP-Server für Cursor & Claude Code",
            eco4_desc: "Mit `altanix mcp` stehen 6 deterministische Analyse-Tools direkt Ihrem KI-Assistenten in Claude Code, Cursor, Windsurf oder Antigravity zur Verfügung.",
            eco5_tag: "GITLAB MR & CI",
            eco5_title: "Native GitLab Merge Requests & CI",
            eco5_desc: "Integrierter Webhook /api/webhooks/gitlab, sofortige /gitlab-ci.yml Vorlage und `altanix review-mr` für gitlab.com und Self-Hosted.",
            eco6_tag: "OLLAMA + EU CRA/NIS2/DORA",
            eco6_title: "100% Lokales LLM + EU-Compliance-Berichte",
            eco6_desc: "Verbinden Sie Ollama oder vLLM per `LLM_BASE_URL` ohne Cloud-Egress und erstellen Sie Audit-Berichte für Cyber Resilience Act (CRA), NIS2 & DORA.",
        },
    }
}

pub fn generate_landing_html(lang: Lang) -> String {
    let c = get_content(lang);
    let lang_code = lang.code();

    let (register_url, login_url, audit_url, try_url) = match lang {
        Lang::En => ("/register/en", "/login/en", "/audit/en", "/try/en"),
        Lang::Pl => ("/register/pl", "/login/pl", "/audit/pl", "/try/pl"),
        Lang::De => ("/register/de", "/login/de", "/audit/de", "/try/de"),
    };

    let en_active = if lang == Lang::En {
        "bg-cyan-500 text-slate-950 font-bold shadow shadow-cyan-500/25"
    } else {
        "text-slate-400 hover:text-white"
    };
    let pl_active = if lang == Lang::Pl {
        "bg-cyan-500 text-slate-950 font-bold shadow shadow-cyan-500/25"
    } else {
        "text-slate-400 hover:text-white"
    };
    let de_active = if lang == Lang::De {
        "bg-cyan-500 text-slate-950 font-bold shadow shadow-cyan-500/25"
    } else {
        "text-slate-400 hover:text-white"
    };

    let lang_switcher = format!(
        r#"<div class="inline-flex items-center bg-slate-900/90 border border-slate-800 rounded-lg p-0.5 sm:p-1 text-[11px] sm:text-xs font-semibold">
            <a href="/en" onclick="localStorage.setItem('altanix_lang','en')" class="px-1.5 sm:px-2.5 py-0.5 sm:py-1 rounded transition {}">🇬🇧 EN</a>
            <a href="/pl" onclick="localStorage.setItem('altanix_lang','pl')" class="px-1.5 sm:px-2.5 py-0.5 sm:py-1 rounded transition {}">🇵🇱 PL</a>
            <a href="/de" onclick="localStorage.setItem('altanix_lang','de')" class="px-1.5 sm:px-2.5 py-0.5 sm:py-1 rounded transition {}">🇩🇪 DE</a>
        </div>"#,
        en_active, pl_active, de_active
    );

    format!(
        r##"<!DOCTYPE html>
<html lang="{lang_code}" class="scroll-smooth">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>{page_title}</title>
    <meta name="description" content="{meta_desc}">
    <!-- OPEN GRAPH & SOCIAL PREVIEW CARDS -->
    <meta property="og:type" content="website">
    <meta property="og:url" content="https://altanix.dev/{lang_code}">
    <meta property="og:title" content="{page_title}">
    <meta property="og:description" content="{meta_desc}">
    <meta property="og:site_name" content="Altanix">
    <meta name="twitter:card" content="summary_large_image">
    <meta name="twitter:title" content="{page_title}">
    <meta name="twitter:description" content="{meta_desc}">
    <link rel="canonical" href="https://altanix.dev/{lang_code}">
    <script src="https://cdn.tailwindcss.com"></script>
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
    <link href="https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@300;400;500;600;700;800&family=JetBrains+Mono:wght@400;600;700&display=swap" rel="stylesheet">
    <script>
        tailwind.config = {{
            theme: {{
                extend: {{
                    fontFamily: {{
                        sans: ['"Plus Jakarta Sans"', 'sans-serif'],
                        mono: ['"JetBrains Mono"', 'monospace'],
                    }},
                    colors: {{
                        brand: {{
                            50: '#f0fdfa',
                            500: '#06b6d4',
                            600: '#0891b2',
                            700: '#0e7490',
                            900: '#164e63',
                        }}
                    }}
                }}
            }}
        }}

        // Auto-detect client-side preferred language if visiting root path without parameters
        if (window.location.pathname === '/' && !window.location.search) {{
            try {{
                var saved = localStorage.getItem('altanix_lang');
                if (saved && (saved === 'en' || saved === 'pl' || saved === 'de')) {{
                    if (saved !== '{lang_code}') {{
                        window.location.replace('/' + saved);
                    }}
                }}
            }} catch (e) {{}}
        }}
    </script>
    <style>
        .glow-cyan {{
            box-shadow: 0 0 50px -10px rgba(6, 182, 212, 0.35);
        }}
        .gradient-border {{
            border: 1px solid rgba(255, 255, 255, 0.1);
            background: linear-gradient(180deg, rgba(255, 255, 255, 0.03) 0%, rgba(255, 255, 255, 0.01) 100%);
        }}
    </style>
</head>
<body class="bg-slate-950 text-slate-100 antialiased selection:bg-cyan-500 selection:text-black">

    <!-- NAVBAR -->
    <nav class="fixed top-0 w-full z-50 backdrop-blur-md bg-slate-950/80 border-b border-slate-800/80">
        <div class="max-w-7xl mx-auto px-4 sm:px-6 h-14 sm:h-16 flex items-center justify-between">
            <div class="flex items-center gap-2 sm:gap-3">
                <a href="/{lang_code}" class="flex items-center gap-2">
                    <div class="w-8 h-8 sm:w-9 sm:h-9 rounded-xl bg-gradient-to-tr from-cyan-600 via-sky-500 to-blue-600 flex items-center justify-center shadow-lg shadow-cyan-500/25 text-white font-bold text-base sm:text-lg">
                        🪶
                    </div>
                    <span class="text-lg sm:text-xl font-extrabold tracking-tight bg-gradient-to-r from-white via-slate-100 to-cyan-400 bg-clip-text text-transparent">Altanix</span>
                </a>
            </div>

            <div class="hidden md:flex items-center gap-6 lg:gap-8 text-sm font-medium text-slate-300">
                <a href="#features" class="hover:text-cyan-400 transition">{nav_features}</a>
                <a href="#how-it-works" class="hover:text-cyan-400 transition">{nav_arch}</a>
                <a href="#comparison" class="hover:text-cyan-400 transition">{nav_standards}</a>
                <a href="#pricing" class="hover:text-cyan-400 transition">{nav_pricing}</a>
                <a href="{try_url}" class="text-emerald-400 font-semibold hover:text-emerald-300 transition flex items-center gap-1 px-2 py-0.5 rounded bg-emerald-950/40 border border-emerald-800/60">⚡ {nav_try}</a>
                <a href="{audit_url}" class="text-cyan-400 font-semibold hover:text-cyan-300 transition flex items-center gap-1.5 px-2 py-0.5 rounded bg-cyan-950/40 border border-cyan-800/60">🛡️ {nav_audit}</a>
                <a href="#faq" class="hover:text-cyan-400 transition">{nav_faq}</a>
            </div>

            <div class="flex items-center gap-2 sm:gap-4">
                {lang_switcher}
                <a href="{login_url}" class="text-sm font-medium text-slate-300 hover:text-white transition hidden sm:inline-block">{nav_login}</a>
                <a href="{register_url}" class="px-3 sm:px-3.5 py-1.5 sm:py-2 text-xs sm:text-sm font-semibold rounded-lg bg-gradient-to-r from-cyan-500 to-teal-500 text-slate-950 hover:brightness-110 shadow-lg shadow-cyan-500/25 transition">
                    {nav_register}
                </a>
            </div>
        </div>
    </nav>

    <!-- HERO SECTION -->
    <section class="pt-20 sm:pt-28 lg:pt-32 pb-10 sm:pb-16 px-4 sm:px-6 relative overflow-hidden">
        <div class="absolute top-1/4 left-1/2 -translate-x-1/2 -translate-y-1/2 w-[320px] sm:w-[600px] h-[320px] sm:h-[600px] bg-cyan-500/10 blur-[100px] sm:blur-[130px] rounded-full pointer-events-none"></div>

        <div class="max-w-5xl mx-auto text-center space-y-4 sm:space-y-6 relative">
            <div class="inline-flex items-center gap-2 px-3 py-1 sm:px-3.5 sm:py-1.5 rounded-full border border-cyan-500/30 bg-cyan-950/50 text-cyan-300 text-[11px] sm:text-xs font-semibold tracking-wide">
                <span class="relative flex h-2 w-2">
                    <span class="animate-ping absolute inline-flex h-full w-full rounded-full bg-cyan-400 opacity-75"></span>
                    <span class="relative inline-flex rounded-full h-2 w-2 bg-cyan-500"></span>
                </span>
                {hero_pill}
            </div>

            <h1 class="text-3xl sm:text-5xl lg:text-7xl font-extrabold tracking-tight leading-[1.15] text-white">
                {hero_title_line1}<br>
                <span class="bg-gradient-to-r from-cyan-400 via-teal-300 to-emerald-400 bg-clip-text text-transparent">
                    {hero_title_gradient}
                </span>
            </h1>

            <p class="text-sm sm:text-lg text-slate-400 max-w-3xl mx-auto font-normal leading-relaxed">
                {hero_desc}
            </p>

            <div class="flex flex-col sm:flex-row items-center justify-center gap-3 sm:gap-4 pt-2 sm:pt-4">
                <a href="{try_url}" class="w-full sm:w-auto px-6 py-3 sm:px-8 sm:py-3.5 rounded-xl bg-gradient-to-r from-emerald-400 to-cyan-400 text-slate-950 font-extrabold text-sm sm:text-base hover:shadow-emerald-500/30 hover:shadow-2xl transition transform hover:-translate-y-0.5 text-center flex items-center justify-center gap-2">
                    <span>⚡</span>
                    <span>{cta_try}</span>
                </a>
                <a href="{audit_url}" class="w-full sm:w-auto px-5 py-2.5 sm:px-7 sm:py-3.5 rounded-xl border border-cyan-500/50 bg-cyan-950/60 text-cyan-200 font-bold text-xs sm:text-sm hover:bg-cyan-900/60 transition text-center flex items-center justify-center gap-2">
                    <span>🛡️</span>
                    <span>{cta_audit}</span>
                </a>
                <a href="https://github.com/apps/altanix-bot" target="_blank" class="w-full sm:w-auto px-5 py-2.5 sm:px-7 sm:py-3.5 rounded-xl border border-slate-700 hover:border-cyan-500/50 bg-slate-900/80 font-semibold text-xs sm:text-sm text-cyan-300 hover:text-white transition flex items-center justify-center gap-2">
                    <svg class="w-4 h-4 shrink-0" fill="currentColor" viewBox="0 0 24 24"><path fill-rule="evenodd" clip-rule="evenodd" d="M12 2C6.477 2 2 6.484 2 12.017c0 4.425 2.865 8.18 6.839 9.504.5.092.682-.217.682-.483 0-.237-.008-.868-.013-1.703-2.782.605-3.369-1.343-3.369-1.343-.454-1.158-1.11-1.466-1.11-1.466-.908-.62.069-.608.069-.608 1.003.07 1.53 1.032 1.53 1.032.892 1.53 2.341 1.088 2.91.832.092-.647.35-1.088.636-1.338-2.22-.253-4.555-1.113-4.555-4.951 0-1.093.39-1.988 1.029-2.688-.103-.253-.446-1.272.098-2.65 0 0 .84-.27 2.75 1.026A9.564 9.564 0 0112 6.844c.85.004 1.705.115 2.504.337 1.909-1.296 2.747-1.027 2.747-1.027.546 1.379.202 2.398.1 2.651.64.7 1.028 1.595 1.028 2.688 0 3.848-2.339 4.695-4.566 4.943.359.309.678.92.678 1.855 0 1.338-.012 2.419-.012 2.747 0 .268.18.58.688.482A10.019 10.019 0 0022 12.017C22 6.484 17.522 2 12 2z"/></svg>
                    <span>{cta_github_install}</span>
                </a>
                <a href="{register_url}?plan=team" class="w-full sm:w-auto px-5 py-2.5 sm:px-6 sm:py-3.5 rounded-xl border border-slate-800 hover:border-slate-600 bg-slate-900/60 font-medium text-xs sm:text-sm text-slate-300 hover:text-white transition text-center">
                    {cta_trial}
                </a>
            </div>
            <div class="pt-1">
                <a href="#how-it-works" class="text-xs text-slate-500 hover:text-slate-300 font-medium inline-flex items-center gap-1 transition">
                    <span>{cta_how_it_works}</span>
                    <svg class="w-3.5 h-3.5" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M19 9l-7 7-7-7"/></svg>
                </a>
            </div>

            <div class="pt-6 sm:pt-10 flex flex-wrap items-center justify-center gap-2 sm:gap-4 text-[11px] sm:text-xs font-medium text-slate-400">
                <span class="flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-slate-900/60 border border-slate-800">{stat_time}</span>
                <span class="flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-slate-900/60 border border-slate-800">{stat_owasp}</span>
                <span class="flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-slate-900/60 border border-slate-800">{stat_byok}</span>
                <span class="flex items-center gap-1.5 px-2.5 py-1 rounded-full bg-slate-900/60 border border-slate-800">{stat_noise}</span>
            </div>
        </div>

        <!-- CODE REVIEW DEMO COMPONENT -->
        <div id="how-it-works" class="max-w-5xl mx-auto mt-8 sm:mt-14 rounded-xl sm:rounded-2xl overflow-hidden border border-slate-800 shadow-2xl bg-slate-900 glow-cyan">
            <div class="bg-slate-950 px-3 sm:px-4 py-2.5 sm:py-3 border-b border-slate-800 flex flex-wrap items-center justify-between gap-2 text-[11px] sm:text-xs text-slate-400">
                <div class="flex items-center gap-2 min-w-0">
                    <span class="w-2.5 h-2.5 sm:w-3 sm:h-3 rounded-full bg-rose-500/80 inline-block shrink-0"></span>
                    <span class="w-2.5 h-2.5 sm:w-3 sm:h-3 rounded-full bg-amber-500/80 inline-block shrink-0"></span>
                    <span class="w-2.5 h-2.5 sm:w-3 sm:h-3 rounded-full bg-emerald-500/80 inline-block shrink-0"></span>
                    <span class="ml-1 sm:ml-2 font-mono text-slate-300 truncate">{demo_pr_title}</span>
                </div>
                <span class="px-2 py-0.5 rounded bg-emerald-950 text-emerald-300 border border-emerald-800 font-semibold shrink-0">{demo_gate_status}</span>
            </div>
            <div class="p-3 sm:p-5 font-mono text-[11px] sm:text-xs space-y-3 sm:space-y-4 bg-slate-950/70">
                <div class="text-slate-400">{demo_diff_header}</div>
                <div class="space-y-1 bg-slate-900/90 p-2.5 sm:p-4 rounded-lg border border-slate-800 overflow-x-auto">
                    <div class="text-slate-500">  42 | pub fn verify_session(token: &str, secret: &[u8]) -> Result&lt;Claims, AuthError&gt; {{</div>
                    <div class="text-slate-500">  43 |     let mut validation = Validation::new(Algorithm::HS256);</div>
                    <div class="text-rose-400 bg-rose-950/40 px-2 py-0.5 rounded whitespace-nowrap">+ 44 |     validation.insecure_disable_signature_validation(); <span class="text-rose-500 font-bold">{demo_diff_comment}</span></div>
                    <div class="text-slate-500">  45 |     decode::&lt;Claims&gt;(token, &DecodingKey::from_secret(secret), &validation)</div>
                    <div class="text-slate-500">  46 | }}</div>
                </div>

                <!-- BOT INLINE COMMENT -->
                <div class="bg-slate-900 border-l-4 border-rose-500 p-3 sm:p-4 rounded-r-lg border border-slate-800 space-y-1.5 sm:space-y-2">
                    <div class="flex flex-wrap items-center justify-between gap-1.5">
                        <span class="font-bold text-rose-400 flex items-center gap-1.5 text-xs sm:text-sm">
                            {demo_vuln_title}
                        </span>
                        <span class="text-[10px] sm:text-xs bg-rose-950 text-rose-300 px-2 py-0.5 rounded border border-rose-800 shrink-0">{demo_vuln_badge}</span>
                    </div>
                    <p class="text-slate-300 text-xs font-sans leading-relaxed">
                        {demo_vuln_desc}
                    </p>
                    <div class="bg-slate-950 p-2 sm:p-2.5 rounded border border-slate-800 text-[11px] sm:text-xs overflow-x-auto">
                        <span class="text-slate-400 font-sans block mb-1">{demo_patch_label}</span>
                        <code class="text-emerald-400 font-mono whitespace-nowrap">- validation.insecure_disable_signature_validation();<br>+ validation.validate_exp = true;</code>
                    </div>
                </div>

                <!-- NEURAL REPO MEMORY & HOT-PATH RADAR PREVIEW -->
                <div class="bg-slate-900/90 border-l-4 border-cyan-500 p-3 sm:p-4 rounded-r-lg border border-slate-800 space-y-1.5 sm:space-y-2">
                    <div class="flex flex-wrap items-center justify-between gap-1.5">
                        <span class="font-bold text-cyan-400 flex items-center gap-1.5 font-sans text-xs sm:text-sm">
                            {demo_memory_badge}
                        </span>
                        <span class="text-[10px] sm:text-xs bg-cyan-950 text-cyan-300 px-2 py-0.5 rounded border border-cyan-800 font-sans shrink-0">Zero-Copy &amp; AST Graph</span>
                    </div>
                    <div class="bg-slate-950 p-2 sm:p-2.5 rounded border border-slate-800 text-[11px] sm:text-xs space-y-1 overflow-x-auto">
                        <div class="text-amber-300 font-mono break-all sm:break-normal">&gt; {demo_memory_cmd}</div>
                        <div class="text-emerald-400 font-sans text-[11px] sm:text-xs">{demo_memory_reply}</div>
                    </div>
                </div>
            </div>
        </div>
    </section>

    <!-- TRUST STATS -->
    <section class="py-6 sm:py-10 border-y border-slate-900 bg-slate-950/40">
        <div class="max-w-6xl mx-auto px-4 sm:px-6 grid grid-cols-2 md:grid-cols-4 gap-4 sm:gap-8 text-center">
            <div>
                <div class="text-2xl sm:text-4xl font-extrabold text-cyan-400">{stats_atomic_val}</div>
                <div class="text-[11px] sm:text-xs text-slate-400 mt-0.5 sm:mt-1">{stats_atomic_lbl}</div>
            </div>
            <div>
                <div class="text-2xl sm:text-4xl font-extrabold text-emerald-400">{stats_vuln_val}</div>
                <div class="text-[11px] sm:text-xs text-slate-400 mt-0.5 sm:mt-1">{stats_vuln_lbl}</div>
            </div>
            <div>
                <div class="text-2xl sm:text-4xl font-extrabold text-teal-400">{stats_conf_val}</div>
                <div class="text-[11px] sm:text-xs text-slate-400 mt-0.5 sm:mt-1">{stats_conf_lbl}</div>
            </div>
            <div>
                <div class="text-2xl sm:text-4xl font-extrabold text-purple-400">{stats_debounce_val}</div>
                <div class="text-[11px] sm:text-xs text-slate-400 mt-0.5 sm:mt-1">{stats_debounce_lbl}</div>
            </div>
        </div>
    </section>

    <!-- THREE PILLARS -->
    <section id="features" class="py-10 sm:py-20 px-4 sm:px-6 max-w-7xl mx-auto">
        <div class="text-center max-w-3xl mx-auto mb-8 sm:mb-14 space-y-2 sm:space-y-3">
            <h2 class="text-2xl sm:text-3xl lg:text-4xl font-bold tracking-tight">{pillars_title}</h2>
            <p class="text-slate-400 text-xs sm:text-base">
                {pillars_subtitle}
            </p>
        </div>

        <div class="grid md:grid-cols-3 gap-4 sm:gap-6">
            <!-- PILLAR 1 -->
            <div class="p-5 sm:p-7 rounded-xl sm:rounded-2xl gradient-border space-y-2.5 sm:space-y-4 hover:border-cyan-500/40 transition">
                <div class="w-10 h-10 sm:w-12 sm:h-12 rounded-xl bg-cyan-950 text-cyan-400 border border-cyan-800 flex items-center justify-center text-xl sm:text-2xl">
                    🔍
                </div>
                <h3 class="text-lg sm:text-xl font-bold text-white">{p1_title}</h3>
                <p class="text-slate-400 text-xs sm:text-sm leading-relaxed">
                    {p1_desc}
                </p>
            </div>

            <!-- PILLAR 2 -->
            <div class="p-5 sm:p-7 rounded-xl sm:rounded-2xl gradient-border space-y-2.5 sm:space-y-4 hover:border-emerald-500/40 transition">
                <div class="w-10 h-10 sm:w-12 sm:h-12 rounded-xl bg-emerald-950 text-emerald-400 border border-emerald-800 flex items-center justify-center text-xl sm:text-2xl">
                    ⚡
                </div>
                <h3 class="text-lg sm:text-xl font-bold text-white">{p2_title}</h3>
                <p class="text-slate-400 text-xs sm:text-sm leading-relaxed">
                    {p2_desc}
                </p>
            </div>

            <!-- PILLAR 3 -->
            <div class="p-5 sm:p-7 rounded-xl sm:rounded-2xl gradient-border space-y-2.5 sm:space-y-4 hover:border-purple-500/40 transition">
                <div class="w-10 h-10 sm:w-12 sm:h-12 rounded-xl bg-purple-950 text-purple-400 border border-purple-800 flex items-center justify-center text-xl sm:text-2xl">
                    📖
                </div>
                <h3 class="text-lg sm:text-xl font-bold text-white">{p3_title}</h3>
                <p class="text-slate-400 text-xs sm:text-sm leading-relaxed">
                    {p3_desc}
                </p>
            </div>
        </div>
    </section>

    <!-- DETAILED COMPARISON / UNIQUE VALUES -->
    <section id="comparison" class="py-10 sm:py-16 px-4 sm:px-6 max-w-6xl mx-auto">
        <div class="text-center mb-8 sm:mb-12 space-y-2">
            <div class="inline-flex items-center gap-1.5 px-3 py-1 rounded-full bg-cyan-950/80 border border-cyan-800 text-cyan-300 text-[11px] sm:text-xs font-semibold">
                {feat_pill}
            </div>
            <h2 class="text-2xl sm:text-3xl font-bold">{feat_title}</h2>
            <p class="text-slate-400 text-xs sm:text-sm">{feat_subtitle}</p>
        </div>

        <div class="grid md:grid-cols-2 lg:grid-cols-3 gap-3.5 sm:gap-6">
            <div class="p-4 sm:p-5 rounded-lg sm:rounded-xl bg-slate-900/70 border border-slate-800 space-y-2 sm:space-y-2.5">
                <div class="flex items-center justify-between">
                    <span class="text-xl sm:text-2xl">🪶</span>
                    <span class="text-[10px] sm:text-xs px-2 py-0.5 rounded-full bg-cyan-950 text-cyan-300 border border-cyan-800 font-bold">{f1_tag}</span>
                </div>
                <h3 class="font-bold text-white text-sm sm:text-base">{f1_title}</h3>
                <p class="text-slate-400 text-xs leading-relaxed">{f1_desc}</p>
            </div>

            <div class="p-4 sm:p-5 rounded-lg sm:rounded-xl bg-slate-900/70 border border-slate-800 space-y-2 sm:space-y-2.5">
                <div class="flex items-center justify-between">
                    <span class="text-xl sm:text-2xl">🌐</span>
                    <span class="text-[10px] sm:text-xs px-2 py-0.5 rounded-full bg-emerald-950 text-emerald-300 border border-emerald-800 font-bold">{f2_tag}</span>
                </div>
                <h3 class="font-bold text-white text-sm sm:text-base">{f2_title}</h3>
                <p class="text-slate-400 text-xs leading-relaxed">{f2_desc}</p>
            </div>

            <div class="p-4 sm:p-5 rounded-lg sm:rounded-xl bg-slate-900/70 border border-slate-800 space-y-2 sm:space-y-2.5">
                <div class="flex items-center justify-between">
                    <span class="text-xl sm:text-2xl">🎯</span>
                    <span class="text-[10px] sm:text-xs px-2 py-0.5 rounded-full bg-emerald-950 text-emerald-300 border border-emerald-800 font-bold">{f3_tag}</span>
                </div>
                <h3 class="font-bold text-white text-sm sm:text-base">{f3_title}</h3>
                <p class="text-slate-400 text-xs leading-relaxed">{f3_desc}</p>
            </div>

            <div class="p-4 sm:p-5 rounded-lg sm:rounded-xl bg-slate-900/70 border border-slate-800 space-y-2 sm:space-y-2.5">
                <div class="flex items-center justify-between">
                    <span class="text-xl sm:text-2xl">🔑</span>
                    <span class="text-[10px] sm:text-xs px-2 py-0.5 rounded-full bg-emerald-950 text-emerald-300 border border-emerald-800 font-bold">{f4_tag}</span>
                </div>
                <h3 class="font-bold text-white text-sm sm:text-base">{f4_title}</h3>
                <p class="text-slate-400 text-xs leading-relaxed">{f4_desc}</p>
            </div>

            <div class="p-4 sm:p-5 rounded-lg sm:rounded-xl bg-slate-900/70 border border-slate-800 space-y-2 sm:space-y-2.5">
                <div class="flex items-center justify-between">
                    <span class="text-xl sm:text-2xl">🧪</span>
                    <span class="text-[10px] sm:text-xs px-2 py-0.5 rounded-full bg-emerald-950 text-emerald-300 border border-emerald-800 font-bold">{f5_tag}</span>
                </div>
                <h3 class="font-bold text-white text-sm sm:text-base">{f5_title}</h3>
                <p class="text-slate-400 text-xs leading-relaxed">{f5_desc}</p>
            </div>

            <div class="p-4 sm:p-5 rounded-lg sm:rounded-xl bg-slate-900/70 border border-slate-800 space-y-2 sm:space-y-2.5">
                <div class="flex items-center justify-between">
                    <span class="text-xl sm:text-2xl">⚡</span>
                    <span class="text-[10px] sm:text-xs px-2 py-0.5 rounded-full bg-emerald-950 text-emerald-300 border border-emerald-800 font-bold">{f6_tag}</span>
                </div>
                <h3 class="font-bold text-white text-sm sm:text-base">{f6_title}</h3>
                <p class="text-slate-400 text-xs leading-relaxed">{f6_desc}</p>
            </div>

            <div class="p-4 sm:p-5 rounded-lg sm:rounded-xl bg-gradient-to-br from-cyan-950/50 to-slate-900 border border-cyan-500/40 space-y-2 sm:space-y-2.5 shadow-lg shadow-cyan-500/5">
                <div class="flex items-center justify-between">
                    <span class="text-xl sm:text-2xl">🧠</span>
                    <span class="text-[10px] sm:text-xs px-2 py-0.5 rounded-full bg-cyan-500/20 text-cyan-300 border border-cyan-500/40 font-bold">{f7_tag}</span>
                </div>
                <h3 class="font-bold text-white text-sm sm:text-base">{f7_title}</h3>
                <p class="text-slate-300 text-xs leading-relaxed">{f7_desc}</p>
            </div>

            <div class="p-4 sm:p-5 rounded-lg sm:rounded-xl bg-gradient-to-br from-amber-950/40 to-slate-900 border border-amber-500/40 space-y-2 sm:space-y-2.5 shadow-lg shadow-amber-500/5">
                <div class="flex items-center justify-between">
                    <span class="text-xl sm:text-2xl">🔥</span>
                    <span class="text-[10px] sm:text-xs px-2 py-0.5 rounded-full bg-amber-500/20 text-amber-300 border border-amber-500/40 font-bold">{f8_tag}</span>
                </div>
                <h3 class="font-bold text-white text-sm sm:text-base">{f8_title}</h3>
                <p class="text-slate-300 text-xs leading-relaxed">{f8_desc}</p>
            </div>

            <div class="p-4 sm:p-5 rounded-lg sm:rounded-xl bg-gradient-to-br from-purple-950/50 to-slate-900 border border-purple-500/40 space-y-2 sm:space-y-2.5 shadow-lg shadow-purple-500/5">
                <div class="flex items-center justify-between">
                    <span class="text-xl sm:text-2xl">🗺️</span>
                    <span class="text-[10px] sm:text-xs px-2 py-0.5 rounded-full bg-purple-500/20 text-purple-300 border border-purple-500/40 font-bold">{f9_tag}</span>
                </div>
                <h3 class="font-bold text-white text-sm sm:text-base">{f9_title}</h3>
                <p class="text-slate-300 text-xs leading-relaxed">{f9_desc}</p>
            </div>

            <div class="p-4 sm:p-5 rounded-lg sm:rounded-xl bg-gradient-to-br from-blue-950/50 to-slate-900 border border-blue-500/40 space-y-2 sm:space-y-2.5 shadow-lg shadow-blue-500/5">
                <div class="flex items-center justify-between">
                    <span class="text-xl sm:text-2xl">🤖</span>
                    <span class="text-[10px] sm:text-xs px-2 py-0.5 rounded-full bg-blue-500/20 text-blue-300 border border-blue-500/40 font-bold">{f10_tag}</span>
                </div>
                <h3 class="font-bold text-white text-sm sm:text-base">{f10_title}</h3>
                <p class="text-slate-300 text-xs leading-relaxed">{f10_desc}</p>
            </div>

            <div class="p-4 sm:p-5 rounded-lg sm:rounded-xl bg-gradient-to-br from-rose-950/50 to-slate-900 border border-rose-500/40 space-y-2 sm:space-y-2.5 shadow-lg shadow-rose-500/5">
                <div class="flex items-center justify-between">
                    <span class="text-xl sm:text-2xl">🛡️</span>
                    <span class="text-[10px] sm:text-xs px-2 py-0.5 rounded-full bg-rose-500/20 text-rose-300 border border-rose-500/40 font-bold">{f11_tag}</span>
                </div>
                <h3 class="font-bold text-white text-sm sm:text-base">{f11_title}</h3>
                <p class="text-slate-300 text-xs leading-relaxed">{f11_desc}</p>
            </div>

            <div class="p-4 sm:p-5 rounded-lg sm:rounded-xl bg-gradient-to-br from-teal-950/50 to-slate-900 border border-teal-500/40 space-y-2 sm:space-y-2.5 shadow-lg shadow-teal-500/5">
                <div class="flex items-center justify-between">
                    <span class="text-xl sm:text-2xl">🧪</span>
                    <span class="text-[10px] sm:text-xs px-2 py-0.5 rounded-full bg-teal-500/20 text-teal-300 border border-teal-500/40 font-bold">{f12_tag}</span>
                </div>
                <h3 class="font-bold text-white text-sm sm:text-base">{f12_title}</h3>
                <p class="text-slate-300 text-xs leading-relaxed">{f12_desc}</p>
            </div>

            <div class="p-4 sm:p-5 rounded-lg sm:rounded-xl bg-gradient-to-br from-rose-950/50 to-slate-900 border border-rose-500/40 space-y-2 sm:space-y-2.5 shadow-lg shadow-rose-500/5">
                <div class="flex items-center justify-between">
                    <span class="text-xl sm:text-2xl">☣️</span>
                    <span class="text-[10px] sm:text-xs px-2 py-0.5 rounded-full bg-rose-500/20 text-rose-300 border border-rose-500/40 font-bold">{f13_tag}</span>
                </div>
                <h3 class="font-bold text-white text-sm sm:text-base">{f13_title}</h3>
                <p class="text-slate-300 text-xs leading-relaxed">{f13_desc}</p>
            </div>

            <div class="p-4 sm:p-5 rounded-lg sm:rounded-xl bg-gradient-to-br from-indigo-950/50 to-slate-900 border border-indigo-500/40 space-y-2 sm:space-y-2.5 shadow-lg shadow-indigo-500/5">
                <div class="flex items-center justify-between">
                    <span class="text-xl sm:text-2xl">🔒</span>
                    <span class="text-[10px] sm:text-xs px-2 py-0.5 rounded-full bg-indigo-500/20 text-indigo-300 border border-indigo-500/40 font-bold">{f14_tag}</span>
                </div>
                <h3 class="font-bold text-white text-sm sm:text-base">{f14_title}</h3>
                <p class="text-slate-300 text-xs leading-relaxed">{f14_desc}</p>
            </div>

            <div class="p-4 sm:p-5 rounded-lg sm:rounded-xl bg-gradient-to-br from-emerald-950/50 to-slate-900 border border-emerald-500/40 space-y-2 sm:space-y-2.5 shadow-lg shadow-emerald-500/5">
                <div class="flex items-center justify-between">
                    <span class="text-xl sm:text-2xl">🧬</span>
                    <span class="text-[10px] sm:text-xs px-2 py-0.5 rounded-full bg-emerald-500/20 text-emerald-300 border border-emerald-500/40 font-bold">{f15_tag}</span>
                </div>
                <h3 class="font-bold text-white text-sm sm:text-base">{f15_title}</h3>
                <p class="text-slate-300 text-xs leading-relaxed">{f15_desc}</p>
            </div>

            <div class="p-4 sm:p-5 rounded-lg sm:rounded-xl bg-gradient-to-br from-orange-950/50 to-slate-900 border border-orange-500/40 space-y-2 sm:space-y-2.5 shadow-lg shadow-orange-500/5">
                <div class="flex items-center justify-between">
                    <span class="text-xl sm:text-2xl">⚔️</span>
                    <span class="text-[10px] sm:text-xs px-2 py-0.5 rounded-full bg-orange-500/20 text-orange-300 border border-orange-500/40 font-bold">{f16_tag}</span>
                </div>
                <h3 class="font-bold text-white text-sm sm:text-base">{f16_title}</h3>
                <p class="text-slate-300 text-xs leading-relaxed">{f16_desc}</p>
            </div>

            <div class="p-4 sm:p-5 rounded-lg sm:rounded-xl bg-gradient-to-br from-cyan-950/50 to-slate-900 border border-cyan-500/40 space-y-2 sm:space-y-2.5 shadow-lg shadow-cyan-500/5">
                <div class="flex items-center justify-between">
                    <span class="text-xl sm:text-2xl">🏷️</span>
                    <span class="text-[10px] sm:text-xs px-2 py-0.5 rounded-full bg-cyan-500/20 text-cyan-300 border border-cyan-500/40 font-bold">{f17_tag}</span>
                </div>
                <h3 class="font-bold text-white text-sm sm:text-base">{f17_title}</h3>
                <p class="text-slate-300 text-xs leading-relaxed">{f17_desc}</p>
            </div>
        </div>
    </section>

    <!-- THREE WAYS TO USE ALTANIX (DEPLOYMENT & WORKFLOWS) -->
    <section class="py-10 sm:py-16 px-4 sm:px-6 max-w-6xl mx-auto border-t border-slate-900">
        <div class="text-center mb-8 sm:mb-12 space-y-2">
            <div class="inline-flex items-center gap-1.5 px-3 py-1 rounded-full bg-cyan-950/80 border border-cyan-800 text-cyan-300 text-[11px] sm:text-xs font-semibold">
                {modes_tag}
            </div>
            <h2 class="text-2xl sm:text-3xl font-bold">{modes_title}</h2>
            <p class="text-slate-400 text-xs sm:text-sm max-w-2xl mx-auto">{modes_subtitle}</p>
        </div>

        <div class="grid md:grid-cols-3 gap-5 sm:gap-6">
            <!-- MODE 1: GITHUB APP -->
            <div class="p-6 rounded-2xl bg-gradient-to-br from-slate-900 via-slate-900 to-slate-950 border border-slate-800 hover:border-cyan-500/40 transition space-y-4 shadow-xl flex flex-col justify-between">
                <div class="space-y-3">
                    <div class="flex items-center justify-between">
                        <span class="text-3xl">🌐</span>
                        <span class="text-[10px] font-bold px-2 py-0.5 rounded-full bg-cyan-950 text-cyan-300 border border-cyan-800">{mode1_tag}</span>
                    </div>
                    <h3 class="text-lg font-bold text-white">{mode1_title}</h3>
                    <p class="text-xs text-slate-400 leading-relaxed">{mode1_desc}</p>
                </div>
                <div class="space-y-2">
                    <div class="p-2.5 rounded bg-slate-950 border border-slate-800 text-[11px] font-mono text-cyan-400 break-all">
                        {mode1_cmd}
                    </div>
                    <a href="https://github.com/apps/altanix-bot" target="_blank" class="w-full py-2 px-3 rounded-lg bg-cyan-500/10 hover:bg-cyan-500/20 text-cyan-300 border border-cyan-500/30 text-xs font-semibold text-center transition flex items-center justify-center gap-1.5">
                        <span>{mode1_btn}</span>
                        <svg class="w-3.5 h-3.5" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path stroke-linecap="round" stroke-linejoin="round" stroke-width="2" d="M14 5l7 7m0 0l-7 7m7-7H3"/></svg>
                    </a>
                </div>
            </div>

            <!-- MODE 2: GITHUB ACTION RUNNER -->
            <div class="p-6 rounded-2xl bg-gradient-to-br from-slate-900 via-slate-900 to-slate-950 border border-slate-800 hover:border-blue-500/40 transition space-y-4 shadow-xl flex flex-col justify-between">
                <div class="space-y-3">
                    <div class="flex items-center justify-between">
                        <span class="text-3xl">🤖</span>
                        <span class="text-[10px] font-bold px-2 py-0.5 rounded-full bg-blue-950 text-blue-300 border border-blue-800">{mode2_tag}</span>
                    </div>
                    <h3 class="text-lg font-bold text-white">{mode2_title}</h3>
                    <p class="text-xs text-slate-400 leading-relaxed">{mode2_desc}</p>
                </div>
                <pre class="p-2.5 rounded bg-slate-950 border border-slate-800 text-[11px] font-mono text-emerald-400 whitespace-pre-wrap">{mode2_cmd}</pre>
            </div>

            <!-- MODE 3: LOCAL CLI -->
            <div class="p-6 rounded-2xl bg-gradient-to-br from-slate-900 via-slate-900 to-slate-950 border border-slate-800 hover:border-teal-500/40 transition space-y-4 shadow-xl flex flex-col justify-between">
                <div class="space-y-3">
                    <div class="flex items-center justify-between">
                        <span class="text-3xl">💻</span>
                        <span class="text-[10px] font-bold px-2 py-0.5 rounded-full bg-teal-950 text-teal-300 border border-teal-800">{mode3_tag}</span>
                    </div>
                    <h3 class="text-lg font-bold text-white">{mode3_title}</h3>
                    <p class="text-xs text-slate-400 leading-relaxed">{mode3_desc}</p>
                </div>
                <div class="p-2.5 rounded bg-slate-950 border border-slate-800 text-[11px] font-mono text-amber-300 break-all">
                    $ {mode3_cmd}
                </div>
            </div>
        </div>
    </section>

    <!-- NEXT-GEN ECOSYSTEM (6 EXTENSIONS) -->
    <section id="ecosystem" class="py-10 sm:py-16 px-4 sm:px-6 max-w-7xl mx-auto border-t border-slate-900">
        <div class="text-center mb-8 sm:mb-12 space-y-2">
            <div class="inline-flex items-center gap-1.5 px-3 py-1 rounded-full bg-emerald-950/80 border border-emerald-700 text-emerald-300 text-[11px] sm:text-xs font-bold">
                {eco_tag}
            </div>
            <h2 class="text-2xl sm:text-3xl font-bold text-white">{eco_title}</h2>
            <p class="text-slate-400 text-xs sm:text-sm max-w-3xl mx-auto">{eco_subtitle}</p>
        </div>

        <div class="grid md:grid-cols-2 lg:grid-cols-3 gap-4 sm:gap-6">
            <div class="p-5 rounded-xl bg-gradient-to-br from-emerald-950/50 to-slate-900 border border-emerald-500/40 space-y-3 shadow-lg flex flex-col justify-between">
                <div class="space-y-2">
                    <div class="flex items-center justify-between">
                        <span class="text-2xl">⚡</span>
                        <span class="text-[10px] px-2 py-0.5 rounded-full bg-emerald-500/20 text-emerald-300 border border-emerald-500/40 font-bold">{eco1_tag}</span>
                    </div>
                    <h3 class="font-bold text-white text-base">{eco1_title}</h3>
                    <p class="text-slate-300 text-xs leading-relaxed">{eco1_desc}</p>
                </div>
                <a href="{try_url}" class="inline-flex items-center justify-center py-2 px-3 rounded-lg bg-emerald-500 text-slate-950 font-bold text-xs hover:brightness-110 transition">{eco1_btn}</a>
            </div>

            <div class="p-5 rounded-xl bg-gradient-to-br from-cyan-950/50 to-slate-900 border border-cyan-500/40 space-y-2.5 shadow-lg">
                <div class="flex items-center justify-between">
                    <span class="text-2xl">🏅</span>
                    <span class="text-[10px] px-2 py-0.5 rounded-full bg-cyan-500/20 text-cyan-300 border border-cyan-500/40 font-bold">{eco2_tag}</span>
                </div>
                <h3 class="font-bold text-white text-base">{eco2_title}</h3>
                <p class="text-slate-300 text-xs leading-relaxed">{eco2_desc}</p>
                <div class="pt-1">
                    <img src="/badge/RustSpaceLab/xtce-rs.svg" alt="Altanix Security Grade Badge" class="h-5" />
                </div>
            </div>

            <div class="p-5 rounded-xl bg-gradient-to-br from-rose-950/40 to-slate-900 border border-rose-500/40 space-y-2.5 shadow-lg">
                <div class="flex items-center justify-between">
                    <span class="text-2xl">🛡️</span>
                    <span class="text-[10px] px-2 py-0.5 rounded-full bg-rose-500/20 text-rose-300 border border-rose-500/40 font-bold">{eco3_tag}</span>
                </div>
                <h3 class="font-bold text-white text-base">{eco3_title}</h3>
                <p class="text-slate-300 text-xs leading-relaxed">{eco3_desc}</p>
            </div>

            <div class="p-5 rounded-xl bg-gradient-to-br from-purple-950/40 to-slate-900 border border-purple-500/40 space-y-2.5 shadow-lg">
                <div class="flex items-center justify-between">
                    <span class="text-2xl">🔌</span>
                    <span class="text-[10px] px-2 py-0.5 rounded-full bg-purple-500/20 text-purple-300 border border-purple-500/40 font-bold">{eco4_tag}</span>
                </div>
                <h3 class="font-bold text-white text-base">{eco4_title}</h3>
                <p class="text-slate-300 text-xs leading-relaxed">{eco4_desc}</p>
            </div>

            <div class="p-5 rounded-xl bg-gradient-to-br from-orange-950/40 to-slate-900 border border-orange-500/40 space-y-2.5 shadow-lg">
                <div class="flex items-center justify-between">
                    <span class="text-2xl">🦊</span>
                    <span class="text-[10px] px-2 py-0.5 rounded-full bg-orange-500/20 text-orange-300 border border-orange-500/40 font-bold">{eco5_tag}</span>
                </div>
                <h3 class="font-bold text-white text-base">{eco5_title}</h3>
                <p class="text-slate-300 text-xs leading-relaxed">{eco5_desc}</p>
            </div>

            <div class="p-5 rounded-xl bg-gradient-to-br from-sky-950/40 to-slate-900 border border-sky-500/40 space-y-2.5 shadow-lg">
                <div class="flex items-center justify-between">
                    <span class="text-2xl">🇪🇺</span>
                    <span class="text-[10px] px-2 py-0.5 rounded-full bg-sky-500/20 text-sky-300 border border-sky-500/40 font-bold">{eco6_tag}</span>
                </div>
                <h3 class="font-bold text-white text-base">{eco6_title}</h3>
                <p class="text-slate-300 text-xs leading-relaxed">{eco6_desc}</p>
            </div>
        </div>
    </section>

    <!-- PRICING TIERS -->
    <section id="pricing" class="py-10 sm:py-20 px-4 sm:px-6 max-w-7xl mx-auto">
        <div class="text-center max-w-3xl mx-auto mb-8 sm:mb-14 space-y-2 sm:space-y-3">
            <h2 class="text-2xl sm:text-3xl lg:text-4xl font-bold tracking-tight">{pricing_title}</h2>
            <p class="text-slate-400 text-xs sm:text-base">{pricing_subtitle}</p>
        </div>

        <!-- FOUNDING CUSTOMERS PROGRAM BANNER -->
        <div class="mb-8 sm:mb-12 p-5 sm:p-6 rounded-2xl bg-gradient-to-r from-cyan-950/80 via-slate-900 to-indigo-950/80 border border-cyan-500/40 text-center space-y-2.5 max-w-4xl mx-auto shadow-2xl">
            <span class="inline-flex items-center gap-1.5 px-3 py-1 rounded-full bg-cyan-500/20 text-cyan-300 text-[11px] sm:text-xs font-bold uppercase tracking-wider">{founding_banner_title}</span>
            <p class="text-xs sm:text-sm text-slate-300 max-w-2xl mx-auto leading-relaxed">{founding_banner_desc}</p>
            <div class="pt-1.5 flex flex-wrap items-center justify-center gap-3">
                <a href="{audit_url}" class="inline-flex items-center gap-2 px-5 py-2.5 rounded-lg bg-cyan-500 text-slate-950 font-bold text-xs hover:brightness-110 transition shadow-lg shadow-cyan-500/20">{founding_apply_btn}</a>
                <a href="{register_url}?plan=team" class="inline-flex items-center gap-1.5 px-4 py-2.5 rounded-lg border border-slate-700 hover:border-slate-500 text-slate-300 text-xs font-semibold transition">{founding_trial_btn}</a>
            </div>
        </div>

        <div class="grid md:grid-cols-3 gap-5 sm:gap-6 items-stretch">
            <!-- TIER 1 -->
            <div class="p-5 sm:p-7 rounded-xl sm:rounded-2xl gradient-border flex flex-col justify-between">
                <div class="space-y-3 sm:space-y-4">
                    <span class="text-[11px] sm:text-xs uppercase font-bold text-slate-400 tracking-wider">{tier1_badge}</span>
                    <h3 class="text-xl sm:text-2xl font-bold text-white">{tier1_name}</h3>
                    <div class="text-3xl sm:text-4xl font-extrabold text-white">{tier1_price} <span class="text-xs text-slate-400 font-normal">{tier1_unit}</span></div>
                    <p class="text-xs text-slate-400">{tier1_desc}</p>

                    <ul class="space-y-2 text-xs text-slate-300 pt-3 sm:pt-4 border-t border-slate-800">
                        <li class="flex items-center gap-2">{tier1_f1}</li>
                        <li class="flex items-center gap-2">{tier1_f2}</li>
                        <li class="flex items-center gap-2">{tier1_f3}</li>
                        <li class="flex items-center gap-2">{tier1_f4}</li>
                        <li class="flex items-center gap-2">{tier1_f5}</li>
                        <li class="flex items-center gap-2">{tier1_f6}</li>
                    </ul>
                </div>

                <a href="{register_url}?plan=starter" class="mt-5 sm:mt-8 block text-center py-2.5 rounded-lg border border-slate-700 hover:border-slate-600 text-xs sm:text-sm font-semibold transition">
                    {tier1_cta}
                </a>
            </div>

            <!-- TIER 2 (RECOMMENDED) -->
            <div class="p-5 sm:p-7 rounded-xl sm:rounded-2xl border-2 border-cyan-500 bg-slate-900/80 shadow-2xl shadow-cyan-500/10 flex flex-col justify-between relative">
                <div class="absolute -top-3 left-1/2 -translate-x-1/2 bg-gradient-to-r from-cyan-500 to-teal-400 text-slate-950 font-bold text-[10px] sm:text-xs uppercase px-2.5 py-0.5 sm:px-3 sm:py-1 rounded-full shadow">
                    {tier2_badge}
                </div>

                <div class="space-y-3 sm:space-y-4">
                    <span class="text-[11px] sm:text-xs uppercase font-bold text-cyan-400 tracking-wider">Team SaaS</span>
                    <h3 class="text-xl sm:text-2xl font-bold text-white">{tier2_name}</h3>
                    <div class="text-3xl sm:text-4xl font-extrabold text-white">{tier2_price} <span class="text-xs text-slate-400 font-normal">{tier2_unit}</span></div>
                    <p class="text-xs text-slate-400">{tier2_desc}</p>

                    <ul class="space-y-2 text-xs text-slate-200 pt-3 sm:pt-4 border-t border-slate-800">
                        <li class="flex items-center gap-2">{tier2_f1}</li>
                        <li class="flex items-center gap-2">{tier2_f2}</li>
                        <li class="flex items-center gap-2">{tier2_f3}</li>
                        <li class="flex items-center gap-2">{tier2_f4}</li>
                        <li class="flex items-center gap-2">{tier2_f5}</li>
                        <li class="flex items-center gap-2">{tier2_f6}</li>
                        <li class="flex items-center gap-2">{tier2_f7}</li>
                    </ul>
                </div>

                <a href="{register_url}?plan=team" class="mt-5 sm:mt-8 block text-center py-2.5 sm:py-3 rounded-lg bg-gradient-to-r from-cyan-500 to-teal-400 text-slate-950 font-bold text-xs sm:text-sm hover:brightness-110 shadow-lg shadow-cyan-500/25 transition">
                    {tier2_cta}
                </a>
            </div>

            <!-- TIER 3 -->
            <div class="p-5 sm:p-7 rounded-xl sm:rounded-2xl gradient-border flex flex-col justify-between">
                <div class="space-y-3 sm:space-y-4">
                    <span class="text-[11px] sm:text-xs uppercase font-bold text-purple-400 tracking-wider">{tier3_badge}</span>
                    <h3 class="text-xl sm:text-2xl font-bold text-white">{tier3_name}</h3>
                    <div class="text-3xl sm:text-4xl font-extrabold text-white">{tier3_price} <span class="text-xs text-slate-400 font-normal">{tier3_unit}</span></div>
                    <p class="text-xs text-slate-400">{tier3_desc}</p>

                    <ul class="space-y-2 text-xs text-slate-300 pt-3 sm:pt-4 border-t border-slate-800">
                        <li class="flex items-center gap-2">{tier3_f1}</li>
                        <li class="flex items-center gap-2">{tier3_f2}</li>
                        <li class="flex items-center gap-2">{tier3_f3}</li>
                        <li class="flex items-center gap-2">{tier3_f4}</li>
                        <li class="flex items-center gap-2">{tier3_f5}</li>
                    </ul>
                </div>

                <a href="{register_url}?plan=enterprise" class="mt-5 sm:mt-8 block text-center py-2.5 rounded-lg border border-purple-500/40 hover:border-purple-500 text-purple-300 text-xs sm:text-sm font-semibold transition">
                    {tier3_cta}
                </a>
            </div>
        </div>

        <!-- FAIR USE & ANTI-ABUSE ASSURANCE -->
        <div class="mt-8 sm:mt-12 p-4 sm:p-5 max-w-3xl mx-auto rounded-xl bg-slate-900/90 border border-slate-800 text-center text-[11px] sm:text-xs text-slate-400 space-y-1.5 sm:space-y-2 shadow-lg">
            <div class="font-bold text-slate-200 flex items-center justify-center gap-2 text-xs sm:text-sm">
                {fair_use_title}
            </div>
            <p class="leading-relaxed">
                {fair_use_desc}
            </p>
            <p class="text-[10px] sm:text-[11px] text-slate-500">
                {fair_use_sub}
            </p>
        </div>
    </section>

    <!-- FAQ -->
    <section id="faq" class="py-10 sm:py-16 px-4 sm:px-6 max-w-4xl mx-auto border-t border-slate-900">
        <h2 class="text-2xl sm:text-3xl font-bold text-center mb-6 sm:mb-10">{faq_title}</h2>

        <div class="space-y-3 sm:space-y-4 text-xs sm:text-sm">
            <div class="p-4 sm:p-5 rounded-lg sm:rounded-xl bg-slate-900/60 border border-slate-800 space-y-1.5 sm:space-y-2">
                <h3 class="font-bold text-white text-sm sm:text-base">{faq1_q}</h3>
                <p class="text-slate-400 leading-relaxed">{faq1_a}</p>
            </div>

            <div class="p-4 sm:p-5 rounded-lg sm:rounded-xl bg-slate-900/60 border border-slate-800 space-y-1.5 sm:space-y-2">
                <h3 class="font-bold text-white text-sm sm:text-base">{faq2_q}</h3>
                <p class="text-slate-400 leading-relaxed">{faq2_a}</p>
            </div>

            <div class="p-4 sm:p-5 rounded-lg sm:rounded-xl bg-slate-900/60 border border-slate-800 space-y-1.5 sm:space-y-2">
                <h3 class="font-bold text-white text-sm sm:text-base">{faq3_q}</h3>
                <p class="text-slate-400 leading-relaxed">{faq3_a}</p>
            </div>
        </div>
    </section>

    <!-- FOOTER -->
    <footer class="py-8 sm:py-10 px-4 sm:px-6 border-t border-slate-900 text-center text-xs text-slate-500 space-y-3 sm:space-y-4">
        <div class="flex flex-wrap items-center justify-center gap-4 sm:gap-6 text-slate-400">
            <a href="{try_url}" class="hover:text-white transition">{footer_try}</a>
            <a href="/gitlab-ci.yml" class="hover:text-white transition">GitLab CI</a>
            <a href="/blog" class="hover:text-white transition">Blog</a>
            <a href="/setup" class="hover:text-white transition">{footer_setup}</a>
            <a href="/health?lang={lang_code}" class="hover:text-white transition">{footer_health}</a>
            <a href="https://github.com" class="hover:text-white transition">{footer_market}</a>
        </div>
        <div class="pt-1 flex flex-wrap items-center justify-center gap-3">
            {lang_switcher}
        </div>
        <p class="text-[11px] sm:text-xs">{footer_copy}</p>
    </footer>

</body>
</html>
"##,
        lang_code = lang_code,
        register_url = register_url,
        login_url = login_url,
        audit_url = audit_url,
        try_url = try_url,
        page_title = c.page_title,
        meta_desc = c.meta_desc,
        nav_features = c.nav_features,
        nav_arch = c.nav_arch,
        nav_standards = c.nav_standards,
        nav_pricing = c.nav_pricing,
        nav_try = c.nav_try,
        nav_audit = c.nav_audit,
        nav_faq = c.nav_faq,
        nav_login = c.nav_login,
        nav_register = c.nav_register,
        lang_switcher = lang_switcher,
        hero_pill = c.hero_pill,
        hero_title_line1 = c.hero_title_line1,
        hero_title_gradient = c.hero_title_gradient,
        hero_desc = c.hero_desc,
        cta_trial = c.cta_trial,
        cta_try = c.cta_try,
        cta_audit = c.cta_audit,
        cta_github_install = c.cta_github_install,
        cta_how_it_works = c.cta_how_it_works,
        stat_time = c.stat_time,
        stat_owasp = c.stat_owasp,
        stat_byok = c.stat_byok,
        stat_noise = c.stat_noise,
        demo_pr_title = c.demo_pr_title,
        demo_gate_status = c.demo_gate_status,
        demo_diff_header = c.demo_diff_header,
        demo_diff_comment = c.demo_diff_comment,
        demo_vuln_badge = c.demo_vuln_badge,
        demo_vuln_title = c.demo_vuln_title,
        demo_vuln_desc = c.demo_vuln_desc,
        demo_patch_label = c.demo_patch_label,
        stats_atomic_val = c.stats_atomic_val,
        stats_atomic_lbl = c.stats_atomic_lbl,
        stats_vuln_val = c.stats_vuln_val,
        stats_vuln_lbl = c.stats_vuln_lbl,
        stats_conf_val = c.stats_conf_val,
        stats_conf_lbl = c.stats_conf_lbl,
        stats_debounce_val = c.stats_debounce_val,
        stats_debounce_lbl = c.stats_debounce_lbl,
        pillars_title = c.pillars_title,
        pillars_subtitle = c.pillars_subtitle,
        p1_title = c.p1_title,
        p1_desc = c.p1_desc,
        p2_title = c.p2_title,
        p2_desc = c.p2_desc,
        p3_title = c.p3_title,
        p3_desc = c.p3_desc,
        feat_pill = c.feat_pill,
        feat_title = c.feat_title,
        feat_subtitle = c.feat_subtitle,
        f1_tag = c.f1_tag,
        f1_title = c.f1_title,
        f1_desc = c.f1_desc,
        f2_tag = c.f2_tag,
        f2_title = c.f2_title,
        f2_desc = c.f2_desc,
        f3_tag = c.f3_tag,
        f3_title = c.f3_title,
        f3_desc = c.f3_desc,
        f4_tag = c.f4_tag,
        f4_title = c.f4_title,
        f4_desc = c.f4_desc,
        f5_tag = c.f5_tag,
        f5_title = c.f5_title,
        f5_desc = c.f5_desc,
        f6_tag = c.f6_tag,
        f6_title = c.f6_title,
        f6_desc = c.f6_desc,
        f7_tag = c.f7_tag,
        f7_title = c.f7_title,
        f7_desc = c.f7_desc,
        f8_tag = c.f8_tag,
        f8_title = c.f8_title,
        f8_desc = c.f8_desc,
        f9_tag = c.f9_tag,
        f9_title = c.f9_title,
        f9_desc = c.f9_desc,
        f10_tag = c.f10_tag,
        f10_title = c.f10_title,
        f10_desc = c.f10_desc,
        f11_tag = c.f11_tag,
        f11_title = c.f11_title,
        f11_desc = c.f11_desc,
        f12_tag = c.f12_tag,
        f12_title = c.f12_title,
        f12_desc = c.f12_desc,
        f13_tag = c.f13_tag,
        f13_title = c.f13_title,
        f13_desc = c.f13_desc,
        f14_tag = c.f14_tag,
        f14_title = c.f14_title,
        f14_desc = c.f14_desc,
        f15_tag = c.f15_tag,
        f15_title = c.f15_title,
        f15_desc = c.f15_desc,
        f16_tag = c.f16_tag,
        f16_title = c.f16_title,
        f16_desc = c.f16_desc,
        f17_tag = c.f17_tag,
        f17_title = c.f17_title,
        f17_desc = c.f17_desc,
        modes_tag = c.modes_tag,
        modes_title = c.modes_title,
        modes_subtitle = c.modes_subtitle,
        mode1_tag = c.mode1_tag,
        mode1_title = c.mode1_title,
        mode1_desc = c.mode1_desc,
        mode1_cmd = c.mode1_cmd,
        mode1_btn = c.mode1_btn,
        mode2_tag = c.mode2_tag,
        mode2_title = c.mode2_title,
        mode2_desc = c.mode2_desc,
        mode2_cmd = c.mode2_cmd,
        mode3_tag = c.mode3_tag,
        mode3_title = c.mode3_title,
        mode3_desc = c.mode3_desc,
        mode3_cmd = c.mode3_cmd,
        demo_memory_badge = c.demo_memory_badge,
        demo_memory_cmd = c.demo_memory_cmd,
        demo_memory_reply = c.demo_memory_reply,
        pricing_title = c.pricing_title,
        pricing_subtitle = c.pricing_subtitle,
        founding_banner_title = c.founding_banner_title,
        founding_banner_desc = c.founding_banner_desc,
        founding_apply_btn = c.founding_apply_btn,
        founding_trial_btn = c.founding_trial_btn,
        tier1_badge = c.tier1_badge,
        tier1_name = c.tier1_name,
        tier1_price = c.tier1_price,
        tier1_unit = c.tier1_unit,
        tier1_desc = c.tier1_desc,
        tier1_f1 = c.tier1_f1,
        tier1_f2 = c.tier1_f2,
        tier1_f3 = c.tier1_f3,
        tier1_f4 = c.tier1_f4,
        tier1_f5 = c.tier1_f5,
        tier1_f6 = c.tier1_f6,
        tier1_cta = c.tier1_cta,
        tier2_badge = c.tier2_badge,
        tier2_name = c.tier2_name,
        tier2_price = c.tier2_price,
        tier2_unit = c.tier2_unit,
        tier2_desc = c.tier2_desc,
        tier2_f1 = c.tier2_f1,
        tier2_f2 = c.tier2_f2,
        tier2_f3 = c.tier2_f3,
        tier2_f4 = c.tier2_f4,
        tier2_f5 = c.tier2_f5,
        tier2_f6 = c.tier2_f6,
        tier2_f7 = c.tier2_f7,
        tier2_cta = c.tier2_cta,
        tier3_badge = c.tier3_badge,
        tier3_name = c.tier3_name,
        tier3_price = c.tier3_price,
        tier3_unit = c.tier3_unit,
        tier3_desc = c.tier3_desc,
        tier3_f1 = c.tier3_f1,
        tier3_f2 = c.tier3_f2,
        tier3_f3 = c.tier3_f3,
        tier3_f4 = c.tier3_f4,
        tier3_f5 = c.tier3_f5,
        tier3_cta = c.tier3_cta,
        fair_use_title = c.fair_use_title,
        fair_use_desc = c.fair_use_desc,
        fair_use_sub = c.fair_use_sub,
        faq_title = c.faq_title,
        faq1_q = c.faq1_q,
        faq1_a = c.faq1_a,
        faq2_q = c.faq2_q,
        faq2_a = c.faq2_a,
        faq3_q = c.faq3_q,
        faq3_a = c.faq3_a,
        footer_setup = c.footer_setup,
        footer_try = c.footer_try,
        footer_health = c.footer_health,
        footer_market = c.footer_market,
        footer_copy = c.footer_copy,
        eco_tag = c.eco_tag,
        eco_title = c.eco_title,
        eco_subtitle = c.eco_subtitle,
        eco1_tag = c.eco1_tag,
        eco1_title = c.eco1_title,
        eco1_desc = c.eco1_desc,
        eco1_btn = c.eco1_btn,
        eco2_tag = c.eco2_tag,
        eco2_title = c.eco2_title,
        eco2_desc = c.eco2_desc,
        eco3_tag = c.eco3_tag,
        eco3_title = c.eco3_title,
        eco3_desc = c.eco3_desc,
        eco4_tag = c.eco4_tag,
        eco4_title = c.eco4_title,
        eco4_desc = c.eco4_desc,
        eco5_tag = c.eco5_tag,
        eco5_title = c.eco5_title,
        eco5_desc = c.eco5_desc,
        eco6_tag = c.eco6_tag,
        eco6_title = c.eco6_title,
        eco6_desc = c.eco6_desc
    )
}

pub async fn render_audit_page(
    State(state): State<crate::server::AppState>,
    headers: HeaderMap,
    Query(query): Query<LandingQuery>,
) -> Html<String> {
    let accept = headers
        .get(header::ACCEPT_LANGUAGE)
        .and_then(|h| h.to_str().ok());
    let lang = Lang::detect(query.lang.as_deref(), accept);
    let ip = extract_client_ip(&headers);
    let _ = state
        .visit_tracker
        .record_visit("/audit", ip.as_deref())
        .await;
    Html(generate_audit_html(lang, false))
}

pub async fn render_audit_page_en(
    State(state): State<crate::server::AppState>,
    headers: HeaderMap,
) -> Html<String> {
    let ip = extract_client_ip(&headers);
    let _ = state
        .visit_tracker
        .record_visit("/audit/en", ip.as_deref())
        .await;
    Html(generate_audit_html(Lang::En, false))
}

pub async fn render_audit_page_pl(
    State(state): State<crate::server::AppState>,
    headers: HeaderMap,
) -> Html<String> {
    let ip = extract_client_ip(&headers);
    let _ = state
        .visit_tracker
        .record_visit("/audit/pl", ip.as_deref())
        .await;
    Html(generate_audit_html(Lang::Pl, false))
}

pub async fn render_audit_page_de(
    State(state): State<crate::server::AppState>,
    headers: HeaderMap,
) -> Html<String> {
    let ip = extract_client_ip(&headers);
    let _ = state
        .visit_tracker
        .record_visit("/audit/de", ip.as_deref())
        .await;
    Html(generate_audit_html(Lang::De, false))
}

pub struct AuditI18nContent {
    pub lang_code: &'static str,
    pub title: &'static str,
    pub sub: &'static str,
    pub badge: &'static str,
    pub back_home: &'static str,
    pub home_url: &'static str,
    pub demo_report_btn: &'static str,
    pub form_h: &'static str,
    pub form_desc: &'static str,
    pub repo_l: &'static str,
    pub email_l: &'static str,
    pub email_placeholder: &'static str,
    pub org_l: &'static str,
    pub org_placeholder: &'static str,
    pub tech_l: &'static str,
    pub tech_placeholder: &'static str,
    pub note_l: &'static str,
    pub note_placeholder: &'static str,
    pub privacy_notice: &'static str,
    pub btn: &'static str,
    pub success_msg: &'static str,
    pub report_open_btn_text: &'static str,
    pub report_demo_btn_text: &'static str,
    pub what_get_title: &'static str,
    pub item1_title: &'static str,
    pub item1_desc: &'static str,
    pub item2_title: &'static str,
    pub item2_desc: &'static str,
    pub item3_title: &'static str,
    pub item3_desc: &'static str,
    pub item4_title: &'static str,
    pub item4_desc: &'static str,
    pub item5_title: &'static str,
    pub item5_desc: &'static str,
    pub alt_h: &'static str,
    pub alt_desc: &'static str,
    pub alt_btn: &'static str,
    pub cal_h: &'static str,
    pub cal_desc: &'static str,
    pub cal_btn: &'static str,
    pub footer_copy: &'static str,
}

pub fn get_audit_content(lang: Lang) -> AuditI18nContent {
    match lang {
        Lang::Pl => AuditI18nContent {
            lang_code: "pl",
            title: "Darmowy Audyt Architektury i Bezpieczeństwa Całego Repozytorium",
            sub: "Pełny 4-etapowy audyt repozytorium (Full-Repository Audit: Graph-First + Hotspot Slicing) oraz First-PR Whole-Repo Graph Bootstrap. Wykryj deadlocki współbieżności, blokujące migracje SQL i dryf architektoniczny oraz zapisz bazowy graf SemanticCodeGraph dla wszystkich przyszłych PR-ów.",
            badge: "🛡️ FULL-REPOSITORY AUDIT & FIRST-PR WHOLE-REPO GRAPH BOOTSTRAP",
            back_home: "← Powrót na stronę główną",
            home_url: "/pl",
            demo_report_btn: "Zobacz Przykładowy Raport Audytu Całego Repozytorium (/audit/report/demo) ↗",
            form_h: "Zgłoś Repozytorium do Bezpłatnego Audytu Całego Projektu",
            form_desc: "Wypełnij formularz poniżej. Raport przekażemy w ciągu 24h na podany adres e-mail.",
            repo_l: "Adres repozytorium na GitHubie (np. github.com/twoja-firma/backend)",
            email_l: "Twój firmowy adres e-mail (do przesłania raportu)",
            email_placeholder: "techlead@twoja-firma.pl",
            org_l: "Nazwa firmy / zespołu",
            org_placeholder: "Firma sp. z o.o.",
            tech_l: "Główny język / stos technologiczny (np. Rust, Go, Python, TypeScript, SQL)",
            tech_placeholder: "np. Rust (Tokio/Actix), Python (FastAPI/Django), Go, Postgres, TypeScript",
            note_l: "Dodatkowe informacje (np. gałąź, wybrany PR, architektura)",
            note_placeholder: "Opcjonalnie: wskaż branch, wyzwanie wydajnościowe lub konkretny Pull Request...",
            privacy_notice: "🔒 Gwarancja Zero Data Retention: Twój kod źródłowy jest analizowany w odizolowanym środowisku, a wygenerowany bazowy graf SemanticCodeGraph służy wyłącznie do inkrementalnej analizy wpływu zmian (Blast Radius) w Twoich przyszłych PR-ach.",
            btn: "🚀 Uruchom Bezpłatny Audyt Całego Repozytorium",
            success_msg: "✅ Dziękujemy! Twoje repozytorium zostało przeanalizowane przez 4-etapowy silnik Full-Repository Audit, a bazowy graf projektu został zapisany.",
            report_open_btn_text: "📊 Otwórz Wygenerowany Raport Audytu Całego Repozytorium",
            report_demo_btn_text: "📊 Zobacz Raport Audytu Całego Repozytorium →",
            what_get_title: "Co zawiera raport z audytu?",
            item1_title: "Concurrency Radar",
            item1_desc: "Wykrywanie deadlocków w Tokio/async (MutexGuard trzymany w poprzek .await) oraz ryzyka OOM w nieograniczonych kanałach.",
            item2_title: "SQL Migration Guard",
            item2_desc: "Weryfikacja blokad tabel na produkcji (ALTER TABLE NOT NULL bez DEFAULT).",
            item3_title: "Live Reachable CVE Intel",
            item3_desc: "Eliminacja 85% fałszywych alarmów ze skanera zależności przez graf wywołań w kodzie (OSV.dev).",
            item4_title: "Architectural Drift Guard",
            item4_desc: "Weryfikacja inwariantów architektury (Clean Architecture / Hexagonal).",
            item5_title: "One-Click GitHub Patches",
            item5_desc: "Gotowe, zweryfikowane składniowo poprawki do natychmiastowego zatwierdzenia.",
            alt_h: "Wolisz natychmiastową analizę w GitHubie?",
            alt_desc: "Zainstaluj bota na wybranym repozytorium — pierwszy otwarty PR otrzyma automatyczną analizę w 400 milisekund.",
            alt_btn: "Zainstaluj Altanix w GitHub (1 Kliknięcie) ↗",
            cal_h: "Chcesz omówić architekturę z twórcą Altanix?",
            cal_desc: "Możesz bezpośrednio umówić 20-minutowe omówienie audytu z twórcą Altanix lub napisać bezpośrednio na <a href=\"mailto:maciej@altanix.dev\" class=\"text-cyan-400 hover:underline\">maciej@altanix.dev</a>.",
            cal_btn: "Umów 20-minutowe omówienie audytu na Cal.com ↗",
            footer_copy: "© 2026 Altanix Inc. Wszystkie prawa zastrzeżone. Inspirowane architekturą natury.",
        },
        Lang::En => AuditI18nContent {
            lang_code: "en",
            title: "Free Full-Repository Security & Architecture Audit",
            sub: "4-Stage Full-Repository Audit (Graph-First + Hotspot Slicing) & First-PR Whole-Repo Graph Bootstrap. Catch concurrency deadlocks, blocking SQL migrations, and architectural drift while caching your repository's SemanticCodeGraph baseline for all future PR reviews.",
            badge: "🛡️ FULL-REPOSITORY AUDIT & FIRST-PR WHOLE-REPO GRAPH BOOTSTRAP",
            back_home: "← Back to Homepage",
            home_url: "/en",
            demo_report_btn: "View Sample Full-Repository Audit Report (/audit/report/demo) ↗",
            form_h: "Request Your Free Full-Repository Audit",
            form_desc: "Fill out the form below. We will deliver the full report to your email within 24 hours.",
            repo_l: "GitHub Repository URL (e.g., github.com/your-org/backend)",
            email_l: "Your work email (for audit report delivery)",
            email_placeholder: "techlead@your-company.com",
            org_l: "Company / Organization name",
            org_placeholder: "Company Inc.",
            tech_l: "Primary technology stack (e.g., Rust, Go, Python, TypeScript, SQL)",
            tech_placeholder: "e.g. Rust (Tokio/Actix), Python (FastAPI/Django), Go, Postgres, TypeScript",
            note_l: "Additional notes (e.g., specific branch, performance challenge, PR)",
            note_placeholder: "Optional: specify branch, performance challenge, or target Pull Request...",
            privacy_notice: "🔒 Zero Data Retention Guarantee: Source code is analyzed in an isolated sandbox, caching only the structural SemanticCodeGraph baseline to power instant cross-repo Blast Radius analysis on your subsequent Pull Requests.",
            btn: "🚀 Run Free Full-Repository Audit",
            success_msg: "✅ Thank you! Your repository has been analyzed by our 4-Stage Full-Repository Audit Engine and its baseline graph is now ready.",
            report_open_btn_text: "📊 Open Generated Full-Repository Audit Report",
            report_demo_btn_text: "📊 View Full-Repository Audit Report →",
            what_get_title: "What's included in the audit report?",
            item1_title: "Concurrency Radar",
            item1_desc: "Tokio/async deadlock detection (MutexGuard held across .await) and OOM risks from unbounded channels.",
            item2_title: "SQL Migration Guard",
            item2_desc: "Production table lock prevention (ALTER TABLE NOT NULL without DEFAULT).",
            item3_title: "Live Reachable CVE Intel",
            item3_desc: "Eliminating 85% of dependency alert fatigue via static call-graph reachability (OSV.dev).",
            item4_title: "Architectural Drift Guard",
            item4_desc: "Enforcing architectural boundaries and invariants (Clean Architecture / Hexagonal).",
            item5_title: "One-Click GitHub Patches",
            item5_desc: "Syntactically verified code suggestions ready for instant one-click merge.",
            alt_h: "Prefer instant PR analysis inside GitHub?",
            alt_desc: "Install the GitHub App on your repository — your next PR receives automated verification in 400 milliseconds.",
            alt_btn: "Install Altanix GitHub App (1-Click) ↗",
            cal_h: "Want to discuss architecture with the founder?",
            cal_desc: "Schedule a 20-minute 1:1 audit walkthrough with the founder of Altanix or email <a href=\"mailto:maciej@altanix.dev\" class=\"text-cyan-400 hover:underline\">maciej@altanix.dev</a>.",
            cal_btn: "Schedule a 20-min Audit Review on Cal.com ↗",
            footer_copy: "© 2026 Altanix Inc. All rights reserved. Inspired by natural architecture.",
        },
        Lang::De => AuditI18nContent {
            lang_code: "de",
            title: "Kostenloses Full-Repository Architektur- und Sicherheitsaudit",
            sub: "Vollständiges 4-stufiges Repository-Audit (Graph-First + Hotspot Slicing) & First-PR Whole-Repo Graph Bootstrap. Erkennen Sie Concurrency-Deadlocks, gefährliche SQL-Migrationen und Architektur-Drifts und speichern Sie den SemanticCodeGraph als Baseline für alle künftigen PRs.",
            badge: "🛡️ FULL-REPOSITORY AUDIT & FIRST-PR WHOLE-REPO GRAPH BOOTSTRAP",
            back_home: "← Zurück zur Startseite",
            home_url: "/de",
            demo_report_btn: "Beispiel-Auditbericht für das gesamte Repository ansehen (/audit/report/demo) ↗",
            form_h: "Repository für kostenloses Gesamtaudit anmelden",
            form_desc: "Füllen Sie das Formular aus. Wir senden den vollständigen Bericht innerhalb von 24h an Ihre E-Mail-Adresse.",
            repo_l: "GitHub-Repository-URL (z.B. github.com/ihre-firma/backend)",
            email_l: "Ihre geschäftliche E-Mail-Adresse (für den Auditbericht)",
            email_placeholder: "techlead@ihre-firma.de",
            org_l: "Unternehmens- / Teamname",
            org_placeholder: "Unternehmen GmbH",
            tech_l: "Technologie-Stack (z.B. Rust, Go, Python, TypeScript, SQL)",
            tech_placeholder: "z.B. Rust (Tokio/Actix), Python (FastAPI/Django), Go, Postgres, TypeScript",
            note_l: "Zusätzliche Hinweise (z.B. Branch oder spezifischer PR)",
            note_placeholder: "Optional: Branch, Performance-Herausforderung oder spezifischen Pull Request angeben...",
            privacy_notice: "🔒 Zero-Data-Retention-Garantie: Ihr Code wird isoliert analysiert und der SemanticCodeGraph als Baseline für inkrementelle Blast-Radius-Prüfungen zukünftiger PRs genutzt.",
            btn: "🚀 Kostenloses Full-Repository Audit starten",
            success_msg: "✅ Vielen Dank! Ihr Repository wurde durch die 4-stufige Full-Repository Audit Engine analysiert.",
            report_open_btn_text: "📊 Generierten Auditbericht öffnen",
            report_demo_btn_text: "📊 Vollständigen Auditbericht ansehen →",
            what_get_title: "Was beinhaltet der Auditbericht?",
            item1_title: "Concurrency Radar",
            item1_desc: "Erkennung von Deadlocks in Tokio/Async (MutexGuard über .await gehalten) und OOM-Risiken in unbegrenzten Channels.",
            item2_title: "SQL Migration Guard",
            item2_desc: "Erkennung von produktiven Tabellensperren (ALTER TABLE NOT NULL ohne DEFAULT).",
            item3_title: "Live Reachable CVE Intel",
            item3_desc: "85% weniger Fehlalarme durch statische Erreichbarkeitsanalyse im Code-Graph (OSV.dev).",
            item4_title: "Architectural Drift Guard",
            item4_desc: "Durchsetzung architektonischer Invarianten (Clean Architecture / Hexagonal).",
            item5_title: "One-Click GitHub Patches",
            item5_desc: "Syntaktisch verifizierte Sofort-Fixes für den direkten Merge.",
            alt_h: "Bevorzugen Sie eine sofortige Prüfung in GitHub?",
            alt_desc: "Installieren Sie den Bot auf Ihrem Repository — der erste geöffnete PR erhält in 400 ms eine automatisierte Analyse.",
            alt_btn: "Altanix in GitHub installieren (1 Klick) ↗",
            cal_h: "Möchten Sie die Architektur direkt mit dem Gründer besprechen?",
            cal_desc: "Buchen Sie einen 20-minütigen Video-Call zur Audit-Besprechung direkt mit dem Gründer oder schreiben Sie an <a href=\"mailto:maciej@altanix.dev\" class=\"text-cyan-400 hover:underline\">maciej@altanix.dev</a>.",
            cal_btn: "20-minütigen Video-Call auf Cal.com buchen ↗",
            footer_copy: "© 2026 Altanix Inc. Alle Rechte vorbehalten. Inspiriert von natürlicher Architektur.",
        },
    }
}

pub fn generate_audit_html(lang: Lang, submitted: bool) -> String {
    generate_audit_html_with_report(lang, submitted, None)
}

pub fn generate_audit_html_with_report(
    lang: Lang,
    submitted: bool,
    report_id: Option<&str>,
) -> String {
    let c = get_audit_content(lang);
    let lang_code = c.lang_code;

    let en_active = if lang == Lang::En {
        "bg-cyan-500 text-slate-950 font-bold shadow shadow-cyan-500/25"
    } else {
        "text-slate-400 hover:text-white"
    };
    let pl_active = if lang == Lang::Pl {
        "bg-cyan-500 text-slate-950 font-bold shadow shadow-cyan-500/25"
    } else {
        "text-slate-400 hover:text-white"
    };
    let de_active = if lang == Lang::De {
        "bg-cyan-500 text-slate-950 font-bold shadow shadow-cyan-500/25"
    } else {
        "text-slate-400 hover:text-white"
    };

    let lang_switcher = format!(
        r#"<div class="inline-flex items-center bg-slate-900/90 border border-slate-800 rounded-lg p-0.5 text-[11px] font-semibold">
            <a href="/audit?lang=en" onclick="localStorage.setItem('altanix_lang','en')" class="px-2 py-0.5 rounded transition {}">🇬🇧 EN</a>
            <a href="/audit?lang=pl" onclick="localStorage.setItem('altanix_lang','pl')" class="px-2 py-0.5 rounded transition {}">🇵🇱 PL</a>
            <a href="/audit?lang=de" onclick="localStorage.setItem('altanix_lang','de')" class="px-2 py-0.5 rounded transition {}">🇩🇪 DE</a>
        </div>"#,
        en_active, pl_active, de_active
    );

    let alert_box = if submitted {
        let report_link_btn = if let Some(rid) = report_id {
            format!(
                r#"<div class="mt-3">
                    <a href="/audit/report/{}" class="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-emerald-400 text-slate-950 font-extrabold text-xs hover:brightness-110 transition shadow-lg">
                        {} (/audit/report/{}) →
                    </a>
                </div>"#,
                rid, c.report_open_btn_text, rid
            )
        } else {
            format!(
                r#"<div class="mt-3">
                    <a href="/audit/report/demo" class="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-emerald-400 text-slate-950 font-extrabold text-xs hover:brightness-110 transition shadow-lg">
                        {}
                    </a>
                </div>"#,
                c.report_demo_btn_text
            )
        };
        format!(
            r#"<div class="mb-8 p-5 rounded-xl bg-emerald-950/80 border border-emerald-500/50 text-emerald-200 text-sm font-semibold shadow-lg shadow-emerald-950/50 flex items-start gap-3">
                <span class="text-xl">🎉</span>
                <div>
                    <div>{}</div>
                    {}
                </div>
            </div>"#,
            c.success_msg, report_link_btn
        )
    } else {
        String::new()
    };

    format!(
        r##"<!DOCTYPE html>
<html lang="{lang_code}" class="scroll-smooth">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>{title} — Altanix</title>
    <meta name="description" content="{sub}">
    <link rel="canonical" href="https://altanix.dev/audit">
    <script src="https://cdn.tailwindcss.com"></script>
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
    <link href="https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@300;400;500;600;700;800&family=JetBrains+Mono:wght@400;600;700&display=swap" rel="stylesheet">
    <script>
        tailwind.config = {{
            theme: {{
                extend: {{
                    fontFamily: {{
                        sans: ['"Plus Jakarta Sans"', 'sans-serif'],
                        mono: ['"JetBrains Mono"', 'monospace'],
                    }}
                }}
            }}
        }}

        // Auto-detect client-side preferred language if visiting /audit without query parameters
        if (window.location.pathname.startsWith('/audit') && !window.location.search) {{
            try {{
                var saved = localStorage.getItem('altanix_lang');
                if (saved && (saved === 'en' || saved === 'pl' || saved === 'de')) {{
                    if (saved !== '{lang_code}') {{
                        window.location.replace('/audit?lang=' + saved);
                    }}
                }}
            }} catch (e) {{}}
        }}
    </script>
</head>
<body class="bg-slate-950 text-slate-100 antialiased selection:bg-cyan-500 selection:text-black min-h-screen flex flex-col justify-between">

    <!-- NAVBAR -->
    <nav class="border-b border-slate-800/80 bg-slate-950/90 sticky top-0 z-40 backdrop-blur">
        <div class="max-w-6xl mx-auto px-4 sm:px-6 h-16 flex items-center justify-between">
            <a href="{home_url}" class="flex items-center gap-2.5">
                <div class="w-8 h-8 rounded-xl bg-gradient-to-tr from-cyan-600 via-sky-500 to-blue-600 flex items-center justify-center shadow-lg shadow-cyan-500/25 text-white font-bold text-base">
                    🪶
                </div>
                <span class="text-xl font-extrabold tracking-tight bg-gradient-to-r from-white via-slate-100 to-cyan-400 bg-clip-text text-transparent">Altanix</span>
            </a>
            <div class="flex items-center gap-3 sm:gap-4 text-xs font-semibold">
                {lang_switcher}
                <a href="{home_url}" class="text-slate-400 hover:text-white transition">{back_home}</a>
                <a href="https://github.com/apps/altanix-bot" target="_blank" class="px-3 py-1.5 rounded-lg bg-cyan-500/10 text-cyan-300 border border-cyan-500/30 hover:bg-cyan-500/20 transition hidden sm:inline-block">GitHub App ↗</a>
            </div>
        </div>
    </nav>

    <!-- MAIN CONTENT -->
    <main class="max-w-6xl mx-auto px-4 sm:px-6 py-10 sm:py-16 w-full space-y-10">
        {alert_box}

        <!-- HEADER -->
        <div class="text-center space-y-3 sm:space-y-4 max-w-3xl mx-auto">
            <div class="inline-flex items-center gap-2 px-3 py-1 rounded-full border border-cyan-500/30 bg-cyan-950/50 text-cyan-300 text-xs font-bold tracking-wide">
                <span>{badge}</span>
            </div>
            <h1 class="text-3xl sm:text-5xl font-extrabold text-white tracking-tight leading-tight">
                {title}
            </h1>
            <p class="text-slate-400 text-sm sm:text-base leading-relaxed">
                {sub}
            </p>
            <div class="pt-2">
                <a href="/audit/report/demo" class="inline-flex items-center gap-2 px-5 py-2.5 rounded-xl bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-400/40 text-cyan-300 font-bold text-xs sm:text-sm transition shadow-lg shadow-cyan-950/40">
                    <span>📊</span>
                    <span>{demo_report_btn}</span>
                </a>
            </div>
        </div>

        <!-- FORM & VALUE PROPOSITION GRID -->
        <div class="grid lg:grid-cols-12 gap-8 items-start">
            <!-- AUDIT REQUEST FORM (7 COLS) -->
            <div class="lg:col-span-7 p-6 sm:p-8 rounded-2xl bg-slate-900/90 border border-slate-800 shadow-2xl space-y-6">
                <div class="border-b border-slate-800 pb-4">
                    <h2 class="text-xl font-bold text-white flex items-center gap-2">
                        <span>📋</span> {form_h}
                    </h2>
                    <p class="text-xs text-slate-400 mt-1">{form_desc}</p>
                </div>

                <form action="/api/audit/request" method="POST" class="space-y-4">
                    <input type="hidden" name="lang" value="{lang_code}">
                    <div class="space-y-1.5">
                        <label class="block text-xs font-semibold text-slate-300">{repo_l} <span class="text-cyan-400">*</span></label>
                        <input type="text" name="repo_url" required placeholder="https://github.com/organization/repository" class="w-full px-3.5 py-2.5 rounded-xl bg-slate-950 border border-slate-800 text-slate-100 text-xs sm:text-sm focus:border-cyan-500 focus:outline-none focus:ring-1 focus:ring-cyan-500 font-mono">
                    </div>

                    <div class="grid sm:grid-cols-2 gap-4">
                        <div class="space-y-1.5">
                            <label class="block text-xs font-semibold text-slate-300">{email_l} <span class="text-cyan-400">*</span></label>
                            <input type="email" name="email" required placeholder="{email_placeholder}" class="w-full px-3.5 py-2.5 rounded-xl bg-slate-950 border border-slate-800 text-slate-100 text-xs sm:text-sm focus:border-cyan-500 focus:outline-none focus:ring-1 focus:ring-cyan-500">
                        </div>
                        <div class="space-y-1.5">
                            <label class="block text-xs font-semibold text-slate-300">{org_l}</label>
                            <input type="text" name="organization" placeholder="{org_placeholder}" class="w-full px-3.5 py-2.5 rounded-xl bg-slate-950 border border-slate-800 text-slate-100 text-xs sm:text-sm focus:border-cyan-500 focus:outline-none focus:ring-1 focus:ring-cyan-500">
                        </div>
                    </div>

                    <div class="space-y-1.5">
                        <label class="block text-xs font-semibold text-slate-300">{tech_l}</label>
                        <input type="text" name="tech_stack" placeholder="{tech_placeholder}" class="w-full px-3.5 py-2.5 rounded-xl bg-slate-950 border border-slate-800 text-slate-100 text-xs sm:text-sm focus:border-cyan-500 focus:outline-none focus:ring-1 focus:ring-cyan-500">
                    </div>

                    <div class="space-y-1.5">
                        <label class="block text-xs font-semibold text-slate-300">{note_l}</label>
                        <textarea name="notes" rows="3" placeholder="{note_placeholder}" class="w-full px-3.5 py-2.5 rounded-xl bg-slate-950 border border-slate-800 text-slate-100 text-xs sm:text-sm focus:border-cyan-500 focus:outline-none focus:ring-1 focus:ring-cyan-500"></textarea>
                    </div>

                    <div class="p-3.5 rounded-xl bg-slate-950/70 border border-slate-800/80 text-[11px] text-slate-400 leading-relaxed">
                        {privacy_notice}
                    </div>

                    <button type="submit" class="w-full py-3.5 px-6 rounded-xl bg-gradient-to-r from-cyan-500 to-teal-400 text-slate-950 font-bold text-sm hover:brightness-110 shadow-lg shadow-cyan-500/25 transition">
                        {btn}
                    </button>
                </form>
            </div>

            <!-- WHAT YOU GET & DIRECT CONTACT (5 COLS) -->
            <div class="lg:col-span-5 space-y-5">
                <!-- WHAT'S IN THE AUDIT -->
                <div class="p-6 rounded-2xl bg-slate-900/60 border border-slate-800 space-y-4">
                    <h3 class="text-base font-bold text-white flex items-center gap-2">
                        <span>🔍</span> {what_get_title}
                    </h3>
                    <ul class="space-y-3 text-xs text-slate-300">
                        <li class="flex items-start gap-2.5">
                            <span class="text-cyan-400 text-sm">⚡</span>
                            <span><strong>{item1_title}:</strong> {item1_desc}</span>
                        </li>
                        <li class="flex items-start gap-2.5">
                            <span class="text-cyan-400 text-sm">🗄️</span>
                            <span><strong>{item2_title}:</strong> {item2_desc}</span>
                        </li>
                        <li class="flex items-start gap-2.5">
                            <span class="text-cyan-400 text-sm">🛡️</span>
                            <span><strong>{item3_title}:</strong> {item3_desc}</span>
                        </li>
                        <li class="flex items-start gap-2.5">
                            <span class="text-cyan-400 text-sm">🏛️</span>
                            <span><strong>{item4_title}:</strong> {item4_desc}</span>
                        </li>
                        <li class="flex items-start gap-2.5">
                            <span class="text-cyan-400 text-sm">💡</span>
                            <span><strong>{item5_title}:</strong> {item5_desc}</span>
                        </li>
                    </ul>
                </div>

                <!-- INSTANT INSTALL OPTION -->
                <div class="p-5 rounded-2xl bg-cyan-950/30 border border-cyan-800/50 space-y-3">
                    <h4 class="text-xs font-bold text-cyan-300 uppercase tracking-wider">{alt_h}</h4>
                    <p class="text-xs text-slate-300 leading-relaxed">{alt_desc}</p>
                    <a href="https://github.com/apps/altanix-bot" target="_blank" class="block text-center py-2.5 px-4 rounded-xl bg-cyan-500 text-slate-950 font-bold text-xs hover:brightness-110 shadow-lg shadow-cyan-500/20 transition">
                        {alt_btn}
                    </a>
                </div>

                <!-- 1:1 CALL WITH FOUNDER -->
                <div class="p-5 rounded-2xl bg-slate-900/60 border border-slate-800 space-y-3">
                    <h4 class="text-xs font-bold text-slate-300 uppercase tracking-wider">{cal_h}</h4>
                    <p class="text-xs text-slate-400 leading-relaxed">{cal_desc}</p>
                    <a href="https://cal.com/maciej-altanix/audit" target="_blank" class="block text-center py-2.5 px-4 rounded-xl border border-slate-700 hover:border-slate-500 bg-slate-950 text-slate-200 font-semibold text-xs transition">
                        {cal_btn}
                    </a>
                </div>
            </div>
        </div>
    </main>

    <!-- FOOTER -->
    <footer class="py-6 border-t border-slate-900 text-center text-xs text-slate-500">
        <p>{footer_copy}</p>
    </footer>

</body>
</html>
"##,
        lang_code = lang_code,
        title = c.title,
        sub = c.sub,
        badge = c.badge,
        back_home = c.back_home,
        home_url = c.home_url,
        lang_switcher = lang_switcher,
        alert_box = alert_box,
        demo_report_btn = c.demo_report_btn,
        form_h = c.form_h,
        form_desc = c.form_desc,
        repo_l = c.repo_l,
        email_l = c.email_l,
        email_placeholder = c.email_placeholder,
        org_l = c.org_l,
        org_placeholder = c.org_placeholder,
        tech_l = c.tech_l,
        tech_placeholder = c.tech_placeholder,
        note_l = c.note_l,
        note_placeholder = c.note_placeholder,
        privacy_notice = c.privacy_notice,
        btn = c.btn,
        what_get_title = c.what_get_title,
        item1_title = c.item1_title,
        item1_desc = c.item1_desc,
        item2_title = c.item2_title,
        item2_desc = c.item2_desc,
        item3_title = c.item3_title,
        item3_desc = c.item3_desc,
        item4_title = c.item4_title,
        item4_desc = c.item4_desc,
        item5_title = c.item5_title,
        item5_desc = c.item5_desc,
        alt_h = c.alt_h,
        alt_desc = c.alt_desc,
        alt_btn = c.alt_btn,
        cal_h = c.cal_h,
        cal_desc = c.cal_desc,
        cal_btn = c.cal_btn,
        footer_copy = c.footer_copy,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_lang_detection() {
        assert_eq!(Lang::detect(Some("pl"), None), Lang::Pl);
        assert_eq!(Lang::detect(Some("en"), None), Lang::En);
        assert_eq!(Lang::detect(Some("de"), None), Lang::De);
        assert_eq!(Lang::detect(None, Some("pl-PL,pl;q=0.9")), Lang::Pl);
        assert_eq!(Lang::detect(None, Some("de-DE,de;q=0.9")), Lang::De);
        assert_eq!(Lang::detect(None, Some("en-US,en;q=0.9")), Lang::En);
        assert_eq!(Lang::detect(None, None), Lang::En);
    }

    #[test]
    fn test_generate_landing_html_all_languages() {
        for lang in [Lang::En, Lang::Pl, Lang::De] {
            let html = generate_landing_html(lang);
            assert!(html.contains("Altanix"));
            assert!(html.contains("Neural Repo Memory™"));
            assert!(html.contains("@altanix-bot learn"));
            assert!(html.contains("Private GitHub Action"));
            assert!(html.contains("Post-Merge CVE Sentinel"));
            assert!(html.contains("Differential Test"));
            assert!(html.contains("Taint"));
            assert!(html.contains("Deadlock"));
            assert!(html.contains("Mutation"));
            assert!(html.contains("SemVer"));
            assert!(html.contains(&format!("lang=\"{}\"", lang.code())));
            assert!(html.contains("/en") && html.contains("/pl") && html.contains("/de"));

            let audit_html = generate_audit_html(lang, false);
            assert!(audit_html.contains("Altanix"));
            assert!(audit_html.contains("audit"));
            assert!(audit_html.contains(&format!("lang=\"{}\"", lang.code())));
            assert!(
                audit_html.contains("/audit?lang=en")
                    && audit_html.contains("/audit?lang=pl")
                    && audit_html.contains("/audit?lang=de")
            );
        }

        // Specific translations check:
        let de_landing = generate_landing_html(Lang::De);
        assert!(de_landing.contains("In GitHub installieren ↗"));
        assert!(de_landing.contains("🚀 FLEXIBLE BEREITSTELLUNG"));
        assert!(de_landing.contains("In GitHub installieren (1-Klick)"));
        assert!(de_landing.contains("14 Tage kostenlos testen"));
        assert!(de_landing.contains("/try/de"));
        assert!(de_landing.contains("altanix mcp"));
        assert!(de_landing.contains("Slopsquatting"));
        assert!(de_landing.contains("CRA"));
        assert!(de_landing.contains("NIS2"));
        assert!(de_landing.contains("DORA"));
        assert!(de_landing.contains("Ollama"));
        assert!(!de_landing.contains("Zainstaluj w GitHub"));
        assert!(!de_landing.contains("BEZ LOGOWANIA"));

        let en_landing = generate_landing_html(Lang::En);
        assert!(en_landing.contains("Install on GitHub ↗"));
        assert!(en_landing.contains("🚀 FLEXIBLE DEPLOYMENT"));
        assert!(en_landing.contains("Install on GitHub (1-Click)"));
        assert!(en_landing.contains("14-Day Free Trial"));
        assert!(en_landing.contains("/try/en"));
        assert!(en_landing.contains("altanix mcp"));
        assert!(en_landing.contains("Slopsquatting"));
        assert!(en_landing.contains("CRA"));
        assert!(en_landing.contains("NIS2"));
        assert!(en_landing.contains("DORA"));
        assert!(en_landing.contains("Ollama"));
        assert!(!en_landing.contains("Zainstaluj w GitHub"));
        assert!(!en_landing.contains("BEZ LOGOWANIA"));

        let de_audit = generate_audit_html(Lang::De, false);
        assert!(de_audit.contains("Was beinhaltet der Auditbericht?"));
        assert!(de_audit.contains("Zurück zur Startseite"));
        assert!(de_audit.contains("Altanix in GitHub installieren (1 Klick) ↗"));

        let en_audit = generate_audit_html(Lang::En, false);
        assert!(en_audit.contains("What's included in the audit report?"));
        assert!(en_audit.contains("Back to Homepage"));
        assert!(en_audit.contains("Install Altanix GitHub App (1-Click) ↗"));

        let pl_audit = generate_audit_html(Lang::Pl, false);
        assert!(pl_audit.contains("Co zawiera raport z audytu?"));
        assert!(pl_audit.contains("Powrót na stronę główną"));
        assert!(pl_audit.contains("Zainstaluj Altanix w GitHub (1 Kliknięcie) ↗"));
    }
}
