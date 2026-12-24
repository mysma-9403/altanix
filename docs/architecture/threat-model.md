# Model Zagrożeń i Architektura Izolacji Wykonawczej (Analysis Runner Threat Model)

**Status:** Zatwierdzony (Phase 2 — Verified Changes Engine)  
**Komponenty:** Control Plane (`src/server.rs`, `src/orchestrator.rs`), Ephemeral Analysis Runner (`src/autonomous_fix.rs`), Artifact & Evidence Store (`src/proof_finding.rs`)

---

## 1. Kontekst Architektoniczny i Granica Zaufania (Trust Boundary)

System Altanix przetwarza niezaufany kod źródłowy pochodzący z zewnętrznych repozytoriów oraz otwartych Pull Requestów (w tym PR-ów z forków). Zgodnie ze specyfikacją docelowej architektury:

> **Zasada Nadrzędna:** Proces serwera API (**Control Plane**) **nigdy** nie wykonuje bezpośrednio analizowanego kodu, skryptów budowania, makr kompilatora ani testów jednostkowych z repozytorium klienta. Wszelka analiza dynamiczna, kompilacja i weryfikacja łatek (`IsolatedVerificationRunner`) odbywa się poza procesem API — w izolowanym, efemerycznym środowisku wykonawczym (**Ephemeral Sandboxed Runner**).

```mermaid
flowchart LR
    PR["Niezaufany Pull Request / Diff"] --> CP["Control Plane (API / Orchestrator)"]
    CP -->|"Job Spec + Read-Only Snapshot"| SB["Ephemeral Sandboxed Runner"]
    subgraph Sandbox["Granica Izolacji (MicroVM / Container Sandbox)"]
        SB -->|"Egress Blocked / No Secrets"| VER["IsolatedVerificationRunner"]
        VER -->|"Redacted Logs + Deterministic Status"| REC["FixVerificationReceipt"]
    end
    REC -->|"Signed JSON / SARIF 2.1.0"| CP
```

---

## 2. Identyfikacja Zagrożeń (STRIDE) i Mechanizmy Obronne

| ID | Kategoria Zagrożenia | Wektor Ataku | Mechanizm Mitygacji w Altanix (`RunnerSandboxPolicy`) |
| :--- | :--- | :--- | :--- |
| **TM-01** | **Remote Code Execution (RCE) w procesie API** | Złośliwy PR zawiera spreparowany `build.rs`, makro proceduralne lub test jednostkowy wykonujący kod podczas analizy. | Całkowita separacja Control Plane od Analysis Runnera. Analiza statyczna w API operuje wyłącznie na drzewach składniowych / grafach bez wywoływania kompilatora na hoście API. |
| **TM-02** | **Eksfiltracja Sekretów i Tokenów (Credential Theft)** | Kod testu w PR próbuje odczytać zmienne środowiskowe (`GITHUB_TOKEN`, `GEMINI_API_KEY`, klucze prywatne) i wysłać je na zewnętrzny serwer. | 1. `strip_production_secrets: true` — środowisko runnera jest całkowicie pozbawione sekretów produkcyjnych Control Plane.<br>2. `network_egress_blocked: true` — brak połączenia z internetem w fazie testów.<br>3. `IsolatedVerificationRunner::redact_sensitive_logs` — automatyczna redakcja wzorców tokenów (`ghp_*`, `sk_live_*`, `AKIA*`, `Bearer`, klucze PEM) ze strumieni `stdout`/`stderr`. |
| **TM-03** | **Wyczerpanie Zasobów / Denial of Service (Fork Bomb / OOM / Infinite Loop)** | PR zawiera nieskończoną pętlę w teście, alokację gigabajtów pamięci lub fork-bombę (`while(1) fork()`). | Twarde limity w `RunnerSandboxPolicy`:<br>- `max_cpu_cores: 2.0`<br>- `max_memory_mb: 2048`<br>- `max_execution_secs: 60` (po przekroczeniu status przechodzi deterministycznie w `VerificationRunStatus::Inconclusive`)<br>- `max_processes: 64` (limit `pids.max` w cgroups) |
| **TM-04** | **Zatrucie Środowiska Między Tenantami (Cross-Tenant Contamination)** | Złośliwy job zapisuje pliki w współdzielonym katalogu `/tmp` lub modyfikuje cache zależności innego klienta. | `ephemeral_workspace: true` — każdy job otrzymuje świeży, jednorazowy system plików (ephemeral rootfs/tmpfs), niszczony natychmiast po zakończeniu przebiegu. Brak współdzielenia zapisywalnych wolumenów między tenantami. |
| **TM-05** | **Manipulacja Werdyktem Weryfikacji (LLM Hallucinated Verification)** | Model LLM twierdzi w opisie, że łatka „przeszła testy”, mimo że test nie został uruchomiony lub zakończył się błędem. | Deterministyczna maszyna stanów `VerificationRunStatus` (`not_run`, `inconclusive`, `reproduced`, `not_reproduced`, `regression_tested`) wyznaczana wyłącznie na podstawie kodów wyjścia (`pre_patch_exit_codes` vs `post_patch_exit_codes`) i wielokrotnych powtórzeń wykrywających flaky testy. |
| **TM-06** | **Nieautoryzowana Modyfikacja Gałęzi (Unapproved Auto-Commit)** | Automatyczna łatka wprowadza subtelną zmianę logiki biznesowej bezpośrednio do gałęzi PR bez wiedzy autora. | `human_approval_required: true` — domyślny tryb bezpieczny publikuje łatkę wyłącznie jako zweryfikowany blok sugestii (`github_suggestion_block`) z podpisem `patch_sha256`, wymagający świadomego zatwierdzenia przez recenzenta. |

---

## 3. Polityka Izolacji Tenantów i Workspace'ów

1. **Jednorazowy Workspace (`ephemeral_workspace: true`):**
   - Każdy job weryfikacyjny startuje z czystego snapshotu tylko do odczytu oraz prywatnej warstwy zapisywalnej o ograniczonym rozmiarze.
   - Po wygenerowaniu `FixVerificationReceipt` całe drzewo robocze i procesy potomne są bezwarunkowo usuwane.
2. **Izolacja Pamięci Podręcznej i Artefaktów:**
   - Klucze pamięci podręcznej (`diff_cache`), grafy semantyczne (`SemanticCodeGraph`) oraz fakty architektoniczne (`ArchFactStore`) są przestrzeniowane identyfikatorem organizacji/repozytorium (`owner/repo`).

---

## 4. Polityka Sieciowa (Network Egress Policy)

- **Domyślna blokada ruchu wychodzącego (`network_egress_blocked: true`):**
  - W fazie kompilacji i uruchamiania testów regresyjnych runner nie posiada dostępu do sieci zewnętrznej ani sieci wewnętrznej Control Plane (brak dostępu do metadanych chmurowych `169.254.169.254` oraz lokalnych baz danych).
- **Jawna biała lista (`allowed_hosts`):**
  - Domyślnie pusta (`[]`). Ewentualne pobieranie zależności odbywa się w oddzielnej fazie przygotowania obrazu przed zamrożeniem sieci, a użycie wildcarda (`*`) przy wyłączonej blokadzie jest odrzucane przez `RunnerSandboxPolicy::validate_security_invariants()`.

---

## 5. Limity Zasobów i Obsługa Błędów Negatywnych (Negative Failure Modes)

`IsolatedVerificationRunner::evaluate_run` deterministycznie obsługuje wszystkie stany awaryjne:

- **Timeout (`elapsed_secs > max_execution_secs`):** Przerywa wykonanie, ustawia `timed_out: true`, `policy_compliant: false` i klasyfikuje przebieg jako `VerificationRunStatus::Inconclusive`.
- **Przekroczenie RAM / Procesów (`memory_used_mb > max_memory_mb` lub `spawned_processes > max_processes`):** Odrzuca przebieg jako naruszenie polityki (`policy_compliant: false`, status `Inconclusive`).
- **Crash / Sygnał (`crashed_or_killed: true`):** Klasyfikuje wynik jako `Inconclusive` z opisem przyczyny w `failure_mode`.
- **Niestabilne Testy (`flaky_detected: true`):** Jeśli wielokrotne uruchomienie testu przed łatką lub po łatce zwraca niespójne kody wyjścia (np. `[1, 0, 1]`), runner oznacza test jako niestabilny i nadaje status `Inconclusive`, zapobiegając fałszywemu oznaczeniu łatki jako `RegressionTested`.
- **Nadmiarowe Logi (`log_truncated: true`):** Strumienie wyjściowe przekraczające `max_log_bytes` (domyślnie 4 KiB na pojedynczy bufor dowodowy) są bezpiecznie przycinane na granicy znaków UTF-8 po uprzedniej redakcji sekretów.

---

## 6. Runbook Incydentowy (Incident Response Runbook)

### Scenariusz A: Wykrycie próby połączenia sieciowego z wnętrza Sandbox Runnera
1. **Objaw:** W `SandboxExecutionResult` pojawia się `policy_compliant: false` oraz `failure_mode: "Network egress blocked by sandbox policy: attempted connection to '...'"`.
2. **Działanie automatyczne:** Runner natychmiast blokuje połączenie, oznacza weryfikację jako `Inconclusive` i nie wystawia `sandbox_verified: true`.
3. **Działanie operacyjne:** Zbadaj powiązany commit SHA w PR pod kątem złośliwego kodu w `build.rs`, makrach lub testach; w razie potwierdzenia próby eksfiltracji zablokuj konto/forka w konfiguracji tenanta.

### Scenariusz B: Powtarzające się przekroczenia limitów CPU/RAM/Timeout (DoS)
1. **Objaw:** Wzrost odsetka przebiegów ze statusem `Inconclusive` (`timed_out: true` lub `Memory limit exceeded`).
2. **Działanie automatyczne:** Zadanie jest ubijane po `max_execution_secs` (60 s), a Control Plane zwraca wyłącznie wyniki deterministycznej analizy statycznej (`SyntaxAndDelimiters`, `TargetIssueEliminated`) bez uruchamiania ciężkich testów wykonawczych.

### Scenariusz C: Podejrzenie wycieku tokenu w logach diagnostycznych
1. **Objaw:** Pojawienie się nowego formatu tokenu zewnętrznego dostawcy nieobjętego dotychczasowym wyrażeniem regularnym.
2. **Działanie operacyjne:**
   - Unieważnij (revoke) podejrzany token u dostawcy.
   - Rozszerz wzorzec `SECRET_REDACTION_RE` w `src/autonomous_fix.rs` oraz dodaj przypadek regresyjny do `test_secret_log_redaction`.
