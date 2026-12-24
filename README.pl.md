# Altanix

**Code review oparty na dowodach.**

Altanix łączy deterministyczne analizatory (przepływ niezaufanych danych,
blokady i deadlocki, podatności zależności, ślady kodu generowanego przez AI,
kontrakty architektoniczne) z opcjonalnym przeglądem LLM, któremu nie wolno
niczego zmyślać: każde znalezisko jest zakotwiczone w linii istniejącej w diffie,
każdy pominięty lub nieudany etap jest ogłaszany w recenzji, a bez żadnego
modelu Altanix nadal przegląda zmianę.

Działa jako lokalne CLI, GitHub Action, krok w GitLab CI, serwer MCP dla agentów
kodujących oraz opcjonalnie jako samodzielnie hostowana aplikacja GitHub.

Pełna dokumentacja po angielsku: [README.md](README.md).

## Dlaczego kolejny bot do review?

| Problem | Co robi Altanix |
| --- | --- |
| Model wskazuje linię, której nie ma w diffie. GitHub odrzuca całą recenzję albo komentarz ląduje w złym miejscu. | **Kotwiczenie:** linia musi istnieć w nowej wersji pliku, bliskie linie są przyciągane (maks. 5), reszta trafia do notatki na poziomie pliku zamiast przepaść. |
| Model przekracza limit, dostaje 429 lub zwraca zepsuty JSON, a bot publikuje pustą lub zmyśloną recenzję. | Każdy etap LLM ma ponowienia z backoffem, jedną rundę naprawy JSON i kolejnych dostawców w zapasie. Gdy etap mimo to zawiedzie, recenzja mówi o tym wprost w sekcji **uwag**, a znaleziska pochodzą wyłącznie z analizatorów deterministycznych. Odpowiedzi "na sucho" istnieją tylko za jawną flagą `--mock`. |
| Lockfile'e, kod zależności i pliki wygenerowane zjadają kontekst i generują szum. | **Filtr szumu** usuwa je zanim cokolwiek trafi do modelu, **budżet znaków** przycina resztę według priorytetu i wypisuje, co pominięto, a próg pewności i reguły projektu wyciszają pozostały szum. |

## Szybki start

```bash
# Instalacja: Homebrew (macOS / Linux); nowsze wersje Homebrew wymagają jednorazowego zaufania tapowi
brew tap mysma-9403/tap && brew trust --tap mysma-9403/tap && brew install altanix
# albo skrypt instalacyjny
curl -fsSL https://raw.githubusercontent.com/mysma-9403/altanix/main/install.sh | bash
# lub ze źródeł
cargo install --locked --git https://github.com/mysma-9403/altanix altanix

cd twoje-repo
altanix scan --local --open                 # tylko analizatory deterministyczne, raport HTML

export GEMINI_API_KEY=...                   # albo lokalny model:
export LLM_BASE_URL=http://localhost:11434/v1
export LLM_MODEL=qwen2.5-coder:14b
altanix scan --language pl --fail-on high   # gałąź względem origin/HEAD, kod wyjścia 1 przy HIGH/CRITICAL

altanix init --workflow                     # zapisuje .altanix.yml i workflow GitHub Actions
```

## GitHub Action

```yaml
- uses: mysma-9403/altanix@v0
  with:
    gemini_api_key: ${{ secrets.GEMINI_API_KEY }}   # opcjonalnie
    language: pl
    fail_on: critical
    upload_sarif: true
```

Akcja pobiera gotową binarkę (sekundy, bez toolchaina Rusta), bierze diff pull
requesta z API GitHuba, publikuje jedną recenzję z komentarzami inline, dodaje
adnotacje i podsumowanie joba. PR-y z forków nie dostają sekretów ani prawa
zapisu: wtedy działa tryb deterministyczny, a wynik ląduje w podsumowaniu joba.

## Co sprawdza

- **Taint analysis** (`static`): dane z HTTP, CLI, środowiska lub plików docierające do SQL, powłoki, systemu plików lub `eval` bez sanityzacji; zapytania parametryzowane nie są zgłaszane.
- **Radar współbieżności** (`static`): synchroniczny guard trzymany przez `.await`, blokada async trzymana podczas I/O, ponowne zajęcie blokady, inwersja kolejności blokad (Rust, Go).
- **AI-code guard** (`static`): literówkowe lub nieistniejące paczki, puste testy, połknięte wyjątki, `todo!()`, sekrety w kodzie.
- **Podatności zależności** (`static`): paczki dodane lub podbite w lockfile'ach sprawdzane na żywo w OSV.dev.
- **Kontrakty architektoniczne i konwencje projektu** (`contract`, `convention`): warstwy, i18n, reużywalne komponenty.
- **Etapy LLM** (`llm`): triage, głęboki przegląd, audyt bezpieczeństwa, dokumentacja i testy.

## Konfiguracja

```yaml
language: pl
min_confidence: 0.80
fail_on: critical
ignore: ["**/*.snap", "fixtures/"]
rules:
  - "never suggest Box<dyn Read>; kodek jest zero-copy z założenia"
llm:
  provider: auto        # auto | gemini | openai-compatible | none
```

Kolejność pierwszeństwa: flaga CLI, zmienna środowiskowa, `.altanix.yml`, wartość domyślna.
Szczegóły: [docs/configuration.md](docs/configuration.md).

## Wyniki

JSON (`--output`), samowystarczalny HTML (`--html-output`), SARIF 2.1.0
(`--sarif-output`), recenzja na GitHubie (`--repo`, `--pr`, `--publish`),
podsumowanie w terminalu. Kody wyjścia: `0` czysto, `1` znaleziska na poziomie
`fail_on` lub wyższym, `2` nie udało się dokończyć analizy.

## Licencja

MIT. Zgłoszenia i pull requesty mile widziane: [CONTRIBUTING.md](CONTRIBUTING.md).
