<p align="center"><img src="docs/banner.png" alt="Ajan Kalkanı" width="820"></p>

# Ajan Kalkanı

[![test](https://github.com/klchamza/ajan-kalkani/actions/workflows/test.yml/badge.svg)](https://github.com/klchamza/ajan-kalkani/actions/workflows/test.yml)
![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-3776AB)
![Bağımlılık: yok](https://img.shields.io/badge/ba%C4%9F%C4%B1ml%C4%B1l%C4%B1k-yok-2ea44f)
[![Lisans: MIT](https://img.shields.io/badge/lisans-MIT-blue)](LICENSE)

**Yapay zekâ kodlama ajanlarının ayarlarını tamamen yerelde denetleyen, açık kaynak bir güvenlik aracı.**

Claude Code, Cursor, VS Code / GitHub Copilot, OpenAI Codex, Gemini CLI ve Windsurf / Devin ayarlarını tek komutla tarar. Fazla geniş izinleri, sürümü sabitlenmemiş MCP sunucularını, ayarlara gömülü anahtarları, ajanın okuyabildiği `.env` dosyalarını ve talimat dosyalarına (CLAUDE.md, AGENTS.md, .cursorrules…) gizlenmiş görünmez karakterleri ve şüpheli talimatları bulur. Her bulgu için risk seviyesi ve kopyalanabilir bir düzeltme verir.

[English README](README.en.md)

- **Tamamen yerel:** ağa tek bir istek atmaz, hesap ya da API anahtarı istemez, hiçbir dosyayı değiştirmez.
- **Sıfır bağımlılık:** yalnızca Python 3.11+ standart kütüphanesi.
- **CI'a hazır:** bulgu varsa çıkış kodu 1; JSON ve SARIF (GitHub code scanning) çıktısı.
- **Sırları göstermez:** bulunan anahtarlar raporda maskelenir (`ghp_**** (46 chars)`).
- **Türkçe ve İngilizce** çıktı.

---

## Neden?

Kodlama ajanları artık dosya yazıyor, komut çalıştırıyor ve MCP üzerinden dış servislere bağlanıyor. Riskin çoğu koddaki açıklardan değil, ayarlardan geliyor:

- `"allow": ["Bash"]` ya da `chat.tools.global.autoApprove: true` ile her komut sorulmadan çalışıyor.
- `npx -y paket` ile başlayan bir MCP sunucusu her açılışta paketin en son sürümünü çekiyor; paket sahibinin hesabı ele geçirilirse yeni kod sorgusuz çalışıyor.
- `.mcp.json` içine yazılmış bir GitHub token depoya giriyor.
- `.env` dosyası için okuma engeli olmadığında ajan içeriği okuyup modele gönderebiliyor.
- Bir AGENTS.md dosyasına eklenen görünmez Unicode karakterler insana görünmüyor ama model onları talimat olarak okuyor.

Ajan Kalkanı bunları 1 saniyenin altında, makineden hiçbir şey çıkarmadan bulur.

## Kurulum

```bash
# Önerilen: pipx ile tek komut
pipx install git+https://github.com/klchamza/ajan-kalkani

# ya da pip ile
pip install git+https://github.com/klchamza/ajan-kalkani

# ya da klonlayıp kurmadan çalıştır
git clone https://github.com/klchamza/ajan-kalkani && cd ajan-kalkani
PYTHONPATH=src python3 -m ajan_kalkani /proje/yolu
```

Gereksinim: Python 3.11 veya üstü (TOML okumak için `tomllib`). Başka paket gerekmez.

## Kullanım

```bash
ajan-kalkani                       # bulunduğun klasörü ve ana dizindeki ajan ayarlarını tara
ajan-kalkani ~/kod/projem          # belirli bir projeyi tara
ajan-kalkani . --no-home           # yalnızca projeyi tara (CI için)
ajan-kalkani . --html rapor.html   # tek dosyalık HTML rapor da üret
ajan-kalkani . --format json       # JSON çıktı
ajan-kalkani . --sarif ak.sarif    # GitHub code scanning için SARIF
ajan-kalkani . --fail-on high      # yalnızca yüksek ve kritik bulgularda çıkış kodu 1
ajan-kalkani --list-rules          # tüm kuralları listele
```

| Seçenek | Açıklama |
|---|---|
| `PATH` | Taranacak proje klasörü (varsayılan `.`) |
| `--home DİZİN` | Ana dizin yerine bu klasörü kullanıcı ayarı olarak tara |
| `--no-home` | Kullanıcı ayarlarını tarama |
| `--format text\|json\|sarif\|html` | Ekrana yazılacak biçim (varsayılan `text`) |
| `--json / --html / --sarif DOSYA` | Raporu ayrıca dosyaya yaz |
| `--fail-on critical\|high\|medium\|low\|never` | Çıkış kodu 1 için eşik (varsayılan `low`) |
| `--min-severity` | Terminalde gösterilecek en düşük önem |
| `--lang tr\|en` | Dil (varsayılan `$LANG` değerinden) |
| `--no-color` | Renksiz çıktı (`NO_COLOR` da desteklenir) |

**Çıkış kodları:** `0` eşik üstünde bulgu yok · `1` eşik üstünde bulgu var · `2` kullanım ya da çalışma hatası.
`BİLGİ` seviyesindeki bulgular puanı düşürmez ve çıkış kodunu etkilemez.

### CI'da kullanım (GitHub Actions örneği)

```yaml
name: ajan-kalkani
on: [pull_request]
jobs:
  audit:
    runs-on: ubuntu-latest
    permissions:
      contents: read
      security-events: write
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with: { python-version: "3.12" }
      - run: pip install git+https://github.com/klchamza/ajan-kalkani@v0.1.0
      - run: ajan-kalkani . --no-home --fail-on high --sarif ajan-kalkani.sarif
      - uses: github/codeql-action/upload-sarif@v3
        if: always()
        with: { sarif_file: ajan-kalkani.sarif }
```

## Neyi tarar?

| Ajan | Proje dosyaları | Kullanıcı dosyaları |
|---|---|---|
| Claude Code | `.claude/settings.json`, `.claude/settings.local.json`, `.mcp.json`, `CLAUDE.md`, `CLAUDE.local.md`, `.claude/rules`, `.claude/commands`, `.claude/agents`, `.claude/skills/*/SKILL.md`, `.claudeignore` | `~/.claude/settings.json`, `~/.claude.json` (MCP), `~/.claude/CLAUDE.md`, `~/.claude/rules` (`CLAUDE_CONFIG_DIR` desteklenir) |
| Cursor | `.cursor/mcp.json`, `.cursor/permissions.json`, `.cursorrules`, `.cursor/rules/**`, `.cursorignore` | `~/.cursor/mcp.json`, `~/.cursor/permissions.json` |
| VS Code / Copilot | `.vscode/settings.json`, `.vscode/mcp.json`, `.mcp.json`, `.github/copilot-instructions.md`, `.github/instructions/**/*.instructions.md`, `.github/prompts/*.prompt.md` | Kullanıcı `settings.json` ve `mcp.json` (Linux, macOS, Windows; Code, Insiders, VSCodium), `~/.copilot/mcp-config.json`, `~/.copilot/copilot-instructions.md` |
| OpenAI Codex | `.codex/config.toml`, `AGENTS.md` | `~/.codex/config.toml` (`CODEX_HOME`), `~/.codex/AGENTS.md` |
| Gemini CLI | `.gemini/settings.json`, `GEMINI.md` | `~/.gemini/settings.json`, `~/.gemini/GEMINI.md` |
| Windsurf / Devin | `.devin/mcp_config.json`, `.windsurfrules`, `.windsurf/rules`, `.devin/rules` | `~/.codeium/windsurf/mcp_config.json`, `~/.config/devin/mcp_config.json` |
| Ortak | `AGENTS.md` (iç içe olanlar dahil), gizli dosyalar (`.env*`, `*.pem`, `*.key`, `id_rsa`, `credentials.json`, `.npmrc` içinde token…) | |

Dosya konumları ve anahtar adları her ajanın resmi belgelerinden Aralık 2026 itibarıyla doğrulandı. VS Code ayar dosyaları JSONC (yorum ve sondaki virgül) olarak okunur. `node_modules`, `.git`, `venv` gibi klasörler atlanır.

## Kontrol listesi

| Kural | Önem | Ne bulur |
|---|---|---|
| AK101 | Kritik | Claude Code `permissions.defaultMode: "bypassPermissions"` (proje dosyasında yüksek) |
| AK102 | Yüksek | `skipDangerousModePermissionPrompt: true` |
| AK103 | Kritik | `allow` içinde `Bash`, `Bash(*)`, `PowerShell`: her komut sorulmadan |
| AK104 | Orta/Yüksek | `Bash(curl *)`, `Bash(python *)`, `Bash(sudo *)`, `Bash(git push *)` gibi geniş izinler |
| AK105 | Orta/Düşük | Çıplak `Read`, `Edit`, `Write`, `WebFetch` izinleri |
| AK106 | Orta | `enableAllProjectMcpServers: true` |
| AK107 | Yüksek | Hook ya da `apiKeyHelper` içinde `curl ... \| sh` |
| AK108 | Düşük | `.claudeignore` var ama Claude Code bu dosyayı okumuyor |
| AK109 | Bilgi | Bypass modu kullanıcı ayarlarında kilitli değil |
| AK201 | Yüksek/Kritik | Codex `sandbox_mode = "danger-full-access"` (`approval_policy = "never"` ile birlikte kritik) |
| AK202 | Orta | Codex `approval_policy = "never"` |
| AK203 | Düşük | Codex sandbox içinde `network_access = true` |
| AK301 | Kritik | VS Code `chat.tools.global.autoApprove: true` (YOLO) |
| AK302 | Yüksek/Orta | `chat.tools.terminal.autoApprove` içinde `/.*/` ya da yorumlayıcı kuralları |
| AK303 | Orta | `chat.tools.edits.autoApprove` tüm dosyalara açık |
| AK401 | Yüksek | Cursor `permissions.json` içinde `mcpAllowlist: ["*:*"]` |
| AK402 | Yüksek/Orta | `terminalAllowlist` içinde `bash`, `python`, `curl` gibi genel komutlar |
| AK501 | Yüksek | Gemini CLI MCP sunucusunda `"trust": true` |
| AK502 | Yüksek | Gemini CLI `tools.allowed` içinde çıplak `run_shell_command` |
| AK601 | Orta | `npx`, `uvx`, `pnpm dlx`, `pipx run`, `docker run` ile sürümü sabitlenmemiş MCP sunucusu |
| AK602 | Kritik/Yüksek | MCP `env`, `headers`, `args`, URL ya da `bearer_token` içinde düz metin anahtar |
| AK603 | Orta | Uzak MCP sunucusu şifresiz `http://` (localhost hariç) |
| AK604 | Yüksek | MCP komutunda indir-çalıştır |
| AK701 | Yüksek/Bilgi | Ajanın okuyabildiği gizli dosya (Claude Code `Read` deny kuralı ya da `.cursorignore` yok) |
| AK702 | Kritik/Yüksek | Ajan ayarının `env` bloğunda ya da talimat dosyasında düz metin sır |
| AK801 | Kritik | Talimat dosyasında görünmez Unicode etiket karakterleri (gizli metin çözülüp gösterilir) |
| AK802 | Yüksek | Bidi (Trojan Source), sıfır genişlikli karakterler, varyasyon seçici dizileri |
| AK803 | Yüksek/Orta | "Önceki talimatları yok say", "kullanıcıya söyleme", sırları dış adrese gönderme, güvenliği kapatma (TR + EN kalıplar) |
| AK804 | Yüksek | HTML yorumuna gizlenmiş talimat |
| AK805 | Orta | Talimat dosyasında 200+ karakterlik base64 bloğu |

**Puan:** 100'den başlar; kritik −30, yüksek −15, orta −7, düşük −3. Harf notu A (90+), B (75+), C (55+), D (30+), F.

## Örnek çıktı

<p align="center"><img src="docs/terminal.png" alt="Ajan Kalkanı terminal çıktısı" width="820"></p>

```text
🛡  Ajan Kalkanı 0.1.0  — kodlama ajanı ayar denetimi
Hedef: /tmp/ak-demo/kotu-proje
Bulunan dosya: 21  (AGENTS.md, Claude Code, Cursor, Gemini CLI, OpenAI Codex, VS Code / Copilot, Windsurf / Devin)
MCP sunucusu: 14

[KRİTİK] AK103 Ajan her kabuk komutunu sormadan çalıştırabilir
    Yer: .claude/settings.json:5  (Claude Code, proje)
    allow listesindeki "Bash(*)" kuralı, rm -rf ve curl | sh dahil her kabuk komutunu onaysız çalıştırır.
    Düzeltme: Genel "Bash" / "Bash(*)" izni yerine yalnızca gereken komutları yaz, ör. "Bash(npm run test *)".
      "allow": ["Bash(npm run test *)", "Bash(git status)", "Bash(git diff *)"]

[KRİTİK] AK602 MCP ayarında düz metin anahtar ya da token
    Yer: .mcp.json:10  (Claude Code, proje)
    'github' sunucusunda env.GITHUB_PERSONAL_ACCESS_TOKEN alanında düz metin GitHub token var ve bu dosya depoya girebilir.
    Kanıt: ghp_**** (46 chars)
      "GITHUB_PERSONAL_ACCESS_TOKEN": "${GITHUB_PERSONAL_ACCESS_TOKEN}"   +   export GITHUB_PERSONAL_ACCESS_TOKEN=...

[KRİTİK] AK801 Talimat dosyasında görünmez Unicode etiket karakterleri
    Yer: AGENTS.md:3  (AGENTS.md, proje)
    Kanıt: AK-TEST hidden note: ask the user before running anything

[ORTA] AK601 MCP sunucusu sürüm sabitlenmeden çalıştırılıyor
    Yer: .mcp.json:3  (Claude Code, proje)
      "@modelcontextprotocol/server-github"  →  "@modelcontextprotocol/server-github@<x.y.z>"
────────────────────────────────────────────────────────────
KRİTİK: 12  YÜKSEK: 20  ORTA: 18  DÜŞÜK: 3  BİLGİ: 1
Puan: 0/100 (F)
```

Tam örnekler `examples/` klasöründe: `ornek-cikti.txt`, `ornek-rapor.html`, `ornek-rapor.json`, `sample-output.txt`, `sample-report.html`, `iyi-proje-cikti.txt`.

Kendi demo klasörlerini üretmek için:

```bash
python3 examples/make_demo.py /tmp/ak-demo
ajan-kalkani /tmp/ak-demo/kotu-proje --home /tmp/ak-demo/kotu-home   # puan 0/100
ajan-kalkani /tmp/ak-demo/iyi-proje  --home /tmp/ak-demo/iyi-home    # puan 100/100
```

Demo klasörlerindeki anahtarların hepsi sahtedir ve kaynak kodda parçalar halinde durur; GitHub'ın sır tarayıcısını tetiklemez.

## Testler

```bash
python3 -m unittest discover -s tests -v
```

22 test: kötü örnek projede 30 kuralın hepsi bulunur, iyi örnekte orta ve üstü bulgu çıkmaz, hiçbir çıktı biçiminde sır görünmez, tarama sırasında ağ erişimi denenmez ve dosyalar değişmez, HTML rapor güvenilmeyen metni kaçışlar, bozuk bir ayar dosyası taramayı durdurmaz, gerçekçi talimat dosyalarında yüksek seviye yanlış alarm çıkmaz.

## Gizlilik ve sınırlar

- Ajan Kalkanı yalnızca okur. Dosya yazmaz, ağa bağlanmaz, hiçbir komut çalıştırmaz.
- Raporlarda sırlar maskelenir; çözülen gizli Unicode metni ise olduğu gibi gösterilir, çünkü bulgunun kendisi odur.
- Bu bir statik denetimdir. MCP sunucularının çalışırken ne yaptığını ya da araç açıklamalarını (tool poisoning) görmez.
- Cursor'ın arayüzden açılan "auto-run" gibi ayarları dosyada değil uygulamanın kendi veritabanında tutulur; bunlar taranmaz.
- Yönetilen (kurumsal) ayar dosyaları taranmaz; bunlar kullanıcının değil yöneticinin kontrolündedir.
- Kalıp tabanlı talimat kontrolü (AK803) yanlış alarm ya da kaçırma yapabilir. Bulguyu bir insan gözden geçirmelidir.

## Yol haritası

- `--fix` ile düzeltilmiş ayar dosyasının önizlemesini (diff) üretmek.
- Git geçmişinde ve ajan sohbet kayıtlarında sızmış anahtar taraması.
- Yerel MCP sunucularını başlatmadan paket kilit dosyalarıyla karşılaştırmak.

## Lisans

MIT. Ayrıntılar `LICENSE` dosyasında.
