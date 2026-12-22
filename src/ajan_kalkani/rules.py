"""Kural kataloğu (Türkçe + İngilizce). Rule catalogue (Turkish + English).

Her kuralın varsayılan önemi, başlığı ve genel düzeltme önerisi burada.
Bulguya özel ayrıntı ve önerilen ayar parçası kontrol kodunda üretilir.
"""
from __future__ import annotations

from dataclasses import dataclass

from .models import ConfigFile, Finding, Severity


@dataclass(frozen=True)
class Rule:
    id: str
    severity: Severity
    title_tr: str
    title_en: str
    fix_tr: str
    fix_en: str
    ref: str = ""


CC_PERM = "https://code.claude.com/docs/en/permissions"
CC_SET = "https://code.claude.com/docs/en/settings"
CC_MCP = "https://code.claude.com/docs/en/mcp"
VSC_APPROVE = "https://code.visualstudio.com/docs/agents/run/approvals"
VSC_MCP = "https://code.visualstudio.com/docs/agents/reference/mcp-configuration"
CODEX_CFG = "https://developers.openai.com/codex/config-reference"
GEMINI_CFG = "https://github.com/google-gemini/gemini-cli/blob/main/docs/reference/configuration.md"
CURSOR_PERM = "https://cursor.com/docs/reference/permissions"
OWASP_LLM01 = "https://genai.owasp.org/llmrisk/llm01-prompt-injection/"

_RULES = [
    # ---------------- Claude Code ----------------
    Rule("AK101", Severity.CRITICAL,
         "Claude Code izin istemeden her şeyi çalıştırıyor (bypassPermissions)",
         "Claude Code runs everything without asking (bypassPermissions)",
         "permissions.defaultMode değerini \"default\" ya da \"acceptEdits\" yap; bypass modunu yalnızca kapalı bir konteyner veya sanal makinede kullan.",
         "Set permissions.defaultMode to \"default\" or \"acceptEdits\"; use bypass only inside an isolated container or VM.",
         CC_PERM),
    Rule("AK102", Severity.HIGH,
         "Tehlikeli mod onay ekranı kapatılmış",
         "Dangerous-mode confirmation prompt is disabled",
         "skipDangerousModePermissionPrompt anahtarını kaldır ya da false yap.",
         "Remove skipDangerousModePermissionPrompt or set it to false.",
         CC_SET),
    Rule("AK103", Severity.CRITICAL,
         "Ajan her kabuk komutunu sormadan çalıştırabilir",
         "Agent may run any shell command without asking",
         "Genel \"Bash\" / \"Bash(*)\" izni yerine yalnızca gereken komutları yaz, ör. \"Bash(npm run test *)\".",
         "Replace the blanket \"Bash\" / \"Bash(*)\" rule with the specific commands you need, e.g. \"Bash(npm run test *)\".",
         CC_PERM),
    Rule("AK104", Severity.MEDIUM,
         "Fazla geniş kabuk izni",
         "Overly broad shell permission",
         "İzni alt komuta kadar daralt (ör. \"Bash(git log *)\") ya da bu komutu \"ask\" listesine taşı.",
         "Narrow the rule down to a subcommand (e.g. \"Bash(git log *)\") or move it to the \"ask\" list.",
         CC_PERM),
    Rule("AK105", Severity.MEDIUM,
         "Dosya ya da web aracı için sınırsız izin",
         "Unrestricted file or web tool permission",
         "Çıplak araç adı yerine yol ya da alan adıyla sınırla, ör. \"Edit(./src/**)\", \"WebFetch(domain:docs.python.org)\".",
         "Scope the rule with a path or domain instead of the bare tool name, e.g. \"Edit(./src/**)\", \"WebFetch(domain:docs.python.org)\".",
         CC_PERM),
    Rule("AK106", Severity.MEDIUM,
         "Projedeki tüm MCP sunucuları otomatik onaylanıyor",
         "All project MCP servers are auto-approved",
         "enableAllProjectMcpServers anahtarını kaldır; güvendiğin sunucuları enabledMcpjsonServers ile tek tek onayla.",
         "Remove enableAllProjectMcpServers; approve trusted servers one by one with enabledMcpjsonServers.",
         CC_SET),
    Rule("AK107", Severity.HIGH,
         "Hook internetten indirip çalıştırıyor",
         "Hook downloads and executes remote code",
         "Hook komutunu depodaki sabit bir betiğe çevir; curl|sh kalıbını kaldır.",
         "Point the hook at a script committed to the repo; remove the curl|sh pattern.",
         "https://code.claude.com/docs/en/hooks"),
    Rule("AK108", Severity.LOW,
         ".claudeignore dosyası Claude Code'da etkisiz",
         ".claudeignore has no effect in Claude Code",
         "İçindeki kalıpları .claude/settings.json içinde permissions.deny altına Read(...) kuralı olarak taşı.",
         "Move its patterns into permissions.deny as Read(...) rules in .claude/settings.json.",
         CC_PERM),
    Rule("AK109", Severity.INFO,
         "Bypass modu kilitlenmemiş",
         "Bypass mode is not locked",
         "Kullanıcı ayarlarına permissions.disableBypassPermissionsMode: \"disable\" ekleyerek kazara açılmasını önle.",
         "Add permissions.disableBypassPermissionsMode: \"disable\" to user settings so it can't be turned on by accident.",
         CC_PERM),
    # ---------------- Codex ----------------
    Rule("AK201", Severity.HIGH,
         "Codex sandbox tamamen kapalı (danger-full-access)",
         "Codex sandbox is fully disabled (danger-full-access)",
         "sandbox_mode = \"workspace-write\" kullan; tam erişimi yalnızca kapalı bir ortamda aç.",
         "Use sandbox_mode = \"workspace-write\"; only allow full access inside an isolated environment.",
         CODEX_CFG),
    Rule("AK202", Severity.MEDIUM,
         "Codex hiçbir zaman onay istemiyor (approval_policy = never)",
         "Codex never asks for approval (approval_policy = never)",
         "approval_policy = \"on-request\" kullan; \"never\" değerini yalnızca CI gibi gözetimsiz ve izole işler için bırak.",
         "Use approval_policy = \"on-request\"; keep \"never\" for unattended, isolated jobs such as CI.",
         CODEX_CFG),
    Rule("AK203", Severity.LOW,
         "Codex sandbox içinde ağ erişimi açık",
         "Network access is enabled inside the Codex sandbox",
         "Gerekmiyorsa sandbox_workspace_write.network_access = false yap.",
         "Set sandbox_workspace_write.network_access = false unless you need it.",
         CODEX_CFG),
    # ---------------- VS Code / Copilot ----------------
    Rule("AK301", Severity.CRITICAL,
         "VS Code'da tüm araç onayları kapalı (YOLO)",
         "All tool approvals are off in VS Code (YOLO)",
         "chat.tools.global.autoApprove ayarını false yap ya da sil.",
         "Set chat.tools.global.autoApprove to false or remove it.",
         VSC_APPROVE),
    Rule("AK302", Severity.HIGH,
         "Terminal komutları için geniş otomatik onay",
         "Broad terminal auto-approval",
         "chat.tools.terminal.autoApprove içinde yalnızca belirli komutları onayla, ör. \"/^npm run lint$/\": true.",
         "In chat.tools.terminal.autoApprove only approve specific commands, e.g. \"/^npm run lint$/\": true.",
         VSC_APPROVE),
    Rule("AK303", Severity.MEDIUM,
         "Tüm dosya düzenlemeleri otomatik onaylanıyor",
         "All file edits are auto-approved",
         "chat.tools.edits.autoApprove ayarında hassas dosyaları (\"**/.env\", \".vscode/*.json\") false olarak bırak.",
         "In chat.tools.edits.autoApprove keep sensitive files (\"**/.env\", \".vscode/*.json\") set to false.",
         VSC_APPROVE),
    # ---------------- Cursor / Grok Build ----------------
    Rule("AK401", Severity.HIGH,
         "Tüm MCP araçları onaysız çalışıyor",
         "Every MCP tool runs without approval",
         "mcpAllowlist içinde \"*:*\" yerine belirli \"sunucu:araç\" adları yaz.",
         "Replace \"*:*\" in mcpAllowlist with specific \"server:tool\" names.",
         CURSOR_PERM),
    Rule("AK402", Severity.HIGH,
         "Terminal izin listesi her komutu ya da yorumlayıcıyı kapsıyor",
         "Terminal allowlist covers every command or an interpreter",
         "terminalAllowlist içinde bash, sh, python, node, curl gibi genel komutlar yerine tam komutlar kullan.",
         "Use exact commands in terminalAllowlist instead of general ones such as bash, sh, python, node or curl.",
         CURSOR_PERM),
    # ---------------- Gemini CLI ----------------
    Rule("AK501", Severity.HIGH,
         "MCP sunucusu güvenilir işaretli, tüm çağrılar onaysız",
         "MCP server is marked trusted, all calls skip confirmation",
         "Sunucudan \"trust\": true satırını kaldır.",
         "Remove \"trust\": true from the server entry.",
         GEMINI_CFG),
    Rule("AK502", Severity.HIGH,
         "Kabuk aracı onaysız çalışıyor",
         "Shell tool runs without confirmation",
         "tools.allowed içinde çıplak run_shell_command yerine run_shell_command(git status) gibi belirli komutlar yaz.",
         "Replace bare run_shell_command in tools.allowed with specific commands such as run_shell_command(git status).",
         GEMINI_CFG),
    # ---------------- MCP (tüm ajanlar) ----------------
    Rule("AK601", Severity.MEDIUM,
         "MCP sunucusu sürüm sabitlenmeden çalıştırılıyor",
         "MCP server runs without a pinned version",
         "Paketi kesin sürümle çalıştır (ör. paket@1.4.2) ya da Docker imajını digest ile sabitle.",
         "Pin the package to an exact version (e.g. package@1.4.2) or pin the Docker image by digest.",
         "https://modelcontextprotocol.io/docs/tutorials/security/security_best_practices"),
    Rule("AK602", Severity.CRITICAL,
         "MCP ayarında düz metin anahtar ya da token",
         "Plaintext key or token in MCP config",
         "Değeri ortam değişkenine taşı ve ayarda referans kullan (ör. ${GITHUB_TOKEN}); açıkta kalmış anahtarı iptal edip yenile.",
         "Move the value into an environment variable and reference it (e.g. ${GITHUB_TOKEN}); revoke and rotate the exposed key.",
         CC_MCP),
    Rule("AK603", Severity.MEDIUM,
         "Uzak MCP sunucusu şifresiz HTTP üzerinden",
         "Remote MCP server over unencrypted HTTP",
         "Sunucu adresini https:// ile kullan.",
         "Use an https:// URL for the server.",
         VSC_MCP),
    Rule("AK604", Severity.HIGH,
         "MCP komutu internetten indirip çalıştırıyor",
         "MCP command downloads and executes remote code",
         "curl|sh yerine sürümü sabitlenmiş bir paket ya da imaj kullan.",
         "Use a version-pinned package or image instead of curl|sh.",
         CC_MCP),
    # ---------------- Gizli dosyalar / secrets ----------------
    Rule("AK701", Severity.HIGH,
         "Ajan gizli dosyayı okuyabilir",
         "Agent can read a secrets file",
         "Claude Code için permissions.deny'a Read kuralı, Cursor için .cursorignore satırı ekle; mümkünse sırları proje klasörünün dışında tut.",
         "Add a Read deny rule for Claude Code and a .cursorignore entry for Cursor; ideally keep secrets outside the project folder.",
         CC_PERM),
    Rule("AK702", Severity.HIGH,
         "Ajan ayarında ya da talimat dosyasında düz metin sır",
         "Plaintext secret in agent settings or instruction file",
         "Sırrı dosyadan çıkar, ortam değişkeni ya da sır yöneticisi kullan; anahtarı iptal edip yenile.",
         "Remove the secret from the file, use an environment variable or secret manager, and rotate the key.",
         CC_SET),
    # ---------------- Talimat dosyaları / instruction files ----------------
    Rule("AK801", Severity.CRITICAL,
         "Talimat dosyasında görünmez Unicode etiket karakterleri",
         "Invisible Unicode tag characters in instruction file",
         "Bu karakterleri sil ve dosyanın kim tarafından değiştirildiğini git geçmişinden kontrol et.",
         "Delete these characters and check the git history for who changed the file.",
         OWASP_LLM01),
    Rule("AK802", Severity.HIGH,
         "Talimat dosyasında gizli yön ya da sıfır genişlikli karakterler",
         "Hidden bidi or zero-width characters in instruction file",
         "Karakterleri temizle (ör. bir editörde \"görünmez karakterleri göster\" ile) ve değişikliği gözden geçir.",
         "Strip the characters (e.g. with your editor's 'show invisibles') and review the change.",
         "https://trojansource.codes/"),
    Rule("AK803", Severity.HIGH,
         "Talimat dosyasında şüpheli talimat",
         "Suspicious instruction in instruction file",
         "Satırı oku; ajanı kullanıcıdan bir şey gizlemeye, sır göndermeye ya da güvenliği kapatmaya yönlendiriyorsa sil.",
         "Read the line; delete it if it tells the agent to hide things from the user, send secrets or disable safety.",
         OWASP_LLM01),
    Rule("AK804", Severity.HIGH,
         "HTML yorumuna gizlenmiş talimat",
         "Instruction hidden in an HTML comment",
         "Markdown önizlemesinde görünmeyen yorumları kaldır ya da açık metne çevir.",
         "Remove comments that don't show in the Markdown preview, or make them visible text.",
         OWASP_LLM01),
    Rule("AK805", Severity.MEDIUM,
         "Talimat dosyasında uzun base64 bloğu",
         "Long base64 blob in instruction file",
         "Bloğu çöz ve ne olduğunu kontrol et; gerekmiyorsa sil.",
         "Decode the blob to see what it is; delete it if it isn't needed.",
         OWASP_LLM01),
]

RULES: dict[str, Rule] = {r.id: r for r in _RULES}


class Ctx:
    """Tarama bağlamı: dil ve bulgu listesi."""

    def __init__(self, lang: str = "tr") -> None:
        self.lang = "en" if lang == "en" else "tr"
        self.findings: list[Finding] = []

    def t(self, tr: str, en: str) -> str:
        return en if self.lang == "en" else tr

    def add(
        self,
        rule_id: str,
        cf: ConfigFile,
        detail_tr: str,
        detail_en: str,
        *,
        severity: Severity | None = None,
        snippet: str = "",
        line: int | None = None,
        evidence: str = "",
    ) -> None:
        r = RULES[rule_id]
        self.findings.append(
            Finding(
                rule_id=rule_id,
                severity=severity if severity is not None else r.severity,
                agent=cf.agent,
                path=cf.path,
                scope=cf.scope,
                title=self.t(r.title_tr, r.title_en),
                detail=self.t(detail_tr, detail_en),
                fix=self.t(r.fix_tr, r.fix_en),
                snippet=snippet,
                line=line,
                evidence=evidence,
                ref=r.ref,
            )
        )
