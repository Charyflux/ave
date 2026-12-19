const AveSecrets = (() => {
  const SEVERITY_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
  const SEVERITY_COLORS = { critical: "#d63031", high: "#e17055", medium: "#fdcb6e", low: "#74b9ff", info: "#636e72" };
  const PATTERNS = [
    { id: "jwt", name: "JWT Token", severity: "high", regex: /eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g, category: "Authentication", tip: "Decode at jwt.io; check alg=none and weak secrets" },
    { id: "aws-access-key", name: "AWS Access Key ID", severity: "critical", regex: /\bAKIA[0-9A-Z]{16}\b/g, category: "Cloud", tip: "Pair with secret key to exploit AWS account" },
    { id: "aws-secret", name: "AWS Secret Access Key", severity: "critical", regex: /(?:aws[_\-. ]?secret|secret[_\-. ]?access[_\-. ]?key)\s*[=:]\s*["']?([A-Za-z0-9/+]{40})/gi, captureGroup: 1, category: "Cloud", tip: "Full AWS API access when paired with AKIA" },
    { id: "stripe-live", name: "Stripe Live Secret Key", severity: "critical", regex: /\bsk_live_[A-Za-z0-9]{24,}\b/g, category: "Payments", tip: "Real money at risk — charge cards, access customers" },
    { id: "stripe-test", name: "Stripe Test Secret Key", severity: "high", regex: /\bsk_test_[A-Za-z0-9]{24,}\b/g, category: "Payments", tip: "Test environment; live key may be nearby" },
    { id: "stripe-restricted", name: "Stripe Restricted Key", severity: "high", regex: /\brk_(live|test)_[A-Za-z0-9]{24,}\b/g, category: "Payments", tip: "Check permissions in Stripe Dashboard" },
    { id: "stripe-publishable", name: "Stripe Publishable Key", severity: "info", regex: /\bpk_(live|test)_[A-Za-z0-9]{24,}\b/g, category: "Payments", tip: "Public by design; look for secret keys nearby" },
    { id: "github-pat", name: "GitHub Classic PAT", severity: "critical", regex: /\bghp_[A-Za-z0-9]{36,}\b/g, category: "Code Repository", tip: "curl -H Authorization: Bearer TOKEN api.github.com/user" },
    { id: "github-fine", name: "GitHub Fine-Grained PAT", severity: "critical", regex: /\bgithub_pat_[A-Za-z0-9_]{82,}\b/g, category: "Code Repository", tip: "Scoped PAT — check repos and permissions" },
    { id: "github-oauth", name: "GitHub OAuth Token", severity: "critical", regex: /\bgho_[A-Za-z0-9]{36,}\b/g, category: "Code Repository", tip: "Acts on behalf of a user" },
    { id: "github-actions", name: "GitHub Actions Token", severity: "high", regex: /\bghs_[A-Za-z0-9]{36,}\b/g, category: "Code Repository", tip: "Temporary CI/CD token" },
    { id: "google-api-key", name: "Google API Key", severity: "high", regex: /\bAIza[0-9A-Za-z\-_]{35}\b/g, category: "Cloud", tip: "Test enabled APIs: Maps, Firebase, GCP" },
    { id: "slack-bot", name: "Slack Bot Token", severity: "high", regex: /\bxoxb-[0-9A-Za-z\-]{24,}\b/g, category: "Communication", tip: "Can read/write messages and list channels" },
    { id: "slack-user", name: "Slack User Token", severity: "critical", regex: /\bxoxp-[0-9A-Za-z\-]{24,}\b/g, category: "Communication", tip: "Full workspace member access" },
    { id: "slack-workspace", name: "Slack App-Level Token", severity: "high", regex: /\bxapp-[0-9A-Za-z\-]{24,}\b/g, category: "Communication", tip: "Used for Socket Mode events" },
    { id: "discord-webhook", name: "Discord Webhook", severity: "medium", regex: /https:\/\/discord(?:app)?\.com\/api\/webhooks\/[0-9]+\/[A-Za-z0-9_\-]+/g, category: "Communication", tip: "Can send messages to channel" },
    { id: "discord-bot", name: "Discord Bot Token", severity: "critical", regex: /\b[MN][A-Za-z0-9]{23}\.[\w-]{6}\.[\w-]{27,38}\b/g, category: "Communication", tip: "Full bot control across servers" },
    { id: "supabase-url", name: "Supabase URL", severity: "info", regex: /https:\/\/[a-z0-9]{20}\.supabase\.co/g, category: "Backend", tip: "GET /rest/v1/ with anon key; check RLS" },
    { id: "supabase-anon", name: "Supabase Anon Key", severity: "medium", regex: /(?:supabase[_\-.]?anon[_\-.]?key|NEXT_PUBLIC_SUPABASE_ANON_KEY|anon[_\-.]?key)\s*[=:]\s*["']?(eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+)/gi, captureGroup: 1, category: "Backend", tip: "Test Row Level Security" },
    { id: "supabase-service", name: "Supabase Service Role", severity: "critical", regex: /(?:service[_\-.]?role|SUPABASE_SERVICE_(?:ROLE_)?KEY)\s*[=:]\s*["']?(eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+)/gi, captureGroup: 1, category: "Backend", tip: "Bypasses RLS — full database access" },
    { id: "supabase-publishable", name: "Supabase Publishable Key", severity: "high", regex: /\bsb_publishable_[A-Za-z0-9_\-]{20,}\b/g, category: "Backend", tip: "Database access without auth; verify RLS" },
    { id: "supabase-secret", name: "Supabase Secret Key", severity: "critical", regex: /\bsb_secret_[A-Za-z0-9_\-]{20,}\b/g, category: "Backend", tip: "Equivalent to service_role — total DB access" },
    { id: "sendgrid", name: "SendGrid API Key", severity: "high", regex: /\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}\b/g, category: "Email", tip: "Can send phishing emails" },
    { id: "mailchimp", name: "Mailchimp API Key", severity: "high", regex: /\b[0-9a-f]{32}-us[0-9]{1,2}\b/g, category: "Email", tip: "Access subscribers, PII, campaigns" },
    { id: "mailgun", name: "Mailgun API Key", severity: "high", regex: /\bkey-[0-9a-zA-Z]{32}\b/g, category: "Email", tip: "Send/receive emails" },
    { id: "npm-token", name: "npm Access Token", severity: "high", regex: /\bnpm_[A-Za-z0-9]{36}\b/g, category: "Package Registry", tip: "Supply-chain risk if publish enabled" },
    { id: "shopify-access", name: "Shopify Access Token", severity: "critical", regex: /\bshpat_[a-fA-F0-9]{32}\b/g, category: "E-commerce", tip: "Full store admin access" },
    { id: "firebase-fcm", name: "Firebase FCM Key", severity: "high", regex: /\bAAAA[A-Za-z0-9_\-]{7}:[A-Za-z0-9_\-]{140}\b/g, category: "Cloud", tip: "Send push notifications to all users" },
    { id: "vault", name: "HashiCorp Vault Token", severity: "critical", regex: /\bs\.[A-Za-z0-9]{24}\b/g, category: "Secrets", tip: "Access all secrets under policies" },
    { id: "pem-key", name: "PEM Private Key", severity: "critical", regex: /-----BEGIN\s(?:RSA\s|EC\s|DSA\s|OPENSSH\s)?PRIVATE KEY-----/g, category: "Cryptographic", tip: "Decrypt traffic, authenticate as server" },
    { id: "bearer", name: "Bearer Token", severity: "high", regex: /\bBearer\s+([A-Za-z0-9\-._~+\/]{20,})/g, captureGroup: 1, category: "Authentication", tip: "Replay in Burp/curl" },
    { id: "basic-auth", name: "HTTP Basic Auth", severity: "critical", regex: /\bBasic\s+([A-Za-z0-9+\/]{20,}={0,2})\b/g, captureGroup: 1, category: "Authentication", tip: "Base64 — decode with atob()" },
    { id: "generic-secret", name: "Hardcoded Secret", severity: "high", regex: /(?:password|passwd|secret|api[_\-. ]?key|client[_\-. ]?secret|auth[_\-. ]?token|access[_\-. ]?token|private[_\-. ]?key)\s*[:=]\s*["']([^"'\s]{12,})["']/gi, captureGroup: 1, category: "Generic", tip: "Verify it is not a placeholder" },
    { id: "hex-secret", name: "Hex-Encoded Secret", severity: "medium", regex: /(?:secret|key|token|hash|salt|seed)\s*[:=]\s*["']([a-fA-F0-9]{32,64})["']/gi, captureGroup: 1, category: "Generic", tip: "May be API key or HMAC secret" },
    { id: "openai-key", name: "OpenAI API Key", severity: "critical", regex: /\bsk-(?:proj-|[A-Za-z0-9]{2,10}-)?[A-Za-z0-9]{40,60}\b/g, category: "AI", tip: "Costs money per request" },
    { id: "anthropic-key", name: "Anthropic API Key", severity: "critical", regex: /\bsk-ant-(?:api03-)?[A-Za-z0-9_-]{80,120}\b/g, category: "AI", tip: "Claude API access" },
    { id: "huggingface", name: "HuggingFace Token", severity: "high", regex: /\bhf_[A-Za-z0-9]{30,50}\b/g, category: "AI", tip: "Model inference and dataset access" },
    { id: "azure-connection", name: "Azure Connection String", severity: "critical", regex: /DefaultEndpointsProtocol=https?;AccountName=[^;]+;AccountKey=[A-Za-z0-9+/=]{60,}/gi, category: "Cloud", tip: "Full Storage access" },
    { id: "azure-secret", name: "Azure Client Secret", severity: "critical", regex: /(?:client[_-]?secret|AZURE[_-]?SECRET)\s*[=:]\s*["']?([A-Za-z0-9._~-]{34,40})/gi, captureGroup: 1, category: "Cloud", tip: "OAuth2 app impersonation" },
    { id: "gcp-service", name: "GCP Service Account Key", severity: "critical", regex: /"type"\s*:\s*"service_account"[\s\S]{0,500}?"private_key"/g, category: "Cloud", tip: "Full GCP project access" },
  ];
  const FAKE = ["AKIAIOSFODNN7EXAMPLE","EXAMPLEKEY","YOUR_SECRET","YOUR_API_KEY","YOUR_TOKEN","SECRET_KEY_HERE","PLACEHOLDER","XXXX","CHANGEME","DUMMY","SAMPLE","TEST_KEY"];
  function entropy(str) {
    const f = {};
    for (const c of str) f[c] = (f[c] || 0) + 1;
    let e = 0;
    for (const c in f) { const p = f[c] / str.length; e -= p * Math.log2(p); }
    return e;
  }
  function falsePositive(v, id, ctx) {
    const up = v.toUpperCase();
    if (FAKE.some((t) => up.includes(t))) return true;
    const ph = ["YOUR_KEY","API_KEY_HERE","REPLACE_ME","INSERT_KEY","PLACEHOLDER","XXXX","CHANGEME","DUMMY","SAMPLE"];
    if (ph.some((p) => up.includes(p))) return true;
    if (ctx && (/\bph\s*:\s*['"`]|\bplaceholder\s*[:=]\s*['"`]|^\s*\/\//.test(ctx))) return true;
    const prefix = /^(AKIA|ASIA|ghp_|gho_|ghs_|github_pat_|sk_live_|sk_test_|sk-|xox[baprs]|sb_|sk-ant_|sk-proj_|hf_|dapi)/i.test(v);
    if (!prefix && entropy(v) < 3.0 && v.length < 40) return true;
    if (id === "jwt") { const p = v.split("."); if (p.length !== 3 || p.some((x) => x.length < 4) || !v.startsWith("eyJ")) return true; }
    if (id === "generic-secret") { if (/^(test|demo|example|sample|dummy|placeholder|null)/i.test(v) || /^[a-zA-Z\s]+$/.test(v)) return true; }
    if (id === "vault") { const b = v.slice(2); if (!/[0-9]/.test(b) && /^[a-z][a-zA-Z]*$/.test(b)) return true; }
    if (id === "pem-key" && (!ctx || !/MII[BEKo]|MHQCAQEE/.test(ctx))) return true;
    return false;
  }
  function redact(v) { return v.length <= 12 ? v.slice(0, 3) + "•".repeat(Math.max(0, v.length - 3)) : v.slice(0, 6) + "•••••••" + v.slice(-4); }
  function dedupe(hits) {
    const seen = new Set();
    return hits.filter((h) => { const k = h.patternId + "|" + h.value; if (seen.has(k)) return false; seen.add(k); return true; });
  }
  function scanText(text, source = "") {
    if (!text || typeof text !== "string") return [];
    const sample = text.slice(0, 500000);
    const hits = [];
    for (const pat of PATTERNS) {
      const re = new RegExp(pat.regex.source, (pat.regex.flags || "").replace("g", "") + "g");
      let m;
      while ((m = re.exec(sample)) !== null) {
        const raw = pat.captureGroup ? m[pat.captureGroup] : m[0];
        if (!raw || raw.length < 8) continue;
        const ctx = sample.slice(Math.max(0, m.index - 80), Math.min(sample.length, m.index + m[0].length + 80)).replace(/\s+/g, " ");
        if (falsePositive(raw, pat.id, ctx)) continue;
        hits.push({ patternId: pat.id, name: pat.name, severity: pat.severity, color: SEVERITY_COLORS[pat.severity], category: pat.category, tip: pat.tip, value: raw, source, context: ctx, redacted: redact(raw) });
      }
    }
    return dedupe(hits).sort((a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity]);
  }
  function scanSources(sources) {
    const all = [];
    for (const { text, source } of sources || []) {
      if (!text) continue;
      scanText(text, source).forEach((f) => all.push(f));
    }
    return dedupe(all).sort((a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity]);
  }
  function severityLevel(findings) {
    if (findings.some((f) => f.severity === "critical")) return "red";
    if (findings.some((f) => f.severity === "high")) return "yellow";
    if (findings.length) return "gray";
    return "green";
  }
  return { scanText, scanSources, severityLevel, SEVERITY_COLORS, SEVERITY_ORDER };
})();
if (typeof module !== "undefined") module.exports = AveSecrets;
