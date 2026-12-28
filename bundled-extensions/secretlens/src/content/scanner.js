// SecretLens — security token scanner + code formatter
// Runs as a plain content script (no ES module imports)

// ── Token patterns (inlined — content scripts can't use ES module imports) ───

const PATTERNS = [
  { id:'jwt', name:'JWT Token', severity:'high', color:'#e17055',
    regex:/eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g,
    description:'JSON Web Token — carries identity/auth claims',
    tip:'Decode at jwt.io • Check: sensitive claims, alg=none, weak HS256 secret', category:'Authentication' },

  { id:'aws-access-key', name:'AWS Access Key ID', severity:'critical', color:'#d63031',
    regex:/\bAKIA[0-9A-Z]{16}\b/g,
    description:'AWS Access Key ID', tip:'aws sts get-caller-identity --access-key AKIA...', category:'Cloud' },

  { id:'aws-secret', name:'AWS Secret Access Key', severity:'critical', color:'#d63031',
    regex:/(?:aws[_\-. ]?secret|secret[_\-. ]?access[_\-. ]?key)\s*[=:]\s*["']?([A-Za-z0-9/+]{40})/gi,
    captureGroup:1, description:'AWS Secret Access Key',
    tip:'Pair with AKIA key for full API access', category:'Cloud' },

  { id:'stripe-secret-live', name:'Stripe Live Secret Key', severity:'critical', color:'#d63031',
    regex:/\bsk_live_[A-Za-z0-9]{24,}\b/g,
    description:'Stripe LIVE secret key — real money at risk',
    tip:'CRITICAL: Can charge cards, access customer data. Report immediately.', category:'Payments' },

  { id:'stripe-secret-test', name:'Stripe Test Secret Key', severity:'high', color:'#e17055',
    regex:/\bsk_test_[A-Za-z0-9]{24,}\b/g,
    description:'Stripe test secret key', tip:'Look for live key nearby', category:'Payments' },

  { id:'stripe-publishable', name:'Stripe Publishable Key', severity:'info', color:'#74b9ff',
    regex:/\bpk_(live|test)_[A-Za-z0-9]{24,}\b/g,
    description:'Stripe publishable key (public by design)',
    tip:'Confirms Stripe usage — look for nearby secret keys', category:'Payments' },

  { id:'github-pat-classic', name:'GitHub Classic PAT', severity:'critical', color:'#d63031',
    regex:/\bghp_[A-Za-z0-9]{36,}\b/g,
    description:'GitHub Classic Personal Access Token',
    tip:'curl -H "Authorization: Bearer TOKEN" https://api.github.com/user', category:'Code Repository' },

  { id:'github-fine-grained', name:'GitHub Fine-Grained PAT', severity:'critical', color:'#d63031',
    regex:/\bgithub_pat_[A-Za-z0-9_]{82,}\b/g,
    description:'GitHub Fine-Grained Personal Access Token',
    tip:'Scoped PAT — check repos and permissions', category:'Code Repository' },

  { id:'github-oauth', name:'GitHub OAuth Token', severity:'critical', color:'#d63031',
    regex:/\bgho_[A-Za-z0-9]{36,}\b/g,
    description:'GitHub OAuth access token', tip:'Acts on behalf of a real user', category:'Code Repository' },

  { id:'github-actions', name:'GitHub Actions Token', severity:'high', color:'#e17055',
    regex:/\bghs_[A-Za-z0-9]{36,}\b/g,
    description:'GitHub Actions token', tip:'Temporary CI/CD token', category:'Code Repository' },

  { id:'google-api-key', name:'Google API Key', severity:'high', color:'#e17055',
    regex:/\bAIza[0-9A-Za-z\-_]{35}\b/g,
    description:'Google API key — Maps, Firebase, GCP, YouTube',
    tip:'Test enabled APIs: Maps, Places, Firebase, etc.', category:'Cloud' },

  { id:'slack-bot-token', name:'Slack Bot Token', severity:'high', color:'#e17055',
    regex:/\bxoxb-[0-9A-Za-z\-]{24,}\b/g,
    description:'Slack Bot token', tip:'curl -H "Authorization: Bearer TOKEN" https://slack.com/api/auth.test', category:'Communication' },

  { id:'slack-user-token', name:'Slack User Token', severity:'critical', color:'#d63031',
    regex:/\bxoxp-[0-9A-Za-z\-]{24,}\b/g,
    description:'Slack User OAuth token — acts as real user',
    tip:'Full user-level access — can read DMs', category:'Communication' },

  { id:'discord-webhook', name:'Discord Webhook URL', severity:'medium', color:'#fdcb6e',
    regex:/https:\/\/discord(?:app)?\.com\/api\/webhooks\/[0-9]+\/[A-Za-z0-9_\-]+/g,
    description:'Discord webhook URL', tip:'Can send messages / spam channel members', category:'Communication' },

  { id:'discord-bot-token', name:'Discord Bot Token', severity:'critical', color:'#d63031',
    regex:/\b[MN][A-Za-z0-9]{23}\.[\w-]{6}\.[\w-]{27,38}\b/g,
    description:'Discord bot token — full bot control', tip:'Access all guilds the bot is in', category:'Communication' },

  { id:'supabase-url', name:'Supabase Project URL', severity:'info', color:'#74b9ff',
    regex:/https:\/\/[a-z0-9]{20}\.supabase\.co/g,
    description:'Supabase project URL', tip:'GET /rest/v1/ with anon key — check RLS policies', category:'BaaS' },

  { id:'supabase-anon-key', name:'Supabase Anon Key', severity:'medium', color:'#fdcb6e',
    regex:/(?:supabase[_\-.]?anon[_\-.]?key|NEXT_PUBLIC_SUPABASE_ANON_KEY|anon[_\-.]?key)\s*[=:]\s*["']?(eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+)/gi,
    captureGroup:1, description:'Supabase anonymous key',
    tip:'Test RLS: GET /rest/v1/TABLE_NAME with anon key', category:'BaaS' },

  { id:'supabase-service-role', name:'Supabase Service Role Key', severity:'critical', color:'#d63031',
    regex:/(?:service[_\-.]?role|SUPABASE_SERVICE_(?:ROLE_)?KEY)\s*[=:]\s*["']?(eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+)/gi,
    captureGroup:1, description:'Supabase SERVICE ROLE key — bypasses Row Level Security',
    tip:'CRITICAL: Full database access, no RLS restrictions.', category:'BaaS' },

  { id:'supabase-publishable', name:'Supabase Publishable Key', severity:'high', color:'#00b894',
    regex:/\bsb_publishable_[A-Za-z0-9_\-]{20,}\b/g,
    description:'Supabase Publishable Key (2024+) — acesso à BD sem auth',
    tip:'GET /rest/v1/TABLE?select=* com esta key — verificar RLS em todas as tabelas', category:'BaaS' },

  { id:'supabase-secret-key', name:'Supabase Secret Key', severity:'critical', color:'#d63031',
    regex:/\bsb_secret_[A-Za-z0-9_\-]{20,}\b/g,
    description:'Supabase Secret Key — bypassa RLS completamente',
    tip:'CRÍTICO: acesso total à base de dados. Equivalente ao service_role.', category:'BaaS' },

  { id:'aws-temp-key', name:'AWS Temporary Key (STS)', severity:'critical', color:'#d63031',
    regex:/\bASIA[0-9A-Z]{16}\b/g,
    description:'AWS Temporary Access Key (STS) — credencial de sessão temporária',
    tip:'Usa com session token — aws sts get-caller-identity -- pode ter permissões elevadas', category:'Cloud' },

  { id:'stripe-webhook', name:'Stripe Webhook Secret', severity:'high', color:'#e17055',
    regex:/\bwhsec_[A-Za-z0-9]{32,}\b/g,
    description:'Stripe Webhook Signing Secret — forjar eventos Stripe',
    tip:'Permite criar eventos Stripe falsos (payment_intent.succeeded, etc.)', category:'Payments' },

  { id:'github-actions', name:'GitHub Actions Token', severity:'high', color:'#e17055',
    regex:/\bgha_[A-Za-z0-9]{36,}\b/g,
    description:'GitHub Actions token — acesso a workflows e artifacts de CI/CD',
    tip:'Acesso a segredos de CI/CD, artifacts, deploy keys', category:'Code Repository' },

  { id:'docker-pat', name:'Docker Hub PAT', severity:'high', color:'#2496ed',
    regex:/\bdckr_pat_[A-Za-z0-9_]{40,}\b/g,
    description:'Docker Hub Personal Access Token — push/pull imagens privadas',
    tip:'docker login -u USER -p TOKEN — acesso a repositórios privados', category:'DevOps' },

  { id:'shopify-custom-app', name:'Shopify Custom App Token', severity:'critical', color:'#d63031',
    regex:/\bshpca_[A-Za-z0-9_]{32,}\b/g,
    description:'Shopify Custom App token — acesso à loja',
    tip:'Acesso a produtos, encomendas, dados de clientes', category:'E-commerce' },

  { id:'sendgrid', name:'SendGrid API Key', severity:'high', color:'#e17055',
    regex:/\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}\b/g,
    description:'SendGrid API key', tip:'Can send phishing emails from legitimate domain', category:'Email' },

  { id:'mailchimp', name:'Mailchimp API Key', severity:'high', color:'#e17055',
    regex:/\b[0-9a-f]{32}-us[0-9]{1,2}\b/g,
    description:'Mailchimp API key', tip:'Access subscriber lists, PII, send campaigns', category:'Email' },

  { id:'npm-token', name:'npm Access Token', severity:'high', color:'#e17055',
    regex:/\bnpm_[A-Za-z0-9]{36}\b/g,
    description:'npm registry access token', tip:'May allow publishing packages — supply chain risk', category:'Package Registry' },

  { id:'shopify-access-token', name:'Shopify Access Token', severity:'critical', color:'#d63031',
    regex:/\bshpat_[a-fA-F0-9]{32}\b/g,
    description:'Shopify Private App access token', tip:'Full store admin: products, orders, customer PII', category:'E-commerce' },

  { id:'firebase-fcm-key', name:'Firebase FCM Server Key', severity:'high', color:'#e17055',
    regex:/\bAAAA[A-Za-z0-9_\-]{7}:[A-Za-z0-9_\-]{140}\b/g,
    description:'Firebase FCM server key', tip:'Send push notifications to ALL app users', category:'Cloud' },

  { id:'hashicorp-vault', name:'HashiCorp Vault Token', severity:'critical', color:'#d63031',
    regex:/\bs\.[A-Za-z0-9]{24}\b/g,
    description:'HashiCorp Vault service token', tip:'Access all secrets under granted Vault policies', category:'Secrets' },

  { id:'pem-private-key', name:'PEM Private Key', severity:'critical', color:'#d63031',
    regex:/-----BEGIN\s(?:RSA\s|EC\s|DSA\s|OPENSSH\s)?PRIVATE KEY-----/g,
    description:'PEM-encoded private key', tip:'CRITICAL: Decrypt traffic, authenticate as server/user', category:'Cryptographic' },

  { id:'bearer-token', name:'Bearer Token', severity:'high', color:'#e17055',
    regex:/\bBearer\s+([A-Za-z0-9\-._~+\/]{20,})/g,
    captureGroup:1, description:'HTTP Authorization Bearer token in source code',
    tip:'Replay in Burp/curl — test privilege escalation, IDOR, token reuse', category:'Authentication' },

  { id:'basic-auth', name:'HTTP Basic Auth', severity:'critical', color:'#d63031',
    regex:/\bBasic\s+([A-Za-z0-9+\/]{20,}={0,2})\b/g,
    captureGroup:1, description:'HTTP Basic Auth credentials (Base64)',
    tip:'Decode: atob("TOKEN") — reveals username:password', category:'Authentication' },

  { id:'generic-secret', name:'Hardcoded Secret', severity:'high', color:'#e17055',
    regex:/(?:password|passwd|secret|api[_\-. ]?key|client[_\-. ]?secret|auth[_\-. ]?token|access[_\-. ]?token)\s*[:=]\s*["']([^"'\s]{12,})["']/gi,
    captureGroup:1, description:'Hardcoded credential or secret value',
    tip:"Verify it's not a placeholder — test if the credential authenticates", category:'Generic' },

  { id:'hex-secret', name:'Hex-Encoded Secret', severity:'medium', color:'#fdcb6e',
    regex:/(?:secret|key|token|hash|salt|seed)\s*[:=]\s*["']([a-fA-F0-9]{32,64})["']/gi,
    captureGroup:1, description:'Hex-encoded secret or key',
    tip:'May be an API key, HMAC secret, or encryption key', category:'Generic' },
];

const SEVERITY_ORDER = { critical:0, high:1, medium:2, low:3, info:4 };

// ── State ────────────────────────────────────────────────────────────────────

let findings  = [];
let isRawPage = false;

// ── Entry point ───────────────────────────────────────────────────────────────

function init() {
  isRawPage = detectRawPage();

  if (isRawPage) {
    formatRawPage();
  } else {
    scanDOM();
    reportToBackground();
  }
}

// ── Raw page detection ────────────────────────────────────────────────────────

function detectRawPage() {
  // Content-Type based
  const ct = document.contentType || '';
  if (/application\/json|text\/plain|application\/javascript|text\/javascript|text\/css/.test(ct)) return true;

  // URL extension based
  const path = location.pathname.toLowerCase();
  if (/\.(json|js|css|ts|jsx|tsx|mjs|map)$/.test(path)) return true;

  // Browser raw view: entire body is a single <pre> tag
  const body = document.body;
  if (body && body.children.length <= 2) {
    const pre = body.querySelector('pre');
    if (pre && pre.textContent.length > 10) return true;
  }

  return false;
}

// ── Format raw pages (JSON / JS / CSS) ───────────────────────────────────────

function formatRawPage() {
  const pre = document.querySelector('pre') || document.body;
  const raw = pre.textContent || '';

  const path = location.pathname.toLowerCase();
  const ct   = document.contentType || '';

  let formatted = raw;
  let lang      = 'text';

  // Try JSON first
  if (/application\/json/.test(ct) || path.endsWith('.json')) {
    try {
      formatted = JSON.stringify(JSON.parse(raw), null, 2);
      lang = 'json';
    } catch {}
  }

  // CSS
  if (lang === 'text' && (/text\/css/.test(ct) || path.endsWith('.css'))) {
    if (typeof css_beautify === 'function') {
      formatted = css_beautify(raw, { indent_size: 2 });
    }
    lang = 'css';
  }

  // JavaScript (default for .js, .ts, .jsx, .mjs, etc.)
  if (lang === 'text') {
    if (typeof js_beautify === 'function') {
      formatted = js_beautify(raw, {
        indent_size: 2,
        space_in_empty_paren: false,
        jslint_happy: false,
        brace_style: 'collapse',
        keep_array_indentation: false,
        keep_function_indentation: false,
        space_before_conditional: true,
        unescape_strings: false,
        wrap_line_length: 0,
        e4x: false,
        end_with_newline: false,
        comma_first: false,
        operator_position: 'before-newline',
      });
    }
    lang = 'js';
  }

  // Scan the raw content for secrets
  findings = scanText(raw, location.href);
  findings.sort(function(a, b) { return SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity]; });

  // Reporta ao background (popup/badge não recebiam achados de páginas raw — só do scanDOM)
  reportToBackground();

  // Inject formatted page
  buildAndInjectPage(formatted, lang);
}

function applyTokenHighlights(html, hits) {
  // Sort by value length desc — replace longer tokens first to avoid partial matches
  var sorted = hits.slice().sort(function(a, b) { return b.value.length - a.value.length; });
  var marked = new Set();

  sorted.forEach(function(f) {
    if (marked.has(f.value)) return; // already highlighted
    marked.add(f.value);

    var escaped = escHtml(f.value);
    if (!escaped || escaped.length < 6) return;

    // Índice original em `hits` — usado para ligar o <mark> à linha correspondente no painel
    var idx = hits.indexOf(f);

    // Safe regex: escape special regex chars in the value
    var reStr = escaped.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    try {
      var re = new RegExp(reStr, 'g');
      var label = escAttr(f.name + ' — ' + f.severity.toUpperCase());
      var border = {
        critical: '#d63031', high: '#e17055', medium: '#fdcb6e',
        low: '#74b9ff', info: '#74b9ff'
      }[f.severity] || '#e17055';
      var bg = {
        critical: 'rgba(214,48,49,0.25)', high: 'rgba(225,112,85,0.2)',
        medium: 'rgba(253,203,110,0.18)', low: 'rgba(116,185,255,0.15)',
        info: 'rgba(116,185,255,0.1)'
      }[f.severity] || 'rgba(225,112,85,0.2)';

      var replacement = '<mark data-idx="' + idx + '" style="background:' + bg + ';border-bottom:2.5px solid ' + border
        + ';border-radius:3px;padding:0 2px;cursor:pointer" title="🔑 ' + label + ' — clique para ver na lista">' + escaped + '</mark>';
      html = html.replace(re, replacement);
    } catch(e) {}
  });
  return html;
}

function buildAndInjectPage(code, lang) {
  // Map to hljs language id
  var hljsLang = { json:'json', js:'javascript', css:'css', text:'plaintext' }[lang] || 'javascript';
  var highlighted;
  try {
    highlighted = (typeof hljs !== 'undefined')
      ? hljs.highlight(code, { language: hljsLang, ignoreIllegals: true }).value
      : escHtml(code);
  } catch(e) { highlighted = escHtml(code); }

  // Apply inline token highlights on top of syntax coloring
  highlighted = applyTokenHighlights(highlighted, findings);

  // Generate line numbers
  var lineCount = (code.match(/\n/g) || []).length + 1;
  var lineNums  = Array.from({ length: lineCount }, function(_, i) { return i + 1; }).join('\n');

  const secretCount = findings.length;
  const critical    = findings.filter(f => f.severity === 'critical').length;
  const high        = findings.filter(f => f.severity === 'high').length;
  const badgeColor  = critical > 0 ? '#d63031' : high > 0 ? '#e17055' : '#fdcb6e';

  const page = `<!DOCTYPE html>
<html>
<head>
<meta charset="UTF-8">
<title>SecretLens — ${escHtml(location.pathname.split('/').pop())}</title>
<style>
*{box-sizing:border-box;margin:0;padding:0}
body{background:#282c34;color:#abb2bf;font-family:'Consolas','Fira Mono','Courier New',monospace;font-size:13.5px;line-height:1.7;padding:0;margin:0;overflow-x:hidden}

/* ── Toolbar ── */
#sl-toolbar{position:sticky;top:0;z-index:100;display:flex;align-items:center;gap:10px;padding:8px 16px;background:#21252b;border-bottom:1px solid rgba(255,255,255,0.06);font-family:system-ui,sans-serif;font-size:12px}
.tl-logo{color:#e94560;font-weight:700;font-size:13px;letter-spacing:.3px}
.tl-lang{background:#2c313a;color:#abb2bf;padding:2px 9px;border-radius:10px;font-size:11px;text-transform:uppercase;letter-spacing:.5px;border:1px solid rgba(255,255,255,0.08)}
.tl-file{color:#5c6370;flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap;font-size:11px}
.tl-btn{background:transparent;border:1px solid rgba(255,255,255,0.1);color:#abb2bf;padding:4px 11px;border-radius:5px;cursor:pointer;font-size:11px;transition:all .12s}
.tl-btn:hover{border-color:#e94560;color:#fff}
#sl-secret-badge{background:${secretCount > 0 ? badgeColor : '#2c313a'};color:#fff;padding:4px 12px;border-radius:10px;font-size:11px;font-weight:700;cursor:${secretCount > 0 ? 'pointer' : 'default'};border:none;letter-spacing:.2px}
.tl-lines{color:#5c6370;font-size:11px;white-space:nowrap}

/* ── Code layout ── */
#sl-code-wrap{display:flex;padding:12px 0 80px}
#sl-line-nums{flex-shrink:0;text-align:right;padding:0 16px 0 24px;color:#4b5263;user-select:none;border-right:1px solid rgba(255,255,255,0.05);line-height:1.7;font-size:13.5px;min-width:52px;white-space:pre}
#sl-code{flex:1;padding:0 24px;white-space:pre-wrap;word-break:break-word;line-height:1.7}

/* ── highlight.js One Dark Pro theme ── */
.hljs-keyword,.hljs-selector-tag,.hljs-title.function_  {color:#c678dd}
.hljs-string,.hljs-template-literal,.hljs-addition       {color:#98c379}
.hljs-number,.hljs-literal                               {color:#d19a66}
.hljs-comment,.hljs-quote                                {color:#5c6370;font-style:italic}
.hljs-title,.hljs-section                                {color:#61afef;font-weight:bold}
.hljs-title.class_                                       {color:#e6c07b}
.hljs-variable,.hljs-template-variable                   {color:#e06c75}
.hljs-attr,.hljs-attribute                               {color:#e06c75}
.hljs-tag                                                {color:#e06c75}
.hljs-type,.hljs-class                                   {color:#e6c07b}
.hljs-built_in,.hljs-builtin-name                        {color:#e6c07b}
.hljs-regexp                                             {color:#98c379}
.hljs-operator,.hljs-punctuation                         {color:#abb2bf}
.hljs-property                                           {color:#e06c75}
.hljs-meta                                               {color:#61afef}
.hljs-symbol                                             {color:#56b6c2}
.hljs-params                                             {color:#abb2bf}
.hljs-name                                               {color:#e06c75}
/* JSON */
.hljs-attr                                               {color:#e06c75}
/* CSS */
.hljs-selector-class,.hljs-selector-id                  {color:#e06c75}
.hljs-selector-pseudo                                    {color:#56b6c2}
.hljs-important                                          {color:#c678dd}
.hljs-rule                                               {color:#61afef}
.hljs-deletion                                           {color:#e06c75}

/* Secret highlights */
.sl-hl{border-radius:3px;cursor:pointer;padding:0 2px}
.sl-hl-critical{background:rgba(214,48,49,0.3);border-bottom:2px solid #d63031;color:#ff7675}
.sl-hl-high{background:rgba(225,112,85,0.25);border-bottom:2px solid #e17055;color:#fab1a0}
.sl-hl-medium{background:rgba(253,203,110,0.2);border-bottom:2px solid #fdcb6e;color:#ffeaa7}
.sl-hl-info{background:rgba(116,185,255,0.15);border-bottom:2px solid #74b9ff}
.sl-jump-flash{animation:slJumpFlash 1.3s ease-out;box-shadow:0 0 0 4px rgba(233,69,96,.7)}
@keyframes slJumpFlash{0%{box-shadow:0 0 0 6px rgba(233,69,96,.85)}100%{box-shadow:0 0 0 0 rgba(233,69,96,0)}}

/* Panel */
#sl-panel{position:fixed;top:0;right:-420px;width:400px;height:100vh;background:#1a1a2e;border-left:1px solid rgba(255,255,255,0.08);z-index:200;display:flex;flex-direction:column;font-family:system-ui,sans-serif;font-size:13px;color:#eaeaea;box-shadow:-8px 0 32px rgba(0,0,0,0.6);transition:right .25s cubic-bezier(.4,0,.2,1)}
#sl-panel.open{right:0}
.pl-hdr{display:flex;align-items:center;justify-content:space-between;padding:12px 14px;background:#16213e;border-bottom:1px solid rgba(255,255,255,0.08);flex-shrink:0}
.pl-title{display:flex;align-items:center;gap:6px;font-weight:700;font-size:14px;color:#e94560}
.pl-sub{color:#a0a0b0;font-weight:400;font-size:11px;margin-left:4px}
.pl-close{background:transparent;border:1px solid rgba(255,255,255,0.08);color:#eaeaea;width:26px;height:26px;border-radius:6px;cursor:pointer;font-size:12px}
.pl-stats{display:flex;border-bottom:1px solid rgba(255,255,255,0.08);flex-shrink:0}
.pl-stat{flex:1;display:flex;flex-direction:column;align-items:center;padding:8px 4px;background:#16213e;gap:2px}
.pl-stat+.pl-stat{border-left:1px solid rgba(255,255,255,0.06)}
.pl-stat .sn{font-size:18px;font-weight:700;line-height:1}
.pl-stat .sl{font-size:9px;text-transform:uppercase;letter-spacing:.5px;color:#a0a0b0}
.sn-c{color:#d63031}.sn-h{color:#e17055}.sn-m{color:#fdcb6e}.sn-l{color:#74b9ff}.sn-i{color:#636e72}
.pl-list{flex:1;overflow-y:auto;scrollbar-width:thin;scrollbar-color:#0f3460 transparent}
.pl-empty{padding:40px 20px;text-align:center;color:#636e72;font-size:13px}
.pl-row{padding:10px 14px;border-bottom:1px solid rgba(255,255,255,0.04);cursor:pointer}
.pl-row:hover{background:rgba(255,255,255,0.03)}
.pl-top{display:flex;align-items:center;gap:6px}
.pl-name{font-size:12px;font-weight:600;flex:1;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.pl-val{font-family:monospace;font-size:11px;color:#a0a0b0;margin-top:3px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.pl-detail{display:none;padding:10px 14px 12px;background:rgba(0,0,0,0.2);border-bottom:1px solid rgba(255,255,255,0.06)}
.pl-row.exp .pl-detail{display:block}
.pl-dr{display:flex;gap:6px;margin-bottom:5px;font-size:11px}
.pl-dl{color:#636e72;min-width:55px;flex-shrink:0;font-size:10px;text-transform:uppercase;padding-top:1px}
.pl-dv{color:#eaeaea;word-break:break-all;font-family:monospace;font-size:10px}
.pl-tip{margin-top:8px;padding:7px 9px;background:rgba(233,69,96,.1);border-left:3px solid #e94560;border-radius:4px;font-size:11px;color:#dfe6e9;line-height:1.5}
.pl-cp{background:transparent;border:1px solid rgba(255,255,255,.1);color:#a0a0b0;width:22px;height:22px;border-radius:4px;cursor:pointer;font-size:13px}
.pl-cp:hover{border-color:#e94560;color:#fff}
.pl-jump{background:transparent;border:1px solid rgba(255,255,255,.1);color:#a0a0b0;width:22px;height:22px;border-radius:4px;cursor:pointer;font-size:12px}
.pl-jump:hover{border-color:#e94560;color:#fff}
.sev{font-size:9px;font-weight:700;padding:2px 5px;border-radius:8px;text-transform:uppercase;letter-spacing:.4px;flex-shrink:0}
.sev-critical{background:rgba(214,48,49,.2);color:#ff7675;border:1px solid #d63031}
.sev-high{background:rgba(225,112,85,.2);color:#fab1a0;border:1px solid #e17055}
.sev-medium{background:rgba(253,203,110,.2);color:#ffeaa7;border:1px solid #fdcb6e}
.sev-low{background:rgba(116,185,255,.2);color:#74b9ff;border:1px solid #74b9ff}
.sev-info{background:rgba(99,110,114,.2);color:#b2bec3;border:1px solid #636e72}
.pl-ftr{padding:7px 14px;background:#16213e;border-top:1px solid rgba(255,255,255,.06);font-size:10px;color:#636e72;flex-shrink:0}
.act-link{display:inline-block;margin-top:8px;font-size:11px;color:#e94560;text-decoration:none;border:1px solid rgba(233,69,96,.4);padding:3px 8px;border-radius:4px}
</style>
</head>
<body>

<div id="sl-toolbar">
  <span class="tl-logo">🔑 SecretLens</span>
  <span class="tl-lang">${lang}</span>
  <span class="tl-file">${escHtml(location.href)}</span>
  <span class="tl-lines">${lineCount} lines</span>
  <button class="tl-btn" id="btn-copy">⎘ Copy</button>
  <button class="tl-btn" id="btn-original">Original</button>
  <button id="sl-secret-badge">${secretCount > 0 ? `🔴 ${secretCount} secret${secretCount !== 1 ? 's' : ''} found` : '✅ No secrets'}</button>
</div>

<div id="sl-code-wrap">
  <pre id="sl-line-nums">${lineNums}</pre>
  <pre id="sl-code">${highlighted}</pre>
</div>

<div id="sl-panel">
  <div class="pl-hdr">
    <div class="pl-title">🔑 SecretLens <span class="pl-sub">${secretCount} finding${secretCount !== 1 ? 's' : ''}</span></div>
    <button class="pl-close" id="pl-close">✕</button>
  </div>
  <div class="pl-stats" id="pl-stats"></div>
  <div class="pl-list" id="pl-list"></div>
  <div class="pl-ftr">SecretLens • Authorized testing only • by <strong style="color:#e94560">André V</strong> · AveOne</div>
</div>

<script>
(function() {
  var findings = ${JSON.stringify(findings)};
  var rawCode  = ${JSON.stringify(code)};

  // Toolbar buttons
  document.getElementById('btn-copy').addEventListener('click', function() {
    navigator.clipboard.writeText(rawCode).then(function() {
      var btn = document.getElementById('btn-copy');
      btn.textContent = '✓ Copied';
      setTimeout(function() { btn.textContent = '⎘ Copy'; }, 1500);
    });
  });

  document.getElementById('btn-original').addEventListener('click', function() {
    document.getElementById('sl-code').textContent = rawCode;
    document.getElementById('sl-line-nums').style.display = 'none';
  });

  // Pula até o <mark> do segredo no código e destaca-o
  function jumpToSecret(idx) {
    var mark = document.querySelector('#sl-code mark[data-idx="'+idx+'"]');
    if (!mark) return;
    mark.scrollIntoView({ behavior: 'smooth', block: 'center' });
    mark.classList.remove('sl-jump-flash');
    void mark.offsetWidth; // reinicia a animação se já tiver rodado
    mark.classList.add('sl-jump-flash');
    setTimeout(function() { mark.classList.remove('sl-jump-flash'); }, 1300);
  }

  // Secret badge toggle — ao abrir, já leva direto ao primeiro segredo no código
  document.getElementById('sl-secret-badge').addEventListener('click', function() {
    var panel = document.getElementById('sl-panel');
    var wasOpen = panel.classList.contains('open');
    panel.classList.toggle('open');
    if (!wasOpen && findings.length) jumpToSecret(0);
  });

  document.getElementById('pl-close').addEventListener('click', function() {
    document.getElementById('sl-panel').classList.remove('open');
  });

  // Stats
  var counts = { critical:0, high:0, medium:0, low:0, info:0 };
  findings.forEach(function(f) { if (counts[f.severity] !== undefined) counts[f.severity]++; });
  document.getElementById('pl-stats').innerHTML =
    [['critical','c'],['high','h'],['medium','m'],['low','l'],['info','i']].map(function(p) {
      return '<div class="pl-stat"><div class="sn sn-'+p[1]+'">'+counts[p[0]]+'</div><div class="sl">'+p[0]+'</div></div>';
    }).join('');

  // Findings list
  var list = document.getElementById('pl-list');
  if (!findings.length) {
    list.innerHTML = '<div class="pl-empty">No secrets detected in this file</div>';
  } else {
    list.innerHTML = findings.map(function(f, i) {
      var jwtLink = f.patternId === 'jwt'
        ? '<a class="act-link" href="https://jwt.io/#debugger-io?token=' + encodeURIComponent(f.value) + '" target="_blank">Decode at jwt.io →</a>'
        : '';
      return '<div class="pl-row" id="row'+i+'" style="border-left:3px solid '+f.color+'">'
        + '<div class="pl-top">'
        + '<span class="sev sev-'+f.severity+'">'+f.severity+'</span>'
        + '<span class="pl-name">'+esc(f.name)+'</span>'
        + '<button class="pl-jump" data-idx="'+i+'" title="Ir para o código">📍</button>'
        + '<button class="pl-cp" data-v="'+escAttr(f.value)+'" title="Copy value">⎘</button>'
        + '</div>'
        + '<div class="pl-val" title="'+escAttr(f.value)+'">'+esc(f.value)+'</div>'
        + '<div class="pl-detail">'
        + '<div class="pl-dr"><span class="pl-dl">Category</span><span class="pl-dv">'+esc(f.category)+'</span></div>'
        + '<div class="pl-dr"><span class="pl-dl">Full value</span><span class="pl-dv" style="color:#a29bfe">'+esc(f.value)+'</span></div>'
        + '<div class="pl-tip">💡 '+esc(f.tip)+'</div>'
        + jwtLink
        + '</div>'
        + '</div>';
    }).join('');

    // Row click
    list.querySelectorAll('.pl-row').forEach(function(row) {
      row.querySelector('.pl-top').addEventListener('click', function() {
        row.classList.toggle('exp');
      });
    });

    // Copy buttons
    list.querySelectorAll('.pl-cp').forEach(function(btn) {
      btn.addEventListener('click', function(e) {
        e.stopPropagation();
        navigator.clipboard.writeText(btn.dataset.v).then(function() {
          btn.textContent = '✓';
          setTimeout(function() { btn.textContent = '⎘'; }, 1200);
        });
      });
    });

    // Jump-to-code buttons (📍)
    list.querySelectorAll('.pl-jump').forEach(function(btn) {
      btn.addEventListener('click', function(e) {
        e.stopPropagation();
        jumpToSecret(btn.dataset.idx);
      });
    });

    // Clicar num <mark> no código abre o painel e expande o achado correspondente
    document.querySelectorAll('#sl-code mark[data-idx]').forEach(function(m) {
      m.addEventListener('click', function() {
        document.getElementById('sl-panel').classList.add('open');
        var row = document.getElementById('row' + m.dataset.idx);
        if (row) {
          row.classList.add('exp');
          row.scrollIntoView({ behavior: 'smooth', block: 'center' });
        }
      });
    });

    // Auto-open panel if findings exist
    document.getElementById('sl-panel').classList.add('open');
  }

  function esc(s) { return String(s||'').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;'); }
  function escAttr(s) { return String(s||'').replace(/"/g,'&quot;'); }
})();
</script>
</body>
</html>`;

  document.open();
  document.write(page);
  document.close();
}


// ── DOM scanner (regular pages) ───────────────────────────────────────────────

function scanDOM() {
  const sources = [];

  document.querySelectorAll('script:not([src])').forEach(function(s) {
    if (s.textContent.trim()) sources.push({ text: s.textContent, src: 'inline-script' });
  });

  const bodyText = document.body ? document.body.innerText : '';
  if (bodyText.length < 300000) sources.push({ text: bodyText, src: 'page-body' });

  sources.push({ text: document.documentElement.innerHTML.slice(0, 500000), src: 'page-html' });

  // Scan cookies
  try {
    if (document.cookie) sources.push({ text: document.cookie, src: 'cookies' });
  } catch(e) {}

  // Scan localStorage
  try {
    for (var i = 0; i < localStorage.length; i++) {
      var lsKey = localStorage.key(i);
      var lsVal = localStorage.getItem(lsKey);
      if (lsVal) sources.push({ text: lsKey + '=' + lsVal, src: 'localStorage[' + lsKey + ']' });
    }
  } catch(e) {}

  // Scan sessionStorage
  try {
    for (var j = 0; j < sessionStorage.length; j++) {
      var ssKey = sessionStorage.key(j);
      var ssVal = sessionStorage.getItem(ssKey);
      if (ssVal) sources.push({ text: ssKey + '=' + ssVal, src: 'sessionStorage[' + ssKey + ']' });
    }
  } catch(e) {}

  // Scan window object for common secret-like keys
  try {
    var secretKeywords = ['token', 'key', 'secret', 'api', 'auth', 'pass', 'cred', 'jwt', 'bearer'];
    Object.keys(window).forEach(function(k) {
      if (secretKeywords.some(function(kw) { return k.toLowerCase().indexOf(kw) !== -1; })) {
        var val = window[k];
        if (typeof val === 'string' && val.length >= 8 && val.length <= 2000) {
          sources.push({ text: k + '=' + val, src: 'window.' + k });
        }
      }
    });
  } catch(e) {}

  findings = [];
  sources.forEach(function(s) {
    if (!s.text) return;
    scanText(s.text, s.src).forEach(function(hit) {
      if (!findings.some(function(f) { return f.value === hit.value && f.patternId === hit.patternId; })) {
        findings.push(hit);
      }
    });
  });

  findings.sort(function(a, b) { return SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity]; });

  // Async: scan external same-origin scripts
  document.querySelectorAll('script[src]').forEach(function(s) {
    var url = s.src || '';
    if (!url || url.startsWith('chrome-extension') || url.startsWith('moz-extension')) return;
    fetchAndScan(url);
  });
}

function fetchAndScan(url) {
  fetch(url, { credentials: 'omit' }).then(function(r) {
    if (!r.ok) return;
    return r.text();
  }).then(function(text) {
    if (!text) return;
    var hits = scanText(text, url);
    var added = 0;
    hits.forEach(function(hit) {
      if (!findings.some(function(f) { return f.value === hit.value && f.patternId === hit.patternId; })) {
        findings.push(hit);
        added++;
      }
    });
    if (added > 0) {
      findings.sort(function(a, b) { return SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity]; });
      reportToBackground();
    }
  }).catch(function() {});
}

// ── Core token scanner ────────────────────────────────────────────────────────

function scanText(text, source) {
  var hits = [];
  PATTERNS.forEach(function(pattern) {
    var regex = new RegExp(pattern.regex.source, pattern.regex.flags);
    var match;
    while ((match = regex.exec(text)) !== null) {
      var rawValue = pattern.captureGroup ? match[pattern.captureGroup] : match[0];
      if (!rawValue || rawValue.length < 8) continue;

      var start = Math.max(0, match.index - 80);
      var end   = Math.min(text.length, match.index + match[0].length + 80);
      var context = text.slice(start, end).replace(/\s+/g, ' ');

      if (isFalsePositive(rawValue, pattern.id, context)) continue;

      hits.push({
        patternId:   pattern.id,
        name:        pattern.name,
        severity:    pattern.severity,
        color:       pattern.color,
        category:    pattern.category,
        description: pattern.description,
        tip:         pattern.tip,
        value:       rawValue,
        source:      source,
        context:     context,
        redacted:    redact(rawValue),
        timestamp:   Date.now(),
      });
    }
  });
  return hits;
}

// ── Denylist de tokens de exemplo/documentação conhecidos ─────────────────────
var KNOWN_FAKE_TOKENS = [
  // AWS — exemplos oficiais da documentação
  'AKIAIOSFODNN7EXAMPLE', 'AKIAI44QH8DHBEXAMPLE', 'AKIAIOSFODNN7EXAMPLE2',
  'wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY',
  // GitHub — exemplos
  'ghp_XXXX', 'gho_XXXX', 'github_pat_XXXX',
  // Stripe — exemplos
  'sk_live_XXXX', 'sk_test_XXXX', 'pk_live_XXXX', 'pk_test_XXXX',
  // Twilio — exemplos
  'ACfake1234567890abcdefFakeAccountSid',
  // Genéricos
  'EXAMPLEKEY', 'YOUR_SECRET', 'MY_SECRET_KEY', 'SECRET_KEY_HERE',
];

// ── Calcular entropia Shannon (baixa entropia = placeholder/exemplo) ───────────
function shannonEntropy(str) {
  var freq = {};
  for (var i = 0; i < str.length; i++) {
    var c = str[i];
    freq[c] = (freq[c] || 0) + 1;
  }
  var entropy = 0;
  var len = str.length;
  Object.keys(freq).forEach(function(c) {
    var p = freq[c] / len;
    entropy -= p * Math.log2(p);
  });
  return entropy;
}

function isFalsePositive(value, id, context) {
  var upper = value.toUpperCase();

  // 1. Denylist exacta de tokens de documentação conhecidos
  if (KNOWN_FAKE_TOKENS.some(function(t) {
    return upper === t.toUpperCase() || upper.indexOf(t.toUpperCase()) !== -1;
  })) return true;

  // 2. Placeholders genéricos
  var placeholders = [
    'YOUR_KEY','API_KEY_HERE','INSERT_KEY','REPLACE_ME','EXAMPLE',
    'PLACEHOLDER','XXXX','****','<KEY>','<SECRET>','<TOKEN>',
    'CHANGEME','CHANGE_ME','ENTER_KEY','ADD_YOUR','PUT_YOUR',
    'YOUR_API','YOUR_TOKEN','YOUR_SECRET','FAKE','DUMMY','SAMPLE',
    'TEST_KEY','DEMO_KEY','XXXXXXXX','00000000'
  ];
  if (placeholders.some(function(p) { return upper.indexOf(p) !== -1; })) return true;

  // 3. Verificar contexto — se está em ph:, placeholder:, ou dentro de regex
  if (context) {
    // Está dentro de um campo ph: ou placeholder: (exemplos de formulário)
    if (/\bph\s*:\s*['"`]/.test(context) || /\bplaceholder\s*[:=]\s*['"`]/.test(context)) return true;
    // Está dentro de uma regex literal (padrão de deteção, não token real)
    if (/\/[^\/]{0,20}$/.test(context.slice(0, context.indexOf(value))) && /^[^\/]*\/[gim]*/.test(context.slice(context.indexOf(value)))) return true;
    // Está dentro de detect: array (listas de padrões)
    if (/detect\s*:\s*\[/.test(context) || /detectFields\s*:/.test(context)) return true;
    // Está em comentário de código
    if (/^\s*\/\//.test(context) || /^\s*#/.test(context) || /\/\*[\s\S]*$/.test(context)) return true;
  }

  // 4. Entropia — valores reais têm entropia alta (>3.5)
  //    Exceção: tokens com prefixo conhecido (AKIA, ghp_, sk_) são válidos independente
  var hasKnownPrefix = /^(AKIA|ASIA|ghp_|gho_|ghs_|github_pat_|sk_live_|sk_test_|sk-|SG\.|xox[baprs]|npm_|dckr_|glpat-|hvs\.|shpat_|sb_|sk-ant-|sk-proj-|hf_)/i.test(value);
  if (!hasKnownPrefix) {
    var entropy = shannonEntropy(value);
    if (entropy < 3.0 && value.length < 40) return true; // muito repetitivo/previsível
  }

  // 5. JWT — verificar estrutura real (3 partes base64url válidas)
  if (id === 'jwt') {
    var parts = value.split('.');
    if (parts.length !== 3) return true;
    if (parts.some(function(p) { return p.length < 4; })) return true;
    // Verificar se parece header JWT real (começa com eyJhbGci ou eyJ)
    if (!value.startsWith('eyJ')) return true;
  }

  // 6. Generic secret — filtrar prefixos óbvios de não-segredos
  if (id === 'generic-secret') {
    if (/^(test|demo|example|sample|dummy|fake|placeholder|default|null|undefined|true|false|none|empty)/i.test(value)) return true;
    if (/^[a-zA-Z\s]+$/.test(value)) return true; // só letras = provavelmente texto
  }

  // 7. Twilio SID — padrão AC + 32 hex
  if (id === 'twilio-sid') {
    if (!/^AC[0-9a-f]{32}$/i.test(value)) return true;
    if (/fake|example|test|demo/i.test(value)) return true;
  }

  // 7b. HashiCorp Vault legado (prefixo "s.") — a regex /\bs\.[A-Za-z0-9]{24}\b/
  // colide direto com JS minificado: variável de 1 letra "s" + acesso a membro
  // de exatamente 24 chars (ex.: s.fetchSegmentsOnCacheMiss, s.setSDKProcessingMetadata).
  // Token Vault real é aleatório base62 (~16% de chance de cada char ser dígito);
  // um identificador em camelCase não tem dígito quase sempre — usa isso como
  // discriminador em vez de confiar só na entropia (camelCase tem entropia alta
  // o bastante pra passar pelo filtro de entropia normal).
  if (id === 'hashicorp-vault') {
    var vaultBody = value.slice(2); // remove o "s." fixo
    if (!/[0-9]/.test(vaultBody) && /^[a-z][a-zA-Z]*$/.test(vaultBody)) return true;
  }

  // 8. PEM — verificar se tem conteúdo real (não só o header)
  if (id === 'pem-private-key') {
    // Se só encontrou o header sem conteúdo, provavelmente é placeholder/pattern
    if (!context || context.indexOf('MIIE') === -1 && context.indexOf('MIIEo') === -1 &&
        context.indexOf('MIIBo') === -1 && context.indexOf('MHQCAQEEIAzv') === -1) {
      // Não tem corpo de chave PEM real no contexto
      return true;
    }
  }

  return false;
}

function redact(v) {
  if (v.length <= 12) return v.slice(0, 3) + '•'.repeat(v.length - 3);
  return v.slice(0, 6) + '•••••••' + v.slice(-4);
}

// ── Background ────────────────────────────────────────────────────────────────

function reportToBackground() {
  try {
    chrome.runtime.sendMessage({ type: 'SECRETLENS_FINDINGS', url: location.href, findings: findings });
  } catch(e) {}
}

// ── CSS injection ─────────────────────────────────────────────────────────────

function injectStyles() {}

// ── Helpers ───────────────────────────────────────────────────────────────────

function escHtml(s) { return String(s||'').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;'); }
function esc(s)     { return String(s||'').replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;'); }
function escAttr(s) { return String(s||'').replace(/"/g,'&quot;').replace(/'/g,'&#39;'); }
function trunc(s,max){ if (!s||s.length<=max) return s; return '…'+s.slice(-(max-1)); }

// ── Boot ──────────────────────────────────────────────────────────────────────

init();
