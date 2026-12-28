// Per-tab findings cache
(() => {
  const _setBadgeText = chrome.action.setBadgeText.bind(chrome.action);
  chrome.action.setBadgeText = (details) => {
    try {
      console.log(
        "__AVE_ALERT__" +
          JSON.stringify({
            tabId:
              details && typeof details.tabId === "number"
                ? details.tabId
                : null,
            text: (details && details.text) || "",
          }),
      );
    } catch {}
    return _setBadgeText(details);
  };
})();
const tabFindings = new Map();

chrome.runtime.onMessage.addListener((msg, sender, reply) => {
  const tabId = sender.tab?.id ?? msg.tabId;

  if (msg.type === 'SECRETLENS_FINDINGS') {
    if (tabId == null) return;
    const prev     = tabFindings.get(tabId) || [];
    const incoming = msg.findings || [];
    tabFindings.set(tabId, incoming);
    updateBadge(tabId, incoming);
    sendNotification(tabId, incoming, prev);
    reply?.({ ok: true });
    return;
  }

  if (msg.type === 'GET_FINDINGS') {
    reply(tabFindings.get(msg.tabId) || []);
    return;
  }

  if (msg.type === 'CLEAR_FINDINGS') {
    tabFindings.delete(msg.tabId);
    chrome.action.setBadgeText({ tabId: msg.tabId, text: '' });
    reply?.({ ok: true });
    return;
  }

  if (msg.type === 'VERIFY_KEY') {
    verifyKey(msg.patternId, msg.value, msg.pairedSecret)
      .then(reply)
      .catch(e => reply({ status: 'error', detail: String((e && e.message) || e) }));
    return true; // mantém o canal aberto p/ resposta assíncrona
  }
});

// Clear findings when tab navigates
chrome.tabs.onUpdated.addListener((tabId, info) => {
  if (info.status === 'loading') {
    tabFindings.delete(tabId);
    chrome.action.setBadgeText({ tabId, text: '' });
  }
});

chrome.tabs.onRemoved.addListener(tabId => tabFindings.delete(tabId));

const SEV_RANK = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };

function sendNotification(tabId, findings, prev) {
  // Só notifica achados novos (não vistos antes)
  const prevVals = new Set(prev.map(f => f.value));
  const newOnes  = findings.filter(f => !prevVals.has(f.value));
  if (!newOnes.length) return;

  // Pega o pior achado novo
  const worst = newOnes.sort((a, b) => (SEV_RANK[b.severity] || 0) - (SEV_RANK[a.severity] || 0))[0];
  const sevLabel = worst.severity.toUpperCase();
  const others   = newOnes.length > 1 ? ` (+${newOnes.length - 1} mais)` : '';

  if (chrome.notifications?.create)
    chrome.notifications.create(`sl_${tabId}_${Date.now()}`, {
      type    : 'basic',
      iconUrl : '../../icons/icon48.png',
      title   : `SecretLens — ${sevLabel} detectado${others}`,
      message : `${worst.name}: ${worst.value.slice(0, 80)}`,
    });
}

function updateBadge(tabId, findings) {
  const critical = findings.filter(f => f.severity === 'critical').length;
  const high     = findings.filter(f => f.severity === 'high').length;
  const n = findings.length;

  if (n === 0) {
    chrome.action.setBadgeText({ tabId, text: '' });
    return;
  }

  chrome.action.setBadgeText({ tabId, text: String(n) });
  chrome.action.setBadgeBackgroundColor({
    tabId,
    color: critical > 0 ? '#d63031' : high > 0 ? '#e17055' : '#fdcb6e',
  });
}

// ════════════════════════════════════════════════════════════════════════════
// ── Verificação AO VIVO de chaves ─────────────────────────────────────────────
// Roda no service worker (não no popup) porque: (1) host_permissions
// <all_urls> dá acesso cross-origin aqui independente do CORS do site de
// origem — o mesmo não vale pra um fetch feito a partir da página; (2) o
// popup fecha a qualquer clique fora dele, o que mataria um fetch em voo.
//
// REGRA DE OURO: só endpoints de IDENTIDADE/LEITURA (whoami, /user, /models,
// GetCallerIdentity, balance...) — nunca uma chamada que crie, altere ou
// apague algo. Resultado é só 3 estados: valid / invalid / unknown (erro de
// rede, rate-limit, ou o endpoint não confirma nem nega com clareza).
// ════════════════════════════════════════════════════════════════════════════

async function verifyKey(patternId, value, pairedSecret) {
  const v = VERIFIERS[patternId];
  if (!v) return { status: 'unsupported' };
  if (!value) return { status: 'error', detail: 'valor vazio' };
  return v(value, pairedSecret);
}

function bearerCheck(url, extraHeaders) {
  return async (value) => {
    const headers = Object.assign({ Authorization: `Bearer ${value}` }, extraHeaders || {});
    const r = await fetch(url, { headers });
    if (r.status === 200) return { status: 'valid', httpStatus: 200 };
    if (r.status === 401 || r.status === 403) return { status: 'invalid', httpStatus: r.status };
    return { status: 'unknown', httpStatus: r.status };
  };
}

function schemeCheck(url, scheme) {
  return async (value) => {
    const r = await fetch(url, { headers: { Authorization: `${scheme} ${value}` } });
    if (r.status === 200) return { status: 'valid', httpStatus: 200 };
    if (r.status === 401 || r.status === 403) return { status: 'invalid', httpStatus: r.status };
    return { status: 'unknown', httpStatus: r.status };
  };
}

async function anthropicCheck(value) {
  const r = await fetch('https://api.anthropic.com/v1/models', {
    headers: { 'x-api-key': value, 'anthropic-version': '2023-06-01' },
  });
  if (r.status === 200) return { status: 'valid', httpStatus: 200 };
  if (r.status === 401) return { status: 'invalid', httpStatus: 401 };
  return { status: 'unknown', httpStatus: r.status };
}

async function githubCheck(token) {
  const r = await fetch('https://api.github.com/user', { headers: { Authorization: `token ${token}` } });
  if (r.status === 200) {
    const j = await r.json().catch(() => null);
    return { status: 'valid', httpStatus: 200, detail: j && j.login ? `user: ${j.login}` : '' };
  }
  if (r.status === 401) return { status: 'invalid', httpStatus: 401 };
  return { status: 'unknown', httpStatus: r.status };
}

async function slackCheck(token) {
  const r = await fetch('https://slack.com/api/auth.test', { headers: { Authorization: `Bearer ${token}` } });
  const j = await r.json().catch(() => null);
  if (j && j.ok === true) return { status: 'valid', httpStatus: 200, detail: j.team ? `team: ${j.team}` : '' };
  if (j && j.ok === false) return { status: 'invalid', httpStatus: r.status, detail: j.error || '' };
  return { status: 'unknown', httpStatus: r.status };
}

async function discordWebhookCheck(url) {
  const r = await fetch(url); // o "valor" do pattern discord-webhook já é a URL completa
  if (r.status === 200) return { status: 'valid', httpStatus: 200 };
  if (r.status === 404) return { status: 'invalid', httpStatus: 404 };
  return { status: 'unknown', httpStatus: r.status };
}

async function telegramCheck(token) {
  const r = await fetch(`https://api.telegram.org/bot${token}/getMe`);
  const j = await r.json().catch(() => null);
  if (j && j.ok === true) {
    return { status: 'valid', httpStatus: 200, detail: j.result && j.result.username ? `@${j.result.username}` : '' };
  }
  return { status: 'invalid', httpStatus: r.status };
}

async function basicCheck(url, user, pass) {
  const r = await fetch(url, { headers: { Authorization: 'Basic ' + btoa(`${user}:${pass}`) } });
  if (r.status === 200) return { status: 'valid', httpStatus: 200 };
  if (r.status === 401) return { status: 'invalid', httpStatus: 401 };
  return { status: 'unknown', httpStatus: r.status };
}

async function mailgunCheck(key) {
  return basicCheck('https://api.mailgun.net/v3/domains', 'api', key);
}

async function mailchimpCheck(key) {
  // O datacenter (ex: "us21") vem embutido no final da própria key.
  const m = /-([a-z]{2,4}\d+)$/i.exec(key);
  if (!m) return { status: 'error', detail: 'key sem sufixo de datacenter (-usXX)' };
  return basicCheck(`https://${m[1]}.api.mailchimp.com/3.0/`, 'anystring', key);
}

async function mapboxCheck(token) {
  const r = await fetch(`https://api.mapbox.com/tokens/v2?access_token=${encodeURIComponent(token)}`);
  if (r.status === 200) return { status: 'valid', httpStatus: 200 };
  if (r.status === 401) return { status: 'invalid', httpStatus: 401 };
  return { status: 'unknown', httpStatus: r.status };
}

// Supabase (anon/publishable/service_role/secret) — todas as variantes usam o
// mesmo endpoint REST raiz, só muda quem autoriza o quê. Precisa da Project
// URL (pattern 'supabase-url') achada no mesmo scan — sem isso não dá pra
// saber em qual projeto testar.
async function supabaseCheck(key, pairedUrl) {
  if (!pairedUrl) return { status: 'error', detail: 'precisa da Supabase Project URL no mesmo scan' };
  const base = pairedUrl.replace(/\/+$/, '');
  const r = await fetch(`${base}/rest/v1/`, {
    headers: { apikey: key, Authorization: `Bearer ${key}` },
  });
  if (r.status === 200) return { status: 'valid', httpStatus: 200 };
  if (r.status === 401) return { status: 'invalid', httpStatus: 401 };
  return { status: 'unknown', httpStatus: r.status };
}

// ── AWS SigV4 (mínimo necessário p/ sts:GetCallerIdentity, só leitura) ───────
const _te = new TextEncoder();

function _toHex(buf) {
  return Array.from(new Uint8Array(buf)).map(b => b.toString(16).padStart(2, '0')).join('');
}

async function _sha256Hex(msg) {
  return _toHex(await crypto.subtle.digest('SHA-256', _te.encode(msg)));
}

async function _hmac(keyBytes, msg) {
  const key = await crypto.subtle.importKey('raw', keyBytes, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return crypto.subtle.sign('HMAC', key, _te.encode(msg));
}

async function awsCheck(accessKey, secretKey) {
  if (!secretKey) {
    return { status: 'error', detail: 'precisa do AWS Secret Key correspondente no mesmo scan' };
  }
  const region = 'us-east-1', service = 'sts', host = 'sts.amazonaws.com';
  const now     = new Date();
  const amzdate = now.toISOString().replace(/[:-]|\.\d{3}/g, ''); // YYYYMMDDTHHMMSSZ
  const date    = amzdate.slice(0, 8);
  const query   = 'Action=GetCallerIdentity&Version=2011-06-15';

  const canonicalHeaders = `host:${host}\nx-amz-date:${amzdate}\n`;
  const signedHeaders    = 'host;x-amz-date';
  const payloadHash      = await _sha256Hex('');
  const canonicalRequest = ['GET', '/', query, canonicalHeaders, signedHeaders, payloadHash].join('\n');
  const credentialScope  = `${date}/${region}/${service}/aws4_request`;
  const stringToSign     = ['AWS4-HMAC-SHA256', amzdate, credentialScope, await _sha256Hex(canonicalRequest)].join('\n');

  let key = _te.encode('AWS4' + secretKey);
  key = await _hmac(key, date);
  key = await _hmac(key, region);
  key = await _hmac(key, service);
  key = await _hmac(key, 'aws4_request');
  const signature = _toHex(await _hmac(key, stringToSign));

  const authHeader = `AWS4-HMAC-SHA256 Credential=${accessKey}/${credentialScope}, SignedHeaders=${signedHeaders}, Signature=${signature}`;

  const r = await fetch(`https://${host}/?${query}`, { headers: { 'x-amz-date': amzdate, Authorization: authHeader } });
  const text = await r.text().catch(() => '');
  if (r.status === 200) {
    const arn = /<Arn>([^<]+)<\/Arn>/.exec(text);
    return { status: 'valid', httpStatus: 200, detail: arn ? arn[1] : '' };
  }
  if (r.status === 403) return { status: 'invalid', httpStatus: 403 };
  return { status: 'unknown', httpStatus: r.status };
}

// ── Registro: patternId → verificador. IDs fora daqui caem no fallback
// "copiar curl" do popup (o verify ao vivo é opt-in, só p/ chamadas seguras
// e bem entendidas — nunca um "melhor esforço" arriscado). ──────────────────
const VERIFIERS = {
  'github-pat-classic':    githubCheck,
  'github-fine-grained':   githubCheck,
  'github-oauth':          githubCheck,
  'github-actions':        githubCheck,
  'openai-key':            bearerCheck('https://api.openai.com/v1/models'),
  'anthropic-key':         anthropicCheck,
  'stripe-secret-live':    bearerCheck('https://api.stripe.com/v1/balance'),
  'stripe-secret-test':    bearerCheck('https://api.stripe.com/v1/balance'),
  'sendgrid':              bearerCheck('https://api.sendgrid.com/v3/user/profile'),
  'npm-token':             bearerCheck('https://registry.npmjs.org/-/whoami'),
  'huggingface-token':     bearerCheck('https://huggingface.co/api/whoami-v2'),
  'heroku-api-key':        bearerCheck('https://api.heroku.com/account', { Accept: 'application/vnd.heroku+json; version=3' }),
  'netlify-token':         bearerCheck('https://api.netlify.com/api/v1/user'),
  'vercel-token':          bearerCheck('https://api.vercel.com/v2/user'),
  'notion-secret':         bearerCheck('https://api.notion.com/v1/users/me', { 'Notion-Version': '2022-06-28' }),
  'slack-bot-token':       slackCheck,
  'slack-user-token':      slackCheck,
  'discord-bot-token':     schemeCheck('https://discord.com/api/v10/users/@me', 'Bot'),
  'discord-webhook':       discordWebhookCheck,
  'telegram-bot-token':    telegramCheck,
  'mailgun':               mailgunCheck,
  'mailchimp':             mailchimpCheck,
  'mapbox-secret-token':   mapboxCheck,
  'aws-access-key':        awsCheck,
  'supabase-publishable':  supabaseCheck,
  'supabase-anon-key':     supabaseCheck,
  'supabase-service-role': supabaseCheck,
  'supabase-secret-key':   supabaseCheck,
};
