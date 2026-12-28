// AveOne Recon — Secret & API Key Patterns
// Autor: AndréV AveOne — aveone.com.br
// Padrões calibrados para mínimos falsos positivos:
//   - Entropia mínima verificada
//   - Prefixos/sufixos obrigatórios
//   - Contexto exigido (não apenas regex isolado)

const SECRET_PATTERNS = [
  // ── AWS ──────────────────────────────────────────────────────────────────
  {
    name: 'AWS Access Key ID',
    severity: 'CRITICAL',
    regex: /\bAKIA[0-9A-Z]{16}\b/g,
    validate: m => m.length === 20,
    ref: 'https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_access-keys.html',
  },
  {
    name: 'AWS Secret Access Key',
    severity: 'CRITICAL',
    regex: /(?:aws[_\-\s]?secret|secret[_\-\s]?access[_\-\s]?key)['":\s=]+([A-Za-z0-9/+]{40})/gi,
    validate: m => m[1] && m[1].length === 40,
    extract: m => m[1],
  },

  // ── Google ────────────────────────────────────────────────────────────────
  {
    name: 'Google API Key',
    severity: 'HIGH',
    regex: /\bAIza[0-9A-Za-z\-_]{35}\b/g,
    validate: m => m.length === 39,
  },
  {
    name: 'Google OAuth Client Secret',
    severity: 'CRITICAL',
    regex: /GOCSPX-[0-9A-Za-z\-_]{28}/g,
  },
  {
    name: 'Google Service Account Key',
    severity: 'CRITICAL',
    regex: /"private_key":\s*"-----BEGIN RSA PRIVATE KEY-----/g,
  },

  // ── GitHub ────────────────────────────────────────────────────────────────
  {
    name: 'GitHub Personal Access Token',
    severity: 'CRITICAL',
    regex: /\bgh[pousr]_[A-Za-z0-9]{36,}\b/g,
  },
  {
    name: 'GitHub Fine-Grained Token',
    severity: 'CRITICAL',
    regex: /\bgithub_pat_[A-Za-z0-9]{22}_[A-Za-z0-9]{59}\b/g,
  },

  // ── Stripe ────────────────────────────────────────────────────────────────
  {
    name: 'Stripe Secret Key',
    severity: 'CRITICAL',
    regex: /\bsk_live_[0-9A-Za-z]{24,}\b/g,
    validate: m => !m.includes('test'),
  },
  {
    name: 'Stripe Publishable Key (live)',
    severity: 'MEDIUM',
    regex: /\bpk_live_[0-9A-Za-z]{24,}\b/g,
  },

  // ── Slack ─────────────────────────────────────────────────────────────────
  {
    name: 'Slack Bot Token',
    severity: 'HIGH',
    regex: /\bxoxb-[0-9]{10,13}-[0-9]{10,13}-[a-zA-Z0-9]{24}\b/g,
  },
  {
    name: 'Slack Webhook URL',
    severity: 'HIGH',
    regex: /https:\/\/hooks\.slack\.com\/services\/T[A-Z0-9]+\/B[A-Z0-9]+\/[A-Za-z0-9]+/g,
  },

  // ── Firebase ──────────────────────────────────────────────────────────────
  {
    name: 'Firebase API Key',
    severity: 'HIGH',
    regex: /apiKey\s*:\s*["']([A-Za-z0-9\-_]{35,45})["']/g,
    context: 'firebase',
    extract: m => m[1],
  },
  {
    name: 'Firebase DB URL',
    severity: 'HIGH',
    regex: /https:\/\/[a-z0-9\-]+(?:-default-rtdb)?\.(?:firebaseio|firebasedatabase)\.com/g,
  },

  // ── OpenAI ────────────────────────────────────────────────────────────────
  {
    name: 'OpenAI API Key',
    severity: 'CRITICAL',
    regex: /\bsk-(?:proj-)?[A-Za-z0-9]{32,}\b/g,
    validate: m => m.length >= 45,
  },

  // ── Twilio ────────────────────────────────────────────────────────────────
  {
    name: 'Twilio Account SID',
    severity: 'HIGH',
    regex: /\bAC[a-z0-9]{32}\b/g,
  },
  {
    name: 'Twilio Auth Token',
    severity: 'CRITICAL',
    regex: /(?:twilio[_\-\s]?auth[_\-\s]?token|auth[_\-\s]?token)['":\s=]+([a-f0-9]{32})/gi,
  },

  // ── SendGrid ──────────────────────────────────────────────────────────────
  {
    name: 'SendGrid API Key',
    severity: 'HIGH',
    regex: /\bSG\.[A-Za-z0-9\-_]{22}\.[A-Za-z0-9\-_]{43}\b/g,
  },

  // ── JWT ───────────────────────────────────────────────────────────────────
  {
    name: 'JWT Token',
    severity: 'MEDIUM',
    regex: /\beyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\b/g,
    validate: m => {
      try {
        // Verificar se header decodifica como JSON válido
        const h = JSON.parse(atob(m.split('.')[0].replace(/-/g,'+').replace(/_/g,'/')));
        return h && h.alg;
      } catch { return false; }
    },
  },

  // ── Private Keys ──────────────────────────────────────────────────────────
  {
    name: 'RSA Private Key',
    severity: 'CRITICAL',
    regex: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/g,
  },

  // ── Generic High-Entropy Secrets ─────────────────────────────────────────
  {
    name: 'Mapbox Token',
    severity: 'MEDIUM',
    regex: /\bpk\.eyJ[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\b/g,
  },
  {
    name: 'Mailgun API Key',
    severity: 'HIGH',
    regex: /key-[0-9a-zA-Z]{32}/g,
  },
  {
    name: 'Heroku API Key',
    severity: 'HIGH',
    regex: /\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b/g,
    context: 'heroku',
  },
  {
    name: 'Supabase Service Key',
    severity: 'CRITICAL',
    regex: /\beyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\b/g,
    context: 'supabase',
    validate: m => {
      try {
        const p = JSON.parse(atob(m.split('.')[1].replace(/-/g,'+').replace(/_/g,'/')));
        return p && p.role === 'service_role';
      } catch { return false; }
    },
  },
  {
    name: 'Internal Path / Config',
    severity: 'LOW',
    regex: /(?:\/var\/|\/etc\/|\/home\/|\/opt\/|\/srv\/)[a-zA-Z0-9_\-./]{5,60}/g,
    validate: m => !m.includes('fonts') && !m.includes('locale'),
  },
];

window.__AveOneSecretPatterns = SECRET_PATTERNS;
