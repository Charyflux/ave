// Token detection patterns for SecretLens
// Each pattern has: id, name, severity, color, regex, description, tip, category

export const PATTERNS = [
  // ─── JWT ───────────────────────────────────────────────────────────────────
  {
    id: 'jwt',
    name: 'JWT Token',
    severity: 'high',
    color: '#e17055',
    regex: /eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g,
    description: 'JSON Web Token — carries identity/auth claims',
    tip: 'Decode at jwt.io • Check: sensitive claims, alg=none, weak HS256 secret, expired but accepted',
    category: 'Authentication',
  },

  // ─── AWS ───────────────────────────────────────────────────────────────────
  {
    id: 'aws-access-key',
    name: 'AWS Access Key ID',
    severity: 'critical',
    color: '#d63031',
    regex: /\bAKIA[0-9A-Z]{16}\b/g,
    description: 'AWS Access Key ID (needs secret key to exploit)',
    tip: 'Search same file for secret key • aws sts get-caller-identity --access-key AKIA...',
    category: 'Cloud',
  },
  {
    id: 'aws-secret',
    name: 'AWS Secret Access Key',
    severity: 'critical',
    color: '#d63031',
    regex: /(?:aws[_\-. ]?secret|secret[_\-. ]?access[_\-. ]?key)\s*[=:]\s*["']?([A-Za-z0-9/+]{40})/gi,
    captureGroup: 1,
    description: 'AWS Secret Access Key — full API access with AKIA key',
    tip: 'Pair with AKIA key • aws iam list-attached-user-policies',
    category: 'Cloud',
  },

  // ─── Stripe ────────────────────────────────────────────────────────────────
  {
    id: 'stripe-secret-live',
    name: 'Stripe Live Secret Key',
    severity: 'critical',
    color: '#d63031',
    regex: /\bsk_live_[A-Za-z0-9]{24,}\b/g,
    description: 'Stripe LIVE secret key — real money at risk',
    tip: 'CRITICAL: Can charge cards, issue refunds, access customer data. Report immediately.',
    category: 'Payments',
  },
  {
    id: 'stripe-secret-test',
    name: 'Stripe Test Secret Key',
    severity: 'high',
    color: '#e17055',
    regex: /\bsk_test_[A-Za-z0-9]{24,}\b/g,
    description: 'Stripe test secret key — test environment access',
    tip: 'Indicates Stripe usage, may have live key nearby',
    category: 'Payments',
  },
  {
    id: 'stripe-restricted',
    name: 'Stripe Restricted Key',
    severity: 'high',
    color: '#e17055',
    regex: /\brk_(live|test)_[A-Za-z0-9]{24,}\b/g,
    description: 'Stripe restricted API key',
    tip: 'Check granted permissions via Stripe Dashboard',
    category: 'Payments',
  },
  {
    id: 'stripe-publishable',
    name: 'Stripe Publishable Key',
    severity: 'info',
    color: '#74b9ff',
    regex: /\bpk_(live|test)_[A-Za-z0-9]{24,}\b/g,
    description: 'Stripe publishable key (intended to be public)',
    tip: 'Public by design — confirms Stripe usage, look for nearby secret keys',
    category: 'Payments',
  },

  // ─── GitHub ────────────────────────────────────────────────────────────────
  {
    id: 'github-pat-classic',
    name: 'GitHub Classic PAT',
    severity: 'critical',
    color: '#d63031',
    regex: /\bghp_[A-Za-z0-9]{36,}\b/g,
    description: 'GitHub Classic Personal Access Token',
    tip: 'curl -H "Authorization: Bearer TOKEN" https://api.github.com/user • Check repo+org scopes',
    category: 'Code Repository',
  },
  {
    id: 'github-fine-grained',
    name: 'GitHub Fine-Grained PAT',
    severity: 'critical',
    color: '#d63031',
    regex: /\bgithub_pat_[A-Za-z0-9_]{82,}\b/g,
    description: 'GitHub Fine-Grained Personal Access Token',
    tip: 'Newer PAT format — check which repos and permissions are scoped',
    category: 'Code Repository',
  },
  {
    id: 'github-oauth',
    name: 'GitHub OAuth Token',
    severity: 'critical',
    color: '#d63031',
    regex: /\bgho_[A-Za-z0-9]{36,}\b/g,
    description: 'GitHub OAuth access token',
    tip: 'Acts on behalf of a user — scope depends on OAuth app authorization',
    category: 'Code Repository',
  },
  {
    id: 'github-actions',
    name: 'GitHub Actions Token',
    severity: 'high',
    color: '#e17055',
    regex: /\bghs_[A-Za-z0-9]{36,}\b/g,
    description: 'GitHub Actions installation token',
    tip: 'Temporary CI/CD token — check expiry, may access secrets/artifacts',
    category: 'Code Repository',
  },

  // ─── Google / GCP ──────────────────────────────────────────────────────────
  {
    id: 'google-api-key',
    name: 'Google API Key',
    severity: 'high',
    color: '#e17055',
    regex: /\bAIza[0-9A-Za-z\-_]{35}\b/g,
    description: 'Google API key — Maps, Firebase, GCP, YouTube, etc.',
    tip: 'Test: curl "https://maps.googleapis.com/maps/api/geocode/json?address=test&key=KEY" • Check all enabled APIs',
    category: 'Cloud',
  },

  // ─── Slack ─────────────────────────────────────────────────────────────────
  {
    id: 'slack-bot-token',
    name: 'Slack Bot Token',
    severity: 'high',
    color: '#e17055',
    regex: /\bxoxb-[0-9A-Za-z\-]{24,}\b/g,
    description: 'Slack Bot token — read/write messages, list channels/users',
    tip: 'curl -H "Authorization: Bearer TOKEN" https://slack.com/api/auth.test',
    category: 'Communication',
  },
  {
    id: 'slack-user-token',
    name: 'Slack User Token',
    severity: 'critical',
    color: '#d63031',
    regex: /\bxoxp-[0-9A-Za-z\-]{24,}\b/g,
    description: 'Slack User OAuth token — acts as a real workspace member',
    tip: 'Full user-level access — can read DMs, post as user, export data',
    category: 'Communication',
  },
  {
    id: 'slack-workspace-token',
    name: 'Slack App-Level Token',
    severity: 'high',
    color: '#e17055',
    regex: /\bxapp-[0-9A-Za-z\-]{24,}\b/g,
    description: 'Slack App-Level token — WebSocket connections',
    tip: 'Used for Socket Mode — can intercept all app events',
    category: 'Communication',
  },

  // ─── Discord ───────────────────────────────────────────────────────────────
  {
    id: 'discord-webhook',
    name: 'Discord Webhook URL',
    severity: 'medium',
    color: '#fdcb6e',
    regex: /https:\/\/discord(?:app)?\.com\/api\/webhooks\/[0-9]+\/[A-Za-z0-9_\-]+/g,
    description: 'Discord webhook — can send messages to channel',
    tip: 'Can spam/phish Discord server members. POST messages to impersonate app',
    category: 'Communication',
  },
  {
    id: 'discord-bot-token',
    name: 'Discord Bot Token',
    severity: 'critical',
    color: '#d63031',
    regex: /\b[MN][A-Za-z0-9]{23}\.[\w-]{6}\.[\w-]{27,38}\b/g,
    description: 'Discord bot token — full bot control across all servers',
    tip: 'Access all guilds the bot is in, read messages, moderate users',
    category: 'Communication',
  },

  // ─── Supabase ──────────────────────────────────────────────────────────────
  {
    id: 'supabase-url',
    name: 'Supabase Project URL',
    severity: 'info',
    color: '#74b9ff',
    regex: /https:\/\/[a-z0-9]{20}\.supabase\.co/g,
    description: 'Supabase project URL — reveals project reference ID',
    tip: 'Enumerate schema: GET /rest/v1/ with anon key • Check RLS policies',
    category: 'Backend as a Service',
  },
  {
    id: 'supabase-anon-key',
    name: 'Supabase Anon Key',
    severity: 'medium',
    color: '#fdcb6e',
    regex: /(?:supabase[_\-.]?anon[_\-.]?key|NEXT_PUBLIC_SUPABASE_ANON_KEY|anon[_\-.]?key)\s*[=:]\s*["']?(eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+)/gi,
    captureGroup: 1,
    description: 'Supabase anonymous key — public but reveals schema',
    tip: 'Test RLS: GET /rest/v1/TABLE_NAME with anon key — check if data is exposed',
    category: 'Backend as a Service',
  },
  {
    id: 'supabase-publishable',
    name: 'Supabase Publishable Key',
    severity: 'high',
    color: '#00b894',
    regex: /\bsb_publishable_[A-Za-z0-9_\-]{20,}\b/g,
    description: 'Supabase Publishable Key (formato 2024+) — acesso à base de dados sem autenticação',
    tip: 'GET /rest/v1/TABLE?select=* — verifique RLS em todas as tabelas. Teste INSERT/DELETE.',
    category: 'Backend as a Service',
  },
  {
    id: 'supabase-secret-key',
    name: 'Supabase Secret Key',
    severity: 'critical',
    color: '#d63031',
    regex: /\bsb_secret_[A-Za-z0-9_\-]{20,}\b/g,
    description: 'Supabase Secret Key — bypasses Row Level Security completamente',
    tip: 'CRÍTICO: acesso total à base de dados sem RLS. Equivalente ao service_role.',
    category: 'Backend as a Service',
  },
  {
    id: 'supabase-service-role',
    name: 'Supabase Service Role Key',
    severity: 'critical',
    color: '#d63031',
    regex: /(?:service[_\-.]?role|SUPABASE_SERVICE_(?:ROLE_)?KEY)\s*[=:]\s*["']?(eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+)/gi,
    captureGroup: 1,
    description: 'Supabase SERVICE ROLE key — bypasses Row Level Security',
    tip: 'CRITICAL: Full database access, no RLS. Direct read/write to all tables.',
    category: 'Backend as a Service',
  },

  // ─── Email services ────────────────────────────────────────────────────────
  {
    id: 'sendgrid',
    name: 'SendGrid API Key',
    severity: 'high',
    color: '#e17055',
    regex: /\bSG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43}\b/g,
    description: 'SendGrid API key — send email from verified domains',
    tip: 'Can send phishing emails appearing as legitimate — check send/read scope',
    category: 'Email',
  },
  {
    id: 'mailchimp',
    name: 'Mailchimp API Key',
    severity: 'high',
    color: '#e17055',
    regex: /\b[0-9a-f]{32}-us[0-9]{1,2}\b/g,
    description: 'Mailchimp API key',
    tip: 'Access subscriber lists, PII, send campaigns — full email marketing access',
    category: 'Email',
  },
  {
    id: 'mailgun',
    name: 'Mailgun API Key',
    severity: 'high',
    color: '#e17055',
    regex: /\bkey-[0-9a-zA-Z]{32}\b/g,
    description: 'Mailgun API key',
    tip: 'Send/receive emails, access domain DNS settings',
    category: 'Email',
  },

  // ─── npm / package registry ────────────────────────────────────────────────
  {
    id: 'npm-token',
    name: 'npm Access Token',
    severity: 'high',
    color: '#e17055',
    regex: /\bnpm_[A-Za-z0-9]{36}\b/g,
    description: 'npm registry access token',
    tip: 'May allow publishing packages — supply chain attack vector',
    category: 'Package Registry',
  },

  // ─── Shopify ───────────────────────────────────────────────────────────────
  {
    id: 'shopify-access-token',
    name: 'Shopify Access Token',
    severity: 'critical',
    color: '#d63031',
    regex: /\bshpat_[a-fA-F0-9]{32}\b/g,
    description: 'Shopify Private App access token',
    tip: 'Full store admin: products, orders, customer PII, financials',
    category: 'E-commerce',
  },
  {
    id: 'shopify-shared-secret',
    name: 'Shopify Shared Secret',
    severity: 'high',
    color: '#e17055',
    regex: /\bshpss_[a-fA-F0-9]{32}\b/g,
    description: 'Shopify webhook shared secret',
    tip: 'Can forge Shopify webhook events to bypass validation',
    category: 'E-commerce',
  },

  // ─── Twilio ────────────────────────────────────────────────────────────────
  {
    id: 'twilio-sid',
    name: 'Twilio Account SID',
    severity: 'medium',
    color: '#fdcb6e',
    regex: /\bAC[a-z0-9]{32}\b/g,
    description: 'Twilio Account SID',
    tip: 'Pair with auth token: curl -u "ACSID:AUTH_TOKEN" https://api.twilio.com/2010-04-01/Accounts',
    category: 'Communication',
  },

  // ─── Firebase ──────────────────────────────────────────────────────────────
  {
    id: 'firebase-fcm-key',
    name: 'Firebase FCM Server Key',
    severity: 'high',
    color: '#e17055',
    regex: /\bAAAA[A-Za-z0-9_\-]{7}:[A-Za-z0-9_\-]{140}\b/g,
    description: 'Firebase Cloud Messaging (legacy) server key',
    tip: 'Send push notifications to ALL users of the app',
    category: 'Cloud',
  },

  // ─── Vault / secrets managers ──────────────────────────────────────────────
  {
    id: 'hashicorp-vault',
    name: 'HashiCorp Vault Token',
    severity: 'critical',
    color: '#d63031',
    regex: /\bs\.[A-Za-z0-9]{24}\b/g,
    description: 'HashiCorp Vault service token',
    tip: 'Access all secrets under granted policies in Vault',
    category: 'Secrets Management',
  },

  // ─── PEM keys ──────────────────────────────────────────────────────────────
  {
    id: 'pem-private-key',
    name: 'PEM Private Key',
    severity: 'critical',
    color: '#d63031',
    regex: /-----BEGIN\s(?:RSA\s|EC\s|DSA\s|OPENSSH\s)?PRIVATE KEY-----/g,
    description: 'PEM-encoded private key',
    tip: 'CRITICAL: Decrypt traffic, sign code, authenticate as server/user. Collect full key block.',
    category: 'Cryptographic',
  },

  // ─── HTTP Auth ─────────────────────────────────────────────────────────────
  {
    id: 'bearer-token',
    name: 'Bearer Token',
    severity: 'high',
    color: '#e17055',
    regex: /\bBearer\s+([A-Za-z0-9\-._~+\/]{20,})/g,
    captureGroup: 1,
    description: 'HTTP Authorization Bearer token in source code',
    tip: 'Replay in Burp/curl — test for privilege escalation, IDOR, token reuse',
    category: 'Authentication',
  },
  {
    id: 'basic-auth',
    name: 'HTTP Basic Auth Credentials',
    severity: 'critical',
    color: '#d63031',
    regex: /\bBasic\s+([A-Za-z0-9+\/]{20,}={0,2})\b/g,
    captureGroup: 1,
    description: 'HTTP Basic Auth credentials (Base64 encoded)',
    tip: 'Decode: atob("TOKEN") — reveals username:password pair',
    category: 'Authentication',
  },

  // ─── Generic hardcoded secrets ─────────────────────────────────────────────
  {
    id: 'generic-secret',
    name: 'Hardcoded Secret',
    severity: 'high',
    color: '#e17055',
    regex: /(?:password|passwd|secret|api[_\-. ]?key|client[_\-. ]?secret|auth[_\-. ]?token|access[_\-. ]?token|private[_\-. ]?key)\s*[:=]\s*["']([^"'\s]{12,}["'])/gi,
    captureGroup: 1,
    description: 'Hardcoded credential or secret value',
    tip: 'Verify it\'s not a placeholder — test if the credential authenticates',
    category: 'Generic Secrets',
  },
  {
    id: 'hex-secret',
    name: 'Hex-Encoded Key/Secret',
    severity: 'medium',
    color: '#fdcb6e',
    regex: /(?:secret|key|token|hash|salt|seed)\s*[:=]\s*["']([a-fA-F0-9]{32,64})["']/gi,
    captureGroup: 1,
    description: 'Hex-encoded secret, key, or HMAC value',
    tip: 'May be an API key, HMAC secret, or symmetric encryption key',
    category: 'Generic Secrets',
  },

  // ─── OpenAI ────────────────────────────────────────────────────────────────
  {
    id: 'openai-key',
    name: 'OpenAI API Key',
    severity: 'critical',
    color: '#d63031',
    regex: /\bsk-(?:proj-|[A-Za-z0-9]{2,10}-)?[A-Za-z0-9]{40,60}\b/g,
    description: 'OpenAI API key — access to GPT-4, DALL-E, Whisper APIs',
    tip: 'Validate: curl https://api.openai.com/v1/models -H "Authorization: Bearer KEY" — costs money per request',
    category: 'AI / ML',
  },

  // ─── Anthropic ─────────────────────────────────────────────────────────────
  {
    id: 'anthropic-key',
    name: 'Anthropic API Key',
    severity: 'critical',
    color: '#d63031',
    regex: /\bsk-ant-(?:api03-)?[A-Za-z0-9_-]{80,120}\b/g,
    description: 'Anthropic Claude API key',
    tip: 'Validate: curl https://api.anthropic.com/v1/messages -H "x-api-key: KEY"',
    category: 'AI / ML',
  },

  // ─── HuggingFace ───────────────────────────────────────────────────────────
  {
    id: 'huggingface-token',
    name: 'HuggingFace Token',
    severity: 'high',
    color: '#e17055',
    regex: /\bhf_[A-Za-z0-9]{30,50}\b/g,
    description: 'HuggingFace API token — model inference, dataset access',
    tip: 'curl https://huggingface.co/api/whoami -H "Authorization: Bearer TOKEN"',
    category: 'AI / ML',
  },

  // ─── Azure ─────────────────────────────────────────────────────────────────
  {
    id: 'azure-connection-string',
    name: 'Azure Connection String',
    severity: 'critical',
    color: '#d63031',
    regex: /DefaultEndpointsProtocol=https?;AccountName=[^;]+;AccountKey=[A-Za-z0-9+/=]{60,}/gi,
    description: 'Azure Storage connection string — full read/write access to blobs, queues, tables',
    tip: 'az storage blob list --connection-string "STRING" — can expose all stored data',
    category: 'Cloud',
  },
  {
    id: 'azure-client-secret',
    name: 'Azure Client Secret',
    severity: 'critical',
    color: '#d63031',
    regex: /(?:client[_-]?secret|AZURE[_-]?SECRET)\s*[=:]\s*["']?([A-Za-z0-9._~-]{34,40})/gi,
    captureGroup: 1,
    description: 'Azure AD client secret — OAuth2 app impersonation',
    tip: 'Get token: POST https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token',
    category: 'Cloud',
  },

  // ─── GCP ───────────────────────────────────────────────────────────────────
  {
    id: 'gcp-service-account',
    name: 'GCP Service Account Key',
    severity: 'critical',
    color: '#d63031',
    regex: /"type"\s*:\s*"service_account"[\s\S]{0,500}?"private_key"/g,
    description: 'Google Cloud service account JSON key — full GCP API access',
    tip: 'gcloud auth activate-service-account --key-file=key.json → full project access',
    category: 'Cloud',
  },

  // ─── Telegram ──────────────────────────────────────────────────────────────
  {
    id: 'telegram-bot-token',
    name: 'Telegram Bot Token',
    severity: 'high',
    color: '#e17055',
    regex: /\b[0-9]{8,12}:[A-Za-z0-9_-]{35}\b/g,
    description: 'Telegram Bot API token — send messages, access chats',
    tip: 'curl https://api.telegram.org/botTOKEN/getMe — confirms validity',
    category: 'Communication',
  },

  // ─── Cloudinary ────────────────────────────────────────────────────────────
  {
    id: 'cloudinary-url',
    name: 'Cloudinary URL',
    severity: 'high',
    color: '#e17055',
    regex: /cloudinary:\/\/[0-9]+:[A-Za-z0-9_-]+@[a-z0-9]+/gi,
    description: 'Cloudinary credentials — upload/delete media assets',
    tip: 'Full media library access including private assets',
    category: 'Media',
  },

  // ─── Algolia ───────────────────────────────────────────────────────────────
  {
    id: 'algolia-admin-key',
    name: 'Algolia Admin API Key',
    severity: 'critical',
    color: '#d63031',
    regex: /(?:algolia[_-]?admin|ALGOLIA[_-]?ADMIN)[_-]?(?:api[_-]?)?key\s*[=:]\s*["']?([A-Za-z0-9]{32})/gi,
    captureGroup: 1,
    description: 'Algolia Admin key — full index management, data access',
    tip: 'curl -H "X-Algolia-API-Key: KEY" https://APP_ID.algolia.net/1/indexes',
    category: 'Search',
  },

  // ─── Heroku ────────────────────────────────────────────────────────────────
  {
    id: 'heroku-api-key',
    name: 'Heroku API Key',
    severity: 'high',
    color: '#e17055',
    regex: /(?:heroku[_-]?api[_-]?key|HEROKU[_-]?API[_-]?KEY)\s*[=:]\s*["']?([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})/gi,
    captureGroup: 1,
    description: 'Heroku API key — deploy apps, access dynos and env vars',
    tip: 'heroku auth:token → heroku apps --all — can expose other secrets in config vars',
    category: 'Cloud',
  },

  // ─── Netlify ───────────────────────────────────────────────────────────────
  {
    id: 'netlify-token',
    name: 'Netlify Access Token',
    severity: 'high',
    color: '#e17055',
    regex: /(?:netlify[_-]?(?:access[_-]?)?token|NETLIFY[_-]?TOKEN)\s*[=:]\s*["']?([A-Za-z0-9_-]{40,50})/gi,
    captureGroup: 1,
    description: 'Netlify personal access token — deploy sites, manage env vars',
    tip: 'curl -H "Authorization: Bearer TOKEN" https://api.netlify.com/api/v1/sites',
    category: 'Cloud',
  },

  // ─── Vercel ────────────────────────────────────────────────────────────────
  {
    id: 'vercel-token',
    name: 'Vercel Token',
    severity: 'high',
    color: '#e17055',
    regex: /(?:vercel[_-]?token|VERCEL[_-]?TOKEN)\s*[=:]\s*["']?([A-Za-z0-9]{24})/gi,
    captureGroup: 1,
    description: 'Vercel API token — manage deployments and projects',
    tip: 'curl -H "Authorization: Bearer TOKEN" https://api.vercel.com/v2/deployments',
    category: 'Cloud',
  },

  // ─── Linear ────────────────────────────────────────────────────────────────
  {
    id: 'linear-api-key',
    name: 'Linear API Key',
    severity: 'high',
    color: '#e17055',
    regex: /\blin_api_[A-Za-z0-9]{40}\b/g,
    description: 'Linear API key — access to issues, projects, team data',
    tip: 'curl -H "Authorization: KEY" https://api.linear.app/graphql',
    category: 'Project Management',
  },

  // ─── Notion ────────────────────────────────────────────────────────────────
  {
    id: 'notion-secret',
    name: 'Notion Integration Secret',
    severity: 'high',
    color: '#e17055',
    regex: /\bsecret_[A-Za-z0-9]{43}\b/g,
    description: 'Notion integration token — access databases and pages',
    tip: 'curl -H "Authorization: Bearer TOKEN" https://api.notion.com/v1/users',
    category: 'Productivity',
  },

  // ─── Twitch ────────────────────────────────────────────────────────────────
  {
    id: 'twitch-client-secret',
    name: 'Twitch Client Secret',
    severity: 'high',
    color: '#e17055',
    regex: /(?:twitch[_-]?client[_-]?secret|TWITCH[_-]?SECRET)\s*[=:]\s*["']?([A-Za-z0-9]{30})/gi,
    captureGroup: 1,
    description: 'Twitch OAuth client secret',
    tip: 'POST https://id.twitch.tv/oauth2/token with client credentials to get access token',
    category: 'Social Media',
  },

  // ─── Spotify ───────────────────────────────────────────────────────────────
  {
    id: 'spotify-client-secret',
    name: 'Spotify Client Secret',
    severity: 'high',
    color: '#e17055',
    regex: /(?:spotify[_-]?(?:client[_-]?)?secret|SPOTIFY[_-]?SECRET)\s*[=:]\s*["']?([A-Za-z0-9]{32})/gi,
    captureGroup: 1,
    description: 'Spotify API client secret',
    tip: 'POST https://accounts.spotify.com/api/token — access user playlists, history',
    category: 'Social Media',
  },

  // ─── Mapbox ────────────────────────────────────────────────────────────────
  {
    id: 'mapbox-secret-token',
    name: 'Mapbox Secret Token',
    severity: 'high',
    color: '#e17055',
    regex: /\bsk\.eyJ1IjoiJ[A-Za-z0-9._-]{60,}\b/g,
    description: 'Mapbox secret token — create/delete tokens, access private styles',
    tip: 'curl -H "Authorization: Bearer TOKEN" https://api.mapbox.com/tokens/v2',
    category: 'Geospatial',
  },

  // ─── Databricks ────────────────────────────────────────────────────────────
  {
    id: 'databricks-token',
    name: 'Databricks Personal Access Token',
    severity: 'critical',
    color: '#d63031',
    regex: /\bdapi[A-Za-z0-9]{32}\b/g,
    description: 'Databricks API token — full cluster and data access',
    tip: 'curl -H "Authorization: Bearer TOKEN" https://WORKSPACE/api/2.0/clusters/list',
    category: 'Data & Analytics',
  },

  // ─── Twilio Auth Token ─────────────────────────────────────────────────────
  {
    id: 'twilio-auth-token',
    name: 'Twilio Auth Token',
    severity: 'critical',
    color: '#d63031',
    regex: /(?:twilio[_-]?auth[_-]?token|TWILIO[_-]?AUTH[_-]?TOKEN)\s*[=:]\s*["']?([0-9a-f]{32})/gi,
    captureGroup: 1,
    description: 'Twilio auth token — send SMS, make calls, read message logs',
    tip: 'curl -u ACCOUNT_SID:AUTH_TOKEN https://api.twilio.com/2010-04-01/Accounts.json',
    category: 'Communication',
  },

  // ─── PayPal ────────────────────────────────────────────────────────────────
  {
    id: 'paypal-secret',
    name: 'PayPal Client Secret',
    severity: 'critical',
    color: '#d63031',
    regex: /(?:paypal[_-]?(?:client[_-]?)?secret|PAYPAL[_-]?SECRET)\s*[=:]\s*["']?([A-Za-z0-9_-]{60,80})/gi,
    captureGroup: 1,
    description: 'PayPal REST API secret — process payments, issue refunds',
    tip: 'POST https://api.paypal.com/v1/oauth2/token — financial access at risk',
    category: 'Payments',
  },

  // ─── Auth0 ─────────────────────────────────────────────────────────────────
  {
    id: 'auth0-secret',
    name: 'Auth0 Client Secret',
    severity: 'critical',
    color: '#d63031',
    regex: /(?:auth0[_-]?(?:client[_-]?)?secret|AUTH0[_-]?SECRET)\s*[=:]\s*["']?([A-Za-z0-9_-]{40,60})/gi,
    captureGroup: 1,
    description: 'Auth0 client secret — impersonate users, bypass authentication',
    tip: 'POST https://DOMAIN.auth0.com/oauth/token — full auth bypass possible',
    category: 'Authentication',
  },

  // ─── Entropy detector ──────────────────────────────────────────────────────
  {
    id: 'high-entropy-secret',
    name: 'High-Entropy String (possible secret)',
    severity: 'low',
    color: '#74b9ff',
    regex: /(?:key|secret|token|password|passwd|pwd|api|auth|credential)\s*[=:]\s*["']([A-Za-z0-9+/=_-]{24,80})["']/gi,
    captureGroup: 1,
    description: 'Potential secret detected by context + length heuristic',
    tip: 'Review manually — may be a false positive or an unknown secret format',
    category: 'Generic Secrets',
  },
];

export const SEVERITY_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };

export const SEVERITY_COLORS = {
  critical: '#d63031',
  high:     '#e17055',
  medium:   '#fdcb6e',
  low:      '#74b9ff',
  info:     '#636e72',
};
