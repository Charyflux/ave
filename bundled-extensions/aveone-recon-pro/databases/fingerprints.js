// AveOne Recon — Technology Fingerprints Database
// Autor: AndréV AveOne — aveone.com.br
// Detecção de stack por: globals JS, meta tags, headers HTTP, cookies, HTML patterns.
// Cada fingerprint tem múltiplos sinais — só confirma se ≥ 1 sinal positivo.

const FINGERPRINTS = [
  // ── JavaScript Frameworks ────────────────────────────────────────────────
  {
    name: 'React',
    category: 'JS Framework',
    icon: '⚛️',
    signals: {
      globals:  ['React', '__REACT_DEVTOOLS_GLOBAL_HOOK__'],
      html:     ['data-reactroot', 'data-react-helmet', '__NEXT_DATA__'],
      scripts:  ['react.min.js', 'react.production.min.js', 'react-dom'],
    },
    versionRegex: /react(?:\.min)?\.js[^"']*["']?\s*(?:version['":\s]+)?["']?([\d.]+)/i,
    bugHunterNote: 'Testar XSS via dangerouslySetInnerHTML e props injectadas.',
  },
  {
    name: 'Vue.js',
    category: 'JS Framework',
    icon: '💚',
    signals: {
      globals:  ['Vue', '__vue_meta_mounted__'],
      html:     ['data-v-app', '__vue_app__'],
      scripts:  ['vue.min.js', 'vue.runtime'],
    },
    versionRegex: /vue(?:\.runtime)?(?:\.min)?\.js.*?([\d.]+)/i,
    bugHunterNote: 'Testar XSS via v-html e template injection.',
  },
  {
    name: 'Angular',
    category: 'JS Framework',
    icon: '🔴',
    signals: {
      globals:  ['angular', 'ng'],
      html:     ['ng-version', 'ng-app', '_ngHost', 'ng-'],
      scripts:  ['angular.min.js', '@angular/core'],
    },
    versionRegex: /ng-version="([\d.]+)"/,
    bugHunterNote: 'Testar Client-Side Template Injection (CSTI) em AngularJS < 1.6.',
  },
  {
    name: 'Next.js',
    category: 'JS Framework',
    icon: '▲',
    signals: {
      globals:  ['__NEXT_DATA__', 'next'],
      html:     ['__NEXT_DATA__', '_next/static', 'next/dist'],
      headers:  ['x-powered-by: Next.js'],
    },
    versionRegex: /"version"\s*:\s*"([\d.]+)"/,
    bugHunterNote: 'Testar SSRF em getServerSideProps e path traversal em next.config.js exposto.',
  },
  {
    name: 'Nuxt.js',
    category: 'JS Framework',
    icon: '🟩',
    signals: {
      globals:  ['__NUXT__', '$nuxt'],
      html:     ['__NUXT__', '_nuxt/'],
    },
    bugHunterNote: 'Testar SSRF no asyncData e SSR injection.',
  },
  {
    name: 'jQuery',
    category: 'JS Library',
    icon: '🔷',
    signals: {
      globals:  ['jQuery', '$'],
      scripts:  ['jquery.min.js', 'jquery-', '/jquery/'],
      html:     ['jquery'],
    },
    // Detecção de versão via múltiplos métodos (ver content.js)
    versionRegex: /jquery[.-]([\d.]+)(?:\.min)?\.js/i,
    bugHunterNote: '⚠️ Verificar versão — múltiplos XSS conhecidos (CVE-2020-11022, CVE-2020-11023, CVE-2012-6708).',
  },

  // ── CMS ──────────────────────────────────────────────────────────────────
  {
    name: 'WordPress',
    category: 'CMS',
    icon: '🔵',
    signals: {
      globals:  ['wp', 'wpApiSettings'],
      html:     ['/wp-content/', '/wp-includes/', 'wp-json', 'data-wp-'],
      meta:     ['generator: WordPress'],
    },
    versionRegex: /WordPress\s+([\d.]+)/i,
    bugHunterNote: 'Testar com wpscan. Verificar plugins e temas vulneráveis.',
  },
  {
    name: 'Drupal',
    category: 'CMS',
    icon: '💧',
    signals: {
      globals:  ['Drupal'],
      html:     ['drupal.js', '/sites/default/', 'drupal-settings-json'],
      meta:     ['generator: Drupal'],
      cookies:  ['SESS', 'SSESS'],
    },
    bugHunterNote: 'Verificar Drupalgeddon (SA-CORE-2018-002) em versões antigas.',
  },
  {
    name: 'Joomla',
    category: 'CMS',
    icon: '🟡',
    signals: {
      globals:  ['Joomla'],
      html:     ['/components/com_', '/modules/mod_'],
      meta:     ['generator: Joomla'],
      cookies:  ['joomla_user_state'],
    },
    bugHunterNote: 'Testar SQLi em parâmetros id e object_id. Verificar componentes de terceiros.',
  },
  {
    name: 'Shopify',
    category: 'E-commerce',
    icon: '🛍️',
    signals: {
      globals:  ['Shopify'],
      html:     ['cdn.shopify.com', 'shopify-section', 'myshopify.com'],
    },
    bugHunterNote: 'Testar XSS em temas liquid. Verificar webhooks sem validação de assinatura.',
  },

  // ── Backend / Server ─────────────────────────────────────────────────────
  {
    name: 'PHP',
    category: 'Language',
    icon: '🐘',
    signals: {
      headers:  ['x-powered-by: PHP'],
      cookies:  ['PHPSESSID'],
      html:     ['.php?', '.php"'],
    },
    versionRegex: /PHP\/([\d.]+)/i,
    bugHunterNote: 'Testar LFI, RFI, deserialization e type juggling.',
  },
  {
    name: 'Laravel',
    category: 'Framework',
    icon: '🔶',
    signals: {
      cookies:  ['laravel_session', 'XSRF-TOKEN'],
      headers:  ['x-powered-by: PHP'],
      html:     ['laravel', '_token'],
    },
    bugHunterNote: 'Verificar debug mode (APP_DEBUG=true). Testar mass assignment.',
  },
  {
    name: 'Django',
    category: 'Framework',
    icon: '🟩',
    signals: {
      cookies:  ['csrftoken', 'sessionid'],
      headers:  ['x-frame-options: SAMEORIGIN', 'x-content-type-options'],
      html:     ['csrfmiddlewaretoken', 'django'],
    },
    bugHunterNote: 'Verificar DEBUG=True. Testar SSTI em templates Jinja2.',
  },
  {
    name: 'Ruby on Rails',
    category: 'Framework',
    icon: '💎',
    signals: {
      headers:  ['x-powered-by: Phusion Passenger', 'x-runtime'],
      cookies:  ['_session_id', '_rails'],
      html:     ['csrf-param', 'csrf-token'],
    },
    versionRegex: /X-Runtime:\s*([\d.]+)/i,
    bugHunterNote: 'Testar mass assignment e deserialization (CVE-2013-0156 em versões antigas).',
  },
  {
    name: 'Express.js',
    category: 'Framework',
    icon: '🖤',
    signals: {
      headers:  ['x-powered-by: Express'],
      globals:  ['__express'],
    },
    bugHunterNote: 'Testar prototype pollution, path traversal e SSRF.',
  },
  {
    name: 'ASP.NET',
    category: 'Framework',
    icon: '🟣',
    signals: {
      headers:  ['x-powered-by: ASP.NET', 'x-aspnet-version', 'x-aspnetmvc-version'],
      cookies:  ['ASP.NET_SessionId', '.ASPXAUTH'],
    },
    versionRegex: /ASP\.NET Version:\s*([\d.]+)/i,
    bugHunterNote: 'Testar ViewState deserialization, padding oracle e open redirect.',
  },

  // ── CDN / Proxy ──────────────────────────────────────────────────────────
  {
    name: 'Cloudflare',
    category: 'CDN / WAF',
    icon: '🌩️',
    signals: {
      headers:  ['cf-ray', 'cf-cache-status', 'server: cloudflare'],
      cookies:  ['__cflb', '__cfuid', 'cf_clearance'],
    },
    bugHunterNote: 'WAF activo. Usar payloads de bypass: case mutation, encoding, chunked transfer.',
  },
  {
    name: 'AWS CloudFront',
    category: 'CDN',
    icon: '🟠',
    signals: {
      headers:  ['x-amz-cf-id', 'x-cache: Hit from cloudfront', 'via: CloudFront'],
    },
    bugHunterNote: 'Testar S3 origin direct access e cache deception.',
  },
  {
    name: 'Nginx',
    category: 'Web Server',
    icon: '🟢',
    signals: {
      headers:  ['server: nginx'],
    },
    versionRegex: /nginx\/([\d.]+)/i,
    bugHunterNote: 'Verificar alias path traversal e off-by-slash em nginx.conf.',
  },
  {
    name: 'Apache',
    category: 'Web Server',
    icon: '🪶',
    signals: {
      headers:  ['server: Apache'],
    },
    versionRegex: /Apache\/([\d.]+)/i,
    bugHunterNote: 'Testar .htaccess bypass, mod_status exposto e PUT method.',
  },

  // ── Auth / Cloud ─────────────────────────────────────────────────────────
  {
    name: 'Firebase',
    category: 'BaaS',
    icon: '🔥',
    signals: {
      globals:  ['firebase', '__FIREBASE_DEFAULTS__'],
      html:     ['firebase', 'firebaseapp.com', 'firebasestorage.googleapis.com'],
      scripts:  ['firebase-app', 'firebase.js'],
    },
    bugHunterNote: '⚠️ Verificar regras do Realtime Database e Firestore. Testar acesso sem auth.',
  },
  {
    name: 'Supabase',
    category: 'BaaS',
    icon: '⚡',
    signals: {
      globals:  ['supabase'],
      html:     ['supabase.co', 'supabase.io'],
      scripts:  ['supabase-js'],
    },
    bugHunterNote: '⚠️ Verificar RLS desactivado. Testar acesso directo à API REST.',
  },
  {
    name: 'Auth0',
    category: 'Auth',
    icon: '🔐',
    signals: {
      globals:  ['auth0'],
      html:     ['auth0.com', 'cdn.auth0.com'],
      scripts:  ['auth0.min.js', 'auth0-spa-js'],
    },
    bugHunterNote: 'Testar OAuth redirect_uri bypass e token leakage no Referer.',
  },
  {
    name: 'Stripe',
    category: 'Payments',
    icon: '💳',
    signals: {
      globals:  ['Stripe'],
      html:     ['js.stripe.com'],
      scripts:  ['stripe.js', 'stripe.min.js'],
    },
    bugHunterNote: 'Testar price manipulation, IDOR em order IDs e webhook signature bypass.',
  },

  // ── Analytics ────────────────────────────────────────────────────────────
  {
    name: 'Google Analytics',
    category: 'Analytics',
    icon: '📊',
    signals: {
      globals:  ['ga', 'gtag', 'dataLayer'],
      scripts:  ['google-analytics.com', 'googletagmanager.com'],
    },
    bugHunterNote: 'Verificar se tracking ID está exposto no código (info disclosure).',
  },
  {
    name: 'Hotjar',
    category: 'Analytics',
    icon: '🔥',
    signals: {
      globals:  ['hj', '_hjSettings'],
      scripts:  ['static.hotjar.com'],
    },
    bugHunterNote: 'Gravação de sessões pode expor dados sensíveis preenchidos em formulários.',
  },
];

window.__AveOneFingerprints = FINGERPRINTS;
