// AveOne Recon Pro — WAF & CDN Signatures
// Autor: AndréV AveOne
window.__AveOneWAF = [
  { name:'Cloudflare',   icon:'🌩️', headers:['cf-ray','cf-cache-status','cf-request-id'], cookies:['__cflb','__cfuid','cf_clearance'], server:'cloudflare', bypass:'Case mutation, chunked encoding, Unicode normalization, cf-ipcountry header' },
  { name:'AWS WAF',      icon:'🟠', headers:['x-amzn-requestid','x-amz-cf-id','x-amz-id-2'], server:'awselb|amazon', bypass:'HTTP/2 request smuggling, header injection, URL encoding double-pass' },
  { name:'Imperva',      icon:'🛡️', headers:['x-iinfo','x-cdn'], cookies:['visid_incap_','incap_ses_'], server:'imperva|incapsula', bypass:'Newline injection, Content-Type switching, multipart/form-data' },
  { name:'Akamai',       icon:'⚡', headers:['x-akamai-transformed','x-check-cacheable','akamai-origin-hop'], bypass:'HTTP/1.0 downgrade, whitespace in headers, duplicate headers' },
  { name:'Sucuri',       icon:'🔒', headers:['x-sucuri-id','x-sucuri-cache'], server:'sucuri', bypass:'HTTP Parameter Pollution, fragmented requests' },
  { name:'F5 BIG-IP',   icon:'🔵', cookies:['BIGipServer','F5_ST'], headers:['x-wa-info'], bypass:'Chunked transfer encoding, HTTP/2 desync' },
  { name:'ModSecurity', icon:'🪖', headers:['x-modsec','mod_security'], bypass:'/%2f/ path bypass, multipart boundary injection, comment bypass' },
  { name:'Nginx WAF',   icon:'🟢', server:'nginx', bypass:'Nginx off-by-slash, $arg_ variable injection, merge_slashes bypass' },
  { name:'Fastly',      icon:'🚀', headers:['x-fastly-request-id','fastly-ff'], bypass:'Vary header abuse, surrogate-key cache poisoning' },
  { name:'Varnish',     icon:'🟣', headers:['x-varnish','via'], bypass:'X-Forwarded-Host cache poisoning, HTTP request smuggling' },
];
