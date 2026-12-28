// AveOne — classificador de WAF por headers de resposta (função pura/testável)
function detectWaf(headers) {
  const h = {};
  for (const { name, value } of headers || []) h[name.toLowerCase()] = String(value);
  const server = h["server"] || "";
  const via = h["via"] || "";

  if (h["cf-ray"] || /cloudflare/i.test(server)) return "Cloudflare";
  if (h["x-akamai-transformed"] || h["akamai-origin-hop"] || /akamai/i.test(server)) return "Akamai";
  if (h["x-sucuri-id"] || h["x-sucuri-cache"]) return "Sucuri";
  if (h["x-iinfo"] || h["x-cdn"] === "Incapsula" || /incapsula|imperva/i.test(via)) return "Imperva/Incapsula";
  if (h["x-amz-cf-id"] || /cloudfront/i.test(via)) return "AWS CloudFront";
  if (/awselb|awsalb/i.test(server)) return "AWS ALB (possível AWS WAF)";
  if (/mod_security|modsecurity/i.test(server) || h["x-mod-security-message"]) return "ModSecurity";
  if (/bigip|f5/i.test(server) || h["x-wa-info"]) return "F5 BIG-IP ASM";
  if (/fortiweb/i.test(server)) return "Fortinet FortiWeb";
  if (/barracuda/i.test(server)) return "Barracuda WAF";
  if (/sucuri/i.test(server)) return "Sucuri";
  if (h["x-xss-protection"] && /1; mode=block/.test(h["x-xss-protection"])) return null; // header legado, não é WAF
  return null;
}

if (typeof module !== "undefined" && module.exports) module.exports = { detectWaf };
if (typeof self !== "undefined") self.AVEONE_WAF = { detectWaf };
