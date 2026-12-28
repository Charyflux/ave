// Compara duas versões respeitando pré-release (ex: "4.0.0-beta.1" < "4.0.0") --
// antes disso, "4.0.0-beta.1" virava "4.0.0.1" e parecia MAIOR que a estável
// que ela precede, dando falso-negativo/falso-positivo nos ranges de CVE.
export function compareVersions(v1, v2) {
  const parse = v => {
    const s = String(v).trim();
    const dash = s.indexOf('-');
    const core = dash === -1 ? s : s.slice(0, dash);
    const pre  = dash === -1 ? null : s.slice(dash + 1);
    const nums = core.replace(/[^0-9.]/g, '').split('.').map(n => parseInt(n, 10) || 0);
    return { nums, pre };
  };
  const a = parse(v1);
  const b = parse(v2);
  const len = Math.max(a.nums.length, b.nums.length);
  for (let i = 0; i < len; i++) {
    const diff = (a.nums[i] || 0) - (b.nums[i] || 0);
    if (diff !== 0) return diff > 0 ? 1 : -1;
  }
  if (a.pre && !b.pre) return -1;
  if (!a.pre && b.pre) return 1;
  if (a.pre && b.pre) return a.pre < b.pre ? -1 : (a.pre > b.pre ? 1 : 0);
  return 0;
}

export function isVulnerable(version, vuln) {
  if (!version) return false;
  const below = vuln.below ? compareVersions(version, vuln.below) < 0 : true;
  const above = vuln.atOrAbove ? compareVersions(version, vuln.atOrAbove) >= 0 : true;
  return below && above;
}

export function severityColor(severity) {
  return { critical: '#d63031', high: '#e17055', medium: '#fdcb6e', low: '#74b9ff', info: '#a29bfe' }[severity] || '#636e72';
}

export function severityScore(severity) {
  return { critical: 4, high: 3, medium: 2, low: 1, info: 0 }[severity] || 0;
}

export function generateCVSSBadge(severity) {
  const scores = { critical: '9.8', high: '7.5', medium: '5.3', low: '3.1', info: '0.0' };
  return scores[severity] || '0.0';
}

export function sanitizeHTML(str) {
  return String(str).replace(/[&<>"']/g, m => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[m]));
}

export function formatDate(ts) {
  return new Date(ts).toLocaleString();
}

export function debounce(fn, ms) {
  let t;
  return (...args) => { clearTimeout(t); t = setTimeout(() => fn(...args), ms); };
}
