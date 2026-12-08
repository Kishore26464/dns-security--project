const RESERVED_TLDS = new Set([
  'local',
  'localhost',
  'internal',
  'localdomain',
  'lan',
  'home',
  'corp',
  'intranet',
  'arpa',
  'invalid',
  'test',
  'onion',
]);

const LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const TLD_RE = /^(?:[a-z]{2,63}|xn--[a-z0-9]{1,59})$/;
const IPV4_RE = /^(?:\d{1,3}\.){3}\d{1,3}$/;

export function validateDomain(raw) {
  if (!raw || !raw.trim()) {
    return 'Please enter a domain name (e.g., example.com).';
  }
  const domain = raw.trim().toLowerCase().replace(/\.+$/, '');
  if (domain.length > 253) {
    return 'Domain exceeds maximum length of 253 characters.';
  }
  if (/[/:@?#\s\\]/.test(domain)) {
    return 'Enter only a hostname (e.g., example.com) without http://, paths, or ports.';
  }
  if (IPV4_RE.test(domain) || domain.includes(':')) {
    return 'IP addresses are not permitted; enter a public domain name.';
  }
  const labels = domain.split('.');
  if (labels.length < 2) {
    return 'Domain must include a valid public TLD (e.g., example.com).';
  }
  for (let i = 0; i < labels.length; i++) {
    const lbl = labels[i];
    if (!LABEL_RE.test(lbl)) {
      return `Invalid DNS label "${lbl}".`;
    }
    if (i === labels.length - 1) {
      if (RESERVED_TLDS.has(lbl)) {
        return `Scanning internal or reserved TLD ".${lbl}" is not permitted.`;
      }
      if (!TLD_RE.test(lbl)) {
        return `Invalid top-level domain ".${lbl}".`;
      }
    }
  }
  return null;
}

export function validateDkimSelector(raw) {
  if (!raw || !raw.trim()) return null;
  if (!/^[a-zA-Z0-9._-]{1,63}$/.test(raw.trim()) || raw.includes('..')) {
    return 'Invalid DKIM selector format.';
  }
  return null;
}

export function validateEmail(email) {
  if (!email || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email.trim())) {
    return 'Please enter a valid email address.';
  }
  return null;
}
