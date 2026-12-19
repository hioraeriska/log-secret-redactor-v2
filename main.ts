// Log secret redactor: mask API keys, then emails, then card numbers,
// in that exact order, leaving every other byte untouched.
//
// The text is handled as latin1 so each byte is one character: every
// character the three patterns can match is ASCII, and bytes of a
// multi-byte UTF-8 character are all above 127, so they never match
// and pass through unchanged. Writing latin1 restores the exact bytes.
//
// Keys and cards use the brief's regular expressions directly. Emails
// use a scan anchored on '@': the plain email pattern backtracks over
// every long word that holds no '@', which dominates the run time on
// megabyte logs. The scan below takes the same leftmost matches the
// pattern would: for each '@', the local part is the run of local
// characters ending at the '@' (bounded by the previous match), and
// the domain ends at the last dot in the domain run that is followed
// by at least two letters, the letters running as far as they go.

const fs = process.getBuiltinModule('node:fs');

function isLocal(c) {
  return (c >= 48 && c <= 57) || (c >= 65 && c <= 90) ||
    (c >= 97 && c <= 122) || c === 46 || c === 95 || c === 37 ||
    c === 43 || c === 45;
}

function isDomain(c) {
  return (c >= 48 && c <= 57) || (c >= 65 && c <= 90) ||
    (c >= 97 && c <= 122) || c === 46 || c === 45;
}

function isLetter(c) {
  return (c >= 65 && c <= 90) || (c >= 97 && c <= 122);
}

function maskEmails(s) {
  let at = s.indexOf('@');
  if (at < 0) return s;
  const n = s.length;
  const parts = [];
  let cursor = 0;
  while (at >= 0) {
    let start = at;
    while (start > cursor && isLocal(s.charCodeAt(start - 1))) start--;
    let matched = false;
    if (start < at) {
      let end = at + 1;
      let lastDot = -1;
      while (end < n) {
        const c = s.charCodeAt(end);
        if (!isDomain(c)) break;
        if (c === 46 && end >= at + 2 && end + 2 < n &&
            isLetter(s.charCodeAt(end + 1)) &&
            isLetter(s.charCodeAt(end + 2))) {
          lastDot = end;
        }
        end++;
      }
      if (lastDot >= 0) {
        let tail = lastDot + 3;
        while (tail < n && isLetter(s.charCodeAt(tail))) tail++;
        parts.push(s.slice(cursor, start), '[EMAIL]');
        cursor = tail;
        matched = true;
        at = s.indexOf('@', cursor);
      }
    }
    if (!matched) at = s.indexOf('@', at + 1);
  }
  if (parts.length === 0) return s;
  parts.push(s.slice(cursor));
  return parts.join('');
}

const name = fs.readdirSync('/input')[0];
const id = name.endsWith('.in') ? name.slice(0, -3) : name;
let text = fs.readFileSync('/input/' + name, 'latin1');
text = text.replace(/(?:sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g, '[KEY]');
text = maskEmails(text);
text = text.replace(/\b(?:\d{4}[- ]?){3}\d{4}\b/g, '[CARD]');
fs.writeFileSync('/output/' + id + '.out', text, 'latin1');
