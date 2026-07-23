'use strict';

// Canonical JSON serialization for the decision object.
//
// Keys are emitted sorted ascending by Unicode code point, with compact separators and no
// insignificant whitespace, matching the wire format fixed by docs/trust-contract.md. The
// decision object is flat (string and boolean values only).

function canonicalStringify(obj) {
  const keys = Object.keys(obj).sort();
  const parts = [];
  for (const k of keys) {
    parts.push(JSON.stringify(k) + ':' + JSON.stringify(obj[k]));
  }
  return '{' + parts.join(',') + '}';
}

module.exports = { canonicalStringify };
