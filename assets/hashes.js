"use strict";
(function () {

  // ── Compact MD5 (pure JS, RFC 1321) ──────────────────────────────────────
  function md5(arrayBuffer) {
    const bytes = new Uint8Array(arrayBuffer);
    const len   = bytes.length;

    const S = [
      7,12,17,22, 7,12,17,22, 7,12,17,22, 7,12,17,22,
      5, 9,14,20, 5, 9,14,20, 5, 9,14,20, 5, 9,14,20,
      4,11,16,23, 4,11,16,23, 4,11,16,23, 4,11,16,23,
      6,10,15,21, 6,10,15,21, 6,10,15,21, 6,10,15,21
    ];
    const K = new Int32Array(64);
    for (let i = 0; i < 64; i++) K[i] = (Math.abs(Math.sin(i + 1)) * 0x100000000) | 0;

    // Padding: append 0x80, zero bytes until length ≡ 56 (mod 64), then 64-bit LE bit-count
    const zeroPad = (56 - (len + 1) % 64 + 64) % 64;
    const padded  = new Uint8Array(len + 1 + zeroPad + 8);
    padded.set(bytes);
    padded[len] = 0x80;
    const dv = new DataView(padded.buffer);
    dv.setUint32(len + 1 + zeroPad,     (len * 8) >>> 0,            true); // low 32 bits of bit-count
    dv.setUint32(len + 1 + zeroPad + 4, Math.floor(len / 0x20000000), true); // high 32 bits

    let a0 = 0x67452301, b0 = 0xefcdab89 | 0, c0 = 0x98badcfe | 0, d0 = 0x10325476;

    for (let off = 0; off < padded.length; off += 64) {
      const M = [];
      for (let j = 0; j < 16; j++) M[j] = dv.getInt32(off + j * 4, true);
      let a = a0, b = b0, c = c0, d = d0;
      for (let i = 0; i < 64; i++) {
        let f, g;
        if      (i < 16) { f = (b & c) | (~b & d); g = i; }
        else if (i < 32) { f = (d & b) | (~d & c); g = (5 * i + 1) % 16; }
        else if (i < 48) { f = b ^ c ^ d;           g = (3 * i + 5) % 16; }
        else             { f = c ^ (b | ~d);         g = (7 * i) % 16; }
        f = (f + a + K[i] + M[g]) | 0;
        a = d; d = c; c = b;
        b = (b + ((f << S[i]) | (f >>> (32 - S[i])))) | 0;
      }
      a0 = (a0 + a) | 0; b0 = (b0 + b) | 0;
      c0 = (c0 + c) | 0; d0 = (d0 + d) | 0;
    }

    function leHex(n) {
      let s = '';
      for (let i = 0; i < 4; i++) s += ((n >>> (i * 8)) & 0xff).toString(16).padStart(2, '0');
      return s;
    }
    return leHex(a0) + leHex(b0) + leHex(c0) + leHex(d0);
  }

  // ── State ────────────────────────────────────────────────────────────────
  let pending = null; // { sha1: string, md5: string }

  // ── Compute hashes when a file is selected ───────────────────────────────
  document.addEventListener('change', async (e) => {
    if (e.target.id !== 'file-input') return;
    const file = e.target.files[0];
    if (!file) { pending = null; return; }
    pending = null;
    try {
      const buf    = await file.arrayBuffer();
      const sha1Dg = await crypto.subtle.digest('SHA-1', buf);
      const sha1   = Array.from(new Uint8Array(sha1Dg))
                       .map(b => b.toString(16).padStart(2, '0')).join('');
      pending = { sha1, md5: md5(buf) };
    } catch (err) {
      console.warn('[hashes.js]', err);
    }
  });

  // ── Build a hash card matching the app's existing markup ─────────────────
  function makeCard(id, label, value) {
    const art = document.createElement('article');
    art.className = 'summary-card hash-card';
    art.id = id;
    art.innerHTML =
      `<div><p class="card-label">${label}</p><code>${value}</code></div>` +
      `<button class="copy-button" type="button">Copy hash</button>`;
    art.querySelector('.copy-button').addEventListener('click', async (e) => {
      try {
        await navigator.clipboard.writeText(value);
        const btn = e.currentTarget;
        btn.textContent = 'Copied';
        setTimeout(() => { btn.textContent = 'Copy hash'; }, 1500);
      } catch (_) {}
    });
    return art;
  }

  // ── Inject SHA-1 and MD5 cards after the SHA-256 card ────────────────────
  function inject() {
    if (!pending) return;
    if (document.getElementById('fta-sha1-card')) return; // already injected
    const sha256Card = document.querySelector('.hash-card');
    if (!sha256Card) return;
    sha256Card.after(
      makeCard('fta-sha1-card', 'SHA-1', pending.sha1),
      makeCard('fta-md5-card',  'MD5',   pending.md5)
    );
  }

  // ── Watch for results being rendered ─────────────────────────────────────
  new MutationObserver(inject).observe(document.body, { childList: true, subtree: true });

  // ── Clean up when the Clear button is clicked ─────────────────────────────
  document.addEventListener('click', (e) => {
    if (e.target.id !== 'clear-button') return;
    pending = null;
    ['fta-sha1-card', 'fta-md5-card'].forEach(id => {
      const el = document.getElementById(id);
      if (el) el.remove();
    });
  });

})();
