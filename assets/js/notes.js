// ./bulud Note — end-to-end encrypted notes (standalone build)
// Notes (end-to-end encrypted)
//
// Encryption (all in the browser, WebCrypto):
//   • Note password → PBKDF2-SHA256 (600,000 iterations, random salt) → key-encryption key (KEK).
//   • The data key (DEK, AES-256-GCM) is generated once at random; the server keeps it only ENCRYPTED with the KEK.
//     A separate copy is also encrypted with the recovery code (for when the password is forgotten).
//   • Every note {title, content} JSON → AES-GCM (a new 12-byte IV each time) → base64 → server.
//     Notebook and tag names work the same way. The server never sees the password, the key or the text.
//   • "Keep unlocked on this device": the key is stored in this browser's IndexedDB as a non-extractable CryptoKey.
(() => {
    'use strict';
    const $ = id => document.getElementById(id);
    const API = document.querySelector('meta[name="api-base"]').content + 'notes.php';
    const CSRF = document.querySelector('meta[name="csrf-token"]').content;
    const ME = window.BULUD_ME;
    const KDF_ITER = 600000;
    const enc = new TextEncoder(), dec = new TextDecoder();
    const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
    const svg = d => `<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">${d}</svg>`;
    const sleep = ms => new Promise(r => setTimeout(r, ms));
    // For search: I, İ, ı and i count as the same letter, so "INVOICE" finds "invoice"
    const lower = s => String(s || '').replace(/[Iİı]/g, 'i').toLowerCase();
    // Date with month names
    const MON = ['yan', 'fev', 'mar', 'apr', 'may', 'iyn', 'iyl', 'avq', 'sen', 'okt', 'noy', 'dek'];
    const azDate = iso => { const d = new Date(iso); return `${d.getDate()} ${MON[d.getMonth()]} ${d.getFullYear()}, ${String(d.getHours()).padStart(2, '0')}:${String(d.getMinutes()).padStart(2, '0')}`; };
    const I = {
        pin: svg('<path d="M9 4h6l-1 6 4 4H6l4-4Z"/><path d="M12 14v7"/>'),
        color: svg('<circle cx="12" cy="12" r="9"/><circle cx="8" cy="10" r="1.2" fill="currentColor"/><circle cx="12" cy="7.5" r="1.2" fill="currentColor"/><circle cx="16" cy="10" r="1.2" fill="currentColor"/><path d="M12 21a3 3 0 0 1 0-6h2a3 3 0 0 0 3-3"/>'),
        book: svg('<path d="M4 5a2 2 0 0 1 2-2h13v16H6a2 2 0 0 0-2 2Z"/><path d="M4 19V5M8 7h7"/>'),
        tag: svg('<path d="M3 12V4a1 1 0 0 1 1-1h8l9 9-9 9Z"/><circle cx="7.5" cy="7.5" r="1.5"/>'),
        archive: svg('<rect x="3" y="4" width="18" height="5" rx="1"/><path d="M5 9v10a1 1 0 0 0 1 1h12a1 1 0 0 0 1-1V9M10 13h4"/>'),
        unarchive: svg('<rect x="3" y="4" width="18" height="5" rx="1"/><path d="M5 9v10a1 1 0 0 0 1 1h12a1 1 0 0 0 1-1V9M12 17v-5M9.5 14.5 12 12l2.5 2.5"/>'),
        trash: svg('<path d="M4 7h16M10 11v6M14 11v6M5 7l1 13a1 1 0 0 0 1 1h10a1 1 0 0 0 1-1l1-13M9 7V4h6v3"/>'),
        restore: svg('<path d="M3 12a9 9 0 1 0 3-6.7L3 8M3 3v5h5"/>'),
        image: svg('<rect x="3" y="3" width="18" height="18" rx="2"/><circle cx="8.5" cy="8.5" r="1.5"/><path d="m21 15-5-5L5 21"/>'),
        notes: svg('<path d="M14 3H6a1 1 0 0 0-1 1v16a1 1 0 0 0 1 1h12a1 1 0 0 0 1-1V8Z"/><path d="M14 3v5h5M9 13h6M9 17h4"/>'),
        plus: svg('<path d="M12 5v14M5 12h14"/>'),
        edit: svg('<path d="M4 20h4L19 9l-4-4L4 16Z"/>'),
        x: svg('<path d="M6 6l12 12M18 6 6 18"/>'),
        check: svg('<path d="m5 12.5 4.5 4.5L19 7.5"/>'),
        lock: svg('<rect x="5" y="11" width="14" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/>'),
        shield: svg('<path d="M12 3 4.5 6v5.5c0 4.6 3.2 8.3 7.5 9.5 4.3-1.2 7.5-4.9 7.5-9.5V6Z"/><path d="m9 12 2 2 4-4"/>'),
        key: svg('<circle cx="8" cy="15" r="4"/><path d="m11 12 9-9M17 6l3 3M15 8l2 2"/>'),
    };
    // 12 colours (0 = none). On a card the colour is softly blended with the background, readable in both light and dark themes
    const COLORS = [['None', ''], ['Red', '#f28b82'], ['Orange', '#fbbc04'], ['Yellow', '#fff475'], ['Green', '#ccff90'], ['Teal', '#a7ffeb'],
        ['Light blue', '#cbf0f8'], ['Blue', '#aecbfa'], ['Purple', '#d7aefb'], ['Pink', '#fdcfe8'], ['Brown', '#e6c9a8'], ['Grey', '#e8eaed']];

    /* ================= Encryption ================= */
    const b64 = buf => {
        const u = buf instanceof Uint8Array ? buf : new Uint8Array(buf);
        let s = '';
        for (let i = 0; i < u.length; i += 0x8000) s += String.fromCharCode.apply(null, u.subarray(i, i + 0x8000));
        return btoa(s);
    };
    const unb64 = s => { const bin = atob(s); const u = new Uint8Array(bin.length); for (let i = 0; i < bin.length; i++) u[i] = bin.charCodeAt(i); return u; };
    const rnd = n => crypto.getRandomValues(new Uint8Array(n));
    async function kek(secret, salt, iter) {
        const base = await crypto.subtle.importKey('raw', enc.encode(secret.normalize('NFKC')), 'PBKDF2', false, ['deriveKey']);
        return crypto.subtle.deriveKey({ name: 'PBKDF2', salt, iterations: iter, hash: 'SHA-256' }, base, { name: 'AES-GCM', length: 256 }, false, ['wrapKey', 'unwrapKey']);
    }
    async function wrap(dek, k) {
        const iv = rnd(12);
        const w = new Uint8Array(await crypto.subtle.wrapKey('raw', dek, k, { name: 'AES-GCM', iv }));
        const out = new Uint8Array(12 + w.length); out.set(iv); out.set(w, 12);
        return b64(out);
    }
    async function unwrap(data, k, extractable = false) {
        const u = unb64(data);
        return crypto.subtle.unwrapKey('raw', u.subarray(12), k, { name: 'AES-GCM', iv: u.subarray(0, 12) }, { name: 'AES-GCM' }, extractable, ['encrypt', 'decrypt']);
    }
    let DEK = null;   // when unlocked: in memory only
    async function seal(obj) {
        const iv = rnd(12);
        const ct = new Uint8Array(await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, DEK, enc.encode(JSON.stringify(obj))));
        const out = new Uint8Array(12 + ct.length); out.set(iv); out.set(ct, 12);
        return b64(out);
    }
    async function open(cipher, key = DEK) {
        const u = unb64(cipher);
        return JSON.parse(dec.decode(await crypto.subtle.decrypt({ name: 'AES-GCM', iv: u.subarray(0, 12) }, key, u.subarray(12))));
    }
    // Recovery code: 20 random bytes → 32 characters (no confusable 0/O, 1/I), in groups of 4
    const ALPH = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
    function newRecovery() {
        const bytes = rnd(20); let bits = 0, val = 0, out = '';
        for (const b of bytes) { val = (val << 8) | b; bits += 8; while (bits >= 5) { out += ALPH[(val >>> (bits - 5)) & 31]; bits -= 5; } }
        return out.match(/.{4}/g).join('-');
    }
    const normRecovery = s => String(s || '').toUpperCase().replace(/[^A-Z0-9]/g, '');

    // "Keep unlocked on this device": a non-extractable key in IndexedDB. The connection is closed every time (so the database can be deleted on sign-out).
    const KDB = {
        db: () => new Promise((res, rej) => { const r = indexedDB.open('bulud-notes', 1); r.onupgradeneeded = () => r.result.createObjectStore('keys', { keyPath: 'uid' }); r.onsuccess = () => res(r.result); r.onerror = () => rej(r.error); }),
        async run(mode, fn) {
            const d = await KDB.db();
            try {
                return await new Promise(res => { const tx = d.transaction('keys', mode); const q = fn(tx.objectStore('keys')); tx.oncomplete = () => res(q.result); tx.onerror = tx.onabort = () => res(null); });
            } finally { d.close(); }
        },
        async get() { try { return (await KDB.run('readonly', s => s.get(ME)))?.key || null; } catch (e) { return null; } },
        async put(key) { try { await KDB.run('readwrite', s => s.put({ uid: ME, key })); } catch (e) { /* */ } },
        async del() { try { await KDB.run('readwrite', s => s.delete(ME)); } catch (e) { /* */ } },
    };

    /* ================= HTML sanitizer ================= */
    // Note content keeps only these tags and attributes. Pasted "harmful" HTML (script, onerror, iframe…) never runs.
    const ALLOWED = {
        P: [], DIV: [], BR: [], B: [], STRONG: [], I: [], EM: [], U: [], S: [], STRIKE: [], DEL: [], SUB: [], SUP: [], SPAN: [],
        H1: [], H2: [], H3: [], UL: ['class'], OL: [], LI: ['data-checked'], A: ['href'], BLOCKQUOTE: [], PRE: [], CODE: [], IMG: ['src', 'alt'], HR: [],
    };
    const DROP = new Set(['SCRIPT', 'STYLE', 'IFRAME', 'OBJECT', 'EMBED', 'TEMPLATE', 'NOSCRIPT', 'SVG', 'MATH', 'LINK', 'META', 'BASE', 'FORM', 'INPUT', 'BUTTON', 'TEXTAREA', 'SELECT', 'VIDEO', 'AUDIO', 'CANVAS', 'TITLE', 'HEAD']);
    function clean(node) {
        for (const ch of [...node.childNodes]) {
            if (ch.nodeType === 3) continue;
            if (ch.nodeType !== 1) { ch.remove(); continue; }
            const tag = ch.tagName;
            if (DROP.has(tag)) { ch.remove(); continue; }
            if (!ALLOWED[tag]) { clean(ch); ch.replaceWith(...ch.childNodes); continue; }
            for (const a of [...ch.attributes]) if (!ALLOWED[tag].includes(a.name)) ch.removeAttribute(a.name);
            if (tag === 'A') {
                const h = ch.getAttribute('href') || '';
                if (/^(https?:|mailto:)/i.test(h)) { ch.setAttribute('target', '_blank'); ch.setAttribute('rel', 'noopener noreferrer nofollow'); } else ch.removeAttribute('href');
            }
            if (tag === 'IMG' && !/^data:image\/(png|jpe?g|gif|webp);base64,[A-Za-z0-9+/=]+$/.test(ch.getAttribute('src') || '')) { ch.remove(); continue; }
            if (tag === 'UL' && ch.getAttribute('class') !== 'nt-check') ch.removeAttribute('class');
            if (tag === 'LI' && ch.hasAttribute('data-checked') && !['true', 'false'].includes(ch.getAttribute('data-checked'))) ch.removeAttribute('data-checked');
            clean(ch);
        }
    }
    function sanitize(html) {
        const doc = new DOMParser().parseFromString('<!doctype html><body><div id="r"></div>', 'text/html');
        const r = doc.getElementById('r');
        r.innerHTML = html;   // inside a DOMParser document scripts do not run and images do not load
        clean(r);
        return r.innerHTML;
    }
    const plain = html => { const d = new DOMParser().parseFromString('<body>' + html, 'text/html'); d.querySelectorAll('li').forEach(li => li.append(' ')); return (d.body.textContent || '').replace(/\s+/g, ' ').trim(); };

    /* ================= Server ================= */
    async function request(url, opts = {}) {
        const res = await fetch(url, { credentials: 'same-origin', ...opts });
        let data = null;
        try { data = await res.json(); } catch (e) { /* */ }
        if (!data) throw new Error(`Server error (${res.status}).`);
        if (!data.ok) throw Object.assign(new Error(data.error || 'Error'), { data });
        return data;
    }
    const post = fields => {
        const fd = new FormData();
        Object.entries(fields).forEach(([k, v]) => fd.append(k, v));
        return request(API, { method: 'POST', body: fd, headers: { 'X-CSRF-Token': CSRF } }).then(r => { if (r.usage) setUsage(r.usage); return r; });
    };

    /* ================= UI helpers ================= */
    function toast(text, type = 'info') {
        const t = document.createElement('div');
        t.className = 'nt-toast is-' + type;
        t.textContent = text;
        $('toasts').appendChild(t);
        setTimeout(() => t.classList.add('is-out'), 3800);
        setTimeout(() => t.remove(), 4200);
    }
    // dialog({ title, text, input: { value, placeholder, type }, ok, danger }) → value / true / null
    function dialog({ title, text = '', input = null, ok = 'Yes', danger = false, cancel = 'Cancel' }) {
        return new Promise(resolve => {
            const w = $('dlg');
            w.innerHTML = `<form class="nt-dlg" role="dialog" aria-modal="true"><h2>${esc(title)}</h2>${text ? `<p>${text}</p>` : ''}
                ${input ? `<input class="nt-input" name="v" type="${input.type || 'text'}" value="${esc(input.value || '')}" placeholder="${esc(input.placeholder || '')}" autocomplete="off" spellcheck="false">` : ''}
                <div class="nt-dlg-acts"><button type="button" class="nt-btn" data-v="0">${esc(cancel)}</button><button type="submit" class="nt-btn ${danger ? 'is-danger' : 'is-primary'}">${esc(ok)}</button></div></form>`;
            w.hidden = false;
            const f = w.querySelector('form');
            const done = v => { w.hidden = true; w.innerHTML = ''; document.removeEventListener('keydown', key, true); resolve(v); };
            const key = e => { if (e.key === 'Escape') { e.stopPropagation(); done(null); } };
            document.addEventListener('keydown', key, true);
            f.onsubmit = e => { e.preventDefault(); done(input ? f.v.value.trim() : true); };
            w.onclick = e => { if (e.target.closest('[data-v="0"]') || e.target === w) done(null); };
            (f.v || f.querySelector('[type=submit]')).focus();
            if (f.v) f.v.select();
        });
    }
    // Small dropdown menu (colour, notebook, tag)
    let popClose = null;
    function popup(anchor, html, onClick) {
        const p = $('pop');
        p.innerHTML = html;
        p.hidden = false;
        const r = anchor.getBoundingClientRect();
        const pr = p.getBoundingClientRect();
        p.style.left = Math.max(8, Math.min(innerWidth - pr.width - 8, r.left)) + 'px';
        p.style.top = (r.bottom + pr.height + 8 > innerHeight ? Math.max(8, r.top - pr.height - 6) : r.bottom + 6) + 'px';
        const outside = e => { if (!p.contains(e.target) && !anchor.contains(e.target)) close(); };
        const key = e => { if (e.key === 'Escape') { e.stopPropagation(); close(); } };
        const close = () => { p.hidden = true; p.innerHTML = ''; document.removeEventListener('pointerdown', outside, true); document.removeEventListener('keydown', key, true); popClose = null; };
        popClose?.();
        popClose = close;
        setTimeout(() => { document.addEventListener('pointerdown', outside, true); document.addEventListener('keydown', key, true); });
        p.onclick = e => onClick(e, close);
        return close;
    }

    // A "show / hide" (eye) button on password fields
    const EYE = svg('<path d="M2 12s3.6-7 10-7 10 7 10 7-3.6 7-10 7S2 12 2 12Z"/><circle cx="12" cy="12" r="3"/>');
    const EYE_OFF = svg('<path d="M10.6 5.1A10 10 0 0 1 12 5c6.4 0 10 7 10 7a17 17 0 0 1-2.6 3.5M6.6 6.6C3.7 8.4 2 12 2 12s3.6 7 10 7a9.7 9.7 0 0 0 5.4-1.6M9.9 9.9a3 3 0 0 0 4.2 4.2M3 3l18 18"/>');
    function addEyes(root) {
        root.querySelectorAll('input[type="password"]').forEach(inp => {
            if (inp.parentElement.classList.contains('nt-pass')) return;
            const w = document.createElement('span');
            w.className = 'nt-pass';
            inp.replaceWith(w);
            const b = document.createElement('button');
            b.type = 'button';
            b.className = 'nt-eye';
            b.tabIndex = -1;
            const set = show => { inp.type = show ? 'text' : 'password'; b.innerHTML = show ? EYE_OFF : EYE; b.dataset.tip = show ? 'Hide password' : 'Show password'; b.setAttribute('aria-label', b.dataset.tip); };
            b.onclick = e => { e.preventDefault(); const pos = inp.selectionStart; set(inp.type === 'password'); inp.focus(); try { inp.setSelectionRange(pos, pos); } catch (err) { /* */ } };
            w.append(inp, b);
            set(false);
        });
    }

    /* ================= State ================= */
    let keys = null, books = [], tags = [], notes = [], trashDays = 30;
    let view = location.hash === '#yaddas' ? { type: 'storage', id: null } : { type: 'all', id: null };
    let layout = localStorage.getItem('nt-layout') || 'grid';
    const bookName = id => books.find(b => b.id === id)?.name || '';
    const tagName = id => tags.find(t => t.id === id)?.name || '';

    async function loadState() {
        const r = await request(API + '?action=state');
        keys = r.keys;
        trashDays = r.trash_days || 30;
        if (r.usage) setUsage(r.usage);
        return r;
    }
    // Decrypt everything. If one fails, the key is wrong.
    async function decryptAll(r) {
        books = await Promise.all(r.books.map(async b => ({ id: b.id, sort: b.sort, name: (await open(b.cipher)).n })));
        tags = await Promise.all(r.tags.map(async t => ({ id: t.id, name: (await open(t.cipher)).n })));
        notes = await Promise.all(r.notes.map(async n => {
            const o = await open(n.cipher);
            const html = sanitize(o.h || '');
            return { ...n, cipher: undefined, title: o.t || '', html, text: plain(html) };
        }));
        books.sort((a, b) => a.name.localeCompare(b.name, 'az'));
        tags.sort((a, b) => a.name.localeCompare(b.name, 'az'));
    }

    /* ================= Lock: setup, unlock, recovery ================= */
    const lock = $('lock');
    function lockScreen(html) { lock.innerHTML = `<div class="nt-lock-card">${html}</div>`; lock.hidden = false; document.body.classList.add('is-locked'); addEyes(lock); }
    // On phones search is an icon: it expands across the header on tap and closes when empty and unfocused, or with Esc
    const searchBox = document.querySelector('.nt-search');
    const narrow = matchMedia('(max-width: 820px)');
    // If text remains when it closes, the filter stays active: a dot shows on the icon (tap to reopen)
    const closeSearch = (clear = false) => {
        if (clear && $('search').value) { $('search').value = ''; $('search').dispatchEvent(new Event('input')); }
        searchBox.classList.remove('is-open');
        searchBox.classList.toggle('has-query', !!$('search').value);
        $('search').blur();
    };
    searchBox.addEventListener('click', e => {
        if (e.target.closest('#searchClose')) return;
        if (!narrow.matches || searchBox.classList.contains('is-open') || $('search').disabled) return;
        searchBox.classList.add('is-open');
        $('search').focus();
    });
    $('searchClose').addEventListener('click', e => { e.preventDefault(); e.stopPropagation(); closeSearch(true); });
    // Closes on a tap anywhere else (search opened on a phone)
    document.addEventListener('pointerdown', e => {
        if (searchBox.classList.contains('is-open') && !searchBox.contains(e.target)) closeSearch(false);
    }, true);
    $('search').addEventListener('keydown', e => { if (e.key === 'Escape') closeSearch(true); else if (e.key === 'Enter' && narrow.matches) closeSearch(false); });
    function unlocked() { lock.hidden = true; lock.innerHTML = ''; document.body.classList.remove('is-locked'); $('search').disabled = false; $('newBtn').disabled = false; $('lockBtn').hidden = false; $('settingsBtn').hidden = false; }
    const busy = (btn, on, text) => { btn.disabled = on; if (text) { btn.dataset.t ??= btn.innerHTML; btn.innerHTML = on ? `<span class="nt-spin"></span>${text}` : btn.dataset.t; } };
    const strength = p => {
        let s = 0;
        if (p.length >= 8) s++; if (p.length >= 12) s++; if (p.length >= 16) s++;
        if (/[a-zəğıöşüç]/.test(p) && /[A-ZƏĞIÖŞÜÇ]/.test(p)) s++; if (/\d/.test(p)) s++; if (/[^\wəğıöşüçƏĞIÖŞÜÇ]/.test(p)) s++;
        return Math.min(4, Math.floor(s * 4 / 6));
    };

    function showSetup() {
        lockScreen(`<span class="nt-lock-ic">${I.shield}</span><h2>Protect your notes</h2>
            <p>Your notes are <b>end-to-end encrypted</b>: titles, text, notebook and tag names are encrypted in your browser with this password before they reach the server. Nobody on the server side, us included, can read them.</p>
            <form id="setupForm" class="nt-lock-form" autocomplete="off">
                <label>Note password <small>(different from your account password)</small><input class="nt-input" type="password" name="p1" minlength="8" required autocomplete="new-password"></label>
                <div class="nt-meter" id="meter"><i></i><span>At least 8 characters</span></div>
                <label>Repeat the password<input class="nt-input" type="password" name="p2" required autocomplete="new-password"></label>
                <label class="nt-check-row"><input type="checkbox" name="remember" checked> Keep unlocked on this device <small>(do not ask for the password every time)</small></label>
                <p class="nt-warn">${I.key}<span>If you forget the password, <b>nobody</b> can open your notes. In the next step you get a <b>recovery code</b>: keep it somewhere safe.</span></p>
                <button type="submit" class="nt-btn is-primary is-wide">Davam et</button>
            </form>`);
        const f = $('setupForm');
        f.p1.oninput = () => {
            const s = strength(f.p1.value);
            $('meter').dataset.s = f.p1.value ? s : '';
            $('meter').querySelector('span').textContent = !f.p1.value ? 'At least 8 characters' : f.p1.value.length < 8 ? 'Too short' : ['Weak', 'Fair', 'Good', 'Strong', 'Very strong'][s];
        };
        f.onsubmit = async e => {
            e.preventDefault();
            if (f.p1.value.length < 8) return toast('The password must be at least 8 characters', 'error');
            if (f.p1.value !== f.p2.value) return toast('The passwords do not match', 'error');
            const btn = f.querySelector('[type=submit]');
            busy(btn, true, 'Creating the key…');
            try {
                const dek = await crypto.subtle.generateKey({ name: 'AES-GCM', length: 256 }, true, ['encrypt', 'decrypt']);
                const salt = rnd(16), rsalt = rnd(16), code = newRecovery();
                const [wp, wr] = await Promise.all([wrap(dek, await kek(f.p1.value, salt, KDF_ITER)), wrap(dek, await kek(normRecovery(code), rsalt, KDF_ITER))]);
                await post({ action: 'setup', salt: b64(salt), iterations: KDF_ITER, wrapped_pass: wp, recovery_salt: b64(rsalt), wrapped_recovery: wr });
                // The working key is a non-extractable copy (so it cannot be exported from memory)
                DEK = await crypto.subtle.importKey('raw', await crypto.subtle.exportKey('raw', dek), { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
                if (f.remember.checked) await KDB.put(DEK);
                await showRecovery(code, true);
                await start();
            } catch (err) { toast(err.message, 'error'); busy(btn, false, 'Creating the key…'); }
        };
    }

    function showRecovery(code, first) {
        return new Promise(resolve => {
            lockScreen(`<span class="nt-lock-ic is-key">${I.key}</span><h2>Your recovery code</h2>
                <p>If you forget your note password, this code is the <b>only</b> way to open your notes. Write it on paper or keep it in a password manager. It will not be shown again.</p>
                <div class="nt-code" id="code">${esc(code)}</div>
                <div class="nt-code-acts"><button type="button" class="nt-btn" id="copyCode">Copy</button><button type="button" class="nt-btn" id="saveCode">Download as a file</button></div>
                <label class="nt-check-row"><input type="checkbox" id="saved"> I saved the recovery code in a safe place</label>
                <button type="button" class="nt-btn is-primary is-wide" id="doneCode" disabled>${first ? 'Go to my notes' : 'Done'}</button>`);
            $('copyCode').onclick = () => navigator.clipboard.writeText(code).then(() => toast('Recovery code copied', 'success'));
            $('saveCode').onclick = () => {
                const url = URL.createObjectURL(new Blob([`./bulud Note recovery code\n\n${code}\n\nWith this code you can open your notes even if you forget the note password. Do not show it to anyone.\n`], { type: 'text/plain' }));
                Object.assign(document.createElement('a'), { href: url, download: 'bulud-notes-recovery-code.txt' }).click();
                setTimeout(() => URL.revokeObjectURL(url), 5000);
            };
            $('saved').onchange = e => { $('doneCode').disabled = !e.target.checked; };
            $('doneCode').onclick = () => resolve();
        });
    }

    // locked: the user pressed "Lock notes" themselves, so explain what happened
    function showUnlock(error = '', locked = false) {
        lockScreen(`<span class="nt-lock-ic">${I.lock}</span><h2>${locked ? 'Notes locked' : 'Notes are locked'}</h2>
            <p>${locked
                ? 'The key was <b>removed</b> from this browser. Anyone who opens Note on this computer now cannot read anything without the note password. Enter the password to continue.'
                : 'Your notes are end-to-end encrypted. Enter your note password to open them.'}</p>
            <form id="unlockForm" class="nt-lock-form" autocomplete="off">
                <input class="nt-input" type="password" name="p" placeholder="Note password" required autocomplete="current-password">
                ${window.NOTE_DEMO_PASSWORD ? `<p class="nt-demo-hint">Demo account, note password: <code>${esc(window.NOTE_DEMO_PASSWORD)}</code> <button type="button" class="nt-link-btn" id="demoFill">Fill in</button></p>` : ''}
                ${error ? `<p class="nt-err">${esc(error)}</p>` : ''}
                <label class="nt-check-row"><input type="checkbox" name="remember"> Keep unlocked on this device <small>(do not ask for the password next time)</small></label>
                <button type="submit" class="nt-btn is-primary is-wide">Open</button>
                <button type="button" class="nt-link-btn" id="useRecovery">Forgot the password? Open with the recovery code</button>
            </form>
            <div class="nt-lock-exit">
                <form method="post" action="${esc(API.replace(/api\/notes\.php$/, 'logout.php'))}"><input type="hidden" name="_csrf" value="${esc(CSRF)}"><button type="submit" class="nt-btn">${svg('<path d="M15 4h3a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2h-3M10 17l-5-5 5-5M5 12h11"/>')}Sign out</button></form>
            </div>`);
        const f = $('unlockForm');
        $('useRecovery').onclick = showRecoveryUnlock;
        if ($('demoFill')) $('demoFill').onclick = () => { f.p.value = window.NOTE_DEMO_PASSWORD; f.p.focus(); };
        f.onsubmit = async e => {
            e.preventDefault();
            const btn = f.querySelector('[type=submit]');
            busy(btn, true, 'Opening…');
            try {
                DEK = await unwrap(keys.wrapped_pass, await kek(f.p.value, unb64(keys.salt), keys.iterations));
            } catch (err) { return showUnlock('Wrong password.'); }
            if (f.remember.checked) await KDB.put(DEK);
            await start();
        };
    }

    function showRecoveryUnlock() {
        lockScreen(`<span class="nt-lock-ic is-key">${I.key}</span><h2>Open with the recovery code</h2>
            <p>Enter the 32-character code you got during setup (dashes and spaces do not matter). Then you will set a new note password.</p>
            <form id="recForm" class="nt-lock-form" autocomplete="off">
                <input class="nt-input nt-mono" name="c" placeholder="XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX" required spellcheck="false">
                <button type="submit" class="nt-btn is-primary is-wide">Open</button>
                <button type="button" class="nt-link-btn" id="backUnlock">Open with the password</button>
                <button type="button" class="nt-link-btn is-danger" id="resetAll">No password and no recovery code: delete everything and start again</button>
            </form>`);
        const f = $('recForm');
        f.c.focus();
        $('backUnlock').onclick = () => showUnlock();
        $('resetAll').onclick = resetAll;
        f.onsubmit = async e => {
            e.preventDefault();
            const btn = f.querySelector('[type=submit]');
            busy(btn, true, 'Opening…');
            let dek;
            try { dek = await unwrap(keys.wrapped_recovery, await kek(normRecovery(f.c.value), unb64(keys.recovery_salt), keys.iterations), true); }
            catch (err) { busy(btn, false, 'Opening…'); return toast('Wrong recovery code', 'error'); }
            // New note password
            lockScreen(`<span class="nt-lock-ic">${I.shield}</span><h2>New note password</h2><p>The recovery code is correct. Now set a new password.</p>
                <form id="newPass" class="nt-lock-form" autocomplete="off">
                    <input class="nt-input" type="password" name="p1" placeholder="New password (at least 8 characters)" minlength="8" required autocomplete="new-password">
                    <input class="nt-input" type="password" name="p2" placeholder="Repeat" required autocomplete="new-password">
                    <button type="submit" class="nt-btn is-primary is-wide">Save and open</button></form>`);
            const g = $('newPass');
            g.p1.focus();
            g.onsubmit = async ev => {
                ev.preventDefault();
                if (g.p1.value.length < 8 || g.p1.value !== g.p2.value) return toast('The password must be at least 8 characters and typed the same twice', 'error');
                const salt = rnd(16);
                await post({ action: 'rekey', salt: b64(salt), iterations: KDF_ITER, wrapped_pass: await wrap(dek, await kek(g.p1.value, salt, KDF_ITER)) });
                DEK = await crypto.subtle.importKey('raw', await crypto.subtle.exportKey('raw', dek), { name: 'AES-GCM' }, false, ['encrypt', 'decrypt']);
                toast('New note password set', 'success');
                await start();
            };
        };
    }

    async function resetAll() {
        const v = await dialog({ title: 'Delete all notes?', text: 'Without the password and the recovery code the notes <b>cannot</b> be opened. To start again, all notes, notebooks and tags will be deleted <b>for good</b>. Type <b>DELETE</b> to confirm.', input: { placeholder: 'DELETE' }, ok: 'Delete all', danger: true });
        if (v !== 'DELETE') return;
        await post({ action: 'reset_all', confirm: 'DELETE' });
        await KDB.del();
        DEK = null;
        toast('Everything was deleted. Set a new password', 'info');
        boot();
    }

    async function lockNow() {
        // If the editor has unsaved changes, encrypt and save them first, then forget the key
        if (ed?.dirty) await flush(true);
        closeEditor(true);
        DEK = null;
        notes = []; books = []; tags = [];
        await KDB.del();
        sel.clear();
        render();
        $('search').disabled = true; $('newBtn').disabled = true; $('lockBtn').hidden = true; $('settingsBtn').hidden = true;
        showUnlock('', true);
    }
    $('lockBtn').onclick = lockNow;

    // Settings: change the password, new recovery code
    $('settingsBtn').onclick = async () => {
        const w = $('dlg');
        w.innerHTML = `<div class="nt-dlg is-wide" role="dialog" aria-modal="true"><h2>Note password and recovery code</h2>
            <form id="chPass" class="nt-lock-form" autocomplete="off"><h3>Change password</h3>
                <input class="nt-input" type="password" name="old" placeholder="Current password" required autocomplete="current-password">
                <input class="nt-input" type="password" name="p1" placeholder="New password (at least 8 characters)" minlength="8" required autocomplete="new-password">
                <input class="nt-input" type="password" name="p2" placeholder="Repeat the new password" required autocomplete="new-password">
                <button type="submit" class="nt-btn is-primary">Change password</button></form>
            <form id="newRec" class="nt-lock-form" autocomplete="off"><h3>New recovery code</h3>
                <p>The old code will stop working. Create a new one if you lost the code or someone saw it.</p>
                <input class="nt-input" type="password" name="old" placeholder="Current password" required autocomplete="current-password">
                <button type="submit" class="nt-btn">Create a new recovery code</button></form>
            <div class="nt-dlg-acts"><button type="button" class="nt-btn" data-close>Close</button></div></div>`;
        w.hidden = false;
        addEyes(w);
        const close = () => { w.hidden = true; w.innerHTML = ''; };
        w.onclick = e => { if (e.target.closest('[data-close]') || e.target === w) close(); };
        const dekFromPass = async p => unwrap(keys.wrapped_pass, await kek(p, unb64(keys.salt), keys.iterations), true);
        $('chPass').onsubmit = async e => {
            e.preventDefault();
            const f = e.target;
            if (f.p1.value.length < 8 || f.p1.value !== f.p2.value) return toast('The new password must be at least 8 characters and typed the same twice', 'error');
            let dek;
            try { dek = await dekFromPass(f.old.value); } catch (err) { return toast('Wrong current password', 'error'); }
            const salt = rnd(16);
            await post({ action: 'rekey', salt: b64(salt), iterations: KDF_ITER, wrapped_pass: await wrap(dek, await kek(f.p1.value, salt, KDF_ITER)) });
            await loadState();
            close();
            toast('Note password changed', 'success');
        };
        $('newRec').onsubmit = async e => {
            e.preventDefault();
            let dek;
            try { dek = await dekFromPass(e.target.old.value); } catch (err) { return toast('Wrong current password', 'error'); }
            const code = newRecovery(), rsalt = rnd(16);
            await post({ action: 'rekey_recovery', recovery_salt: b64(rsalt), wrapped_recovery: await wrap(dek, await kek(normRecovery(code), rsalt, KDF_ITER)) });
            await loadState();
            close();
            await showRecovery(code, false);
            unlocked();
        };
    };

    /* ================= List ================= */
    const sel = new Set();         // selected notes (for bulk actions)
    let lastSel = null;            // for Shift+click ranges
    let selKey = '';               // the last rendered selection (avoid needless redraws)
    let suppressClick = false;     // a click after dragging / area selection must not open a note
    const tr = () => view.type === 'trash';

    function visible() {
        if (view.type === 'storage') return [];
        const q = lower($('search').value.trim());
        return notes.filter(n => {
            if (view.type === 'trash') { if (!n.trashed) return false; }
            else if (n.trashed) return false;
            else if (view.type === 'archive') { if (!n.archived) return false; }
            else if (n.archived && !q) return false;
            if (view.type === 'book' && n.book !== view.id) return false;
            if (view.type === 'nobook' && n.book !== null) return false;
            if (view.type === 'tag' && !n.tags.includes(view.id)) return false;
            if (q && !lower(n.title).includes(q) && !lower(n.text).includes(q) && !n.tags.some(t => lower(tagName(t)).includes(q))) return false;
            return true;
        }).sort((a, b) => (b.pinned - a.pinned) || (b.pos - a.pos) || (b.id - a.id));
    }
    function cardHtml(n) {
        const c = COLORS[n.color]?.[1] || '';
        const t = !!n.trashed;
        const acts = t
            ? `<button type="button" class="nt-mini" data-a="restore" title="Restore">${I.restore}</button><button type="button" class="nt-mini is-danger" data-a="destroy" title="Delete forever">${I.trash}</button>`
            : `<button type="button" class="nt-mini" data-a="color" title="Colour">${I.color}</button>
               <button type="button" class="nt-mini" data-a="archive" title="${n.archived ? 'Unarchive' : 'Archive'}">${n.archived ? I.unarchive : I.archive}</button>
               <button type="button" class="nt-mini" data-a="trash" title="Delete (to the trash)">${I.trash}</button>`;
        const empty = !n.title && !n.text && !n.html.includes('<img');
        return `<article class="nt-card${c ? ' has-color' : ''}${sel.has(n.id) ? ' is-sel' : ''}" data-id="${n.id}" data-sec="${n.pinned && !t ? 'p' : 'r'}" style="${c ? `--nc:${c}` : ''}" tabindex="0">
            <button type="button" class="nt-selbox" data-a="select" title="Select" aria-label="Select">${I.check}</button>
            ${!t ? `<button type="button" class="nt-pin${n.pinned ? ' is-on' : ''}" data-a="pin" title="${n.pinned ? 'Unpin' : 'Pin to top'}">${I.pin}</button>` : ''}
            ${n.title ? `<h3>${esc(n.title)}</h3>` : ''}
            <div class="nt-card-body">${empty ? '<p class="nt-muted">Empty note</p>' : n.html}</div>
            ${n.tags.length || n.book ? `<div class="nt-card-tags">${n.book ? `<span class="nt-chip is-book">${I.book}${esc(bookName(n.book))}</span>` : ''}${n.tags.map(x => `<span class="nt-chip">${esc(tagName(x))}</span>`).join('')}</div>` : ''}
            <div class="nt-card-acts">${acts}</div></article>`;
    }
    // Columns: cards go left to right, row by row (so the order is clear when dragging). List view: one full-width column.
    const colCount = () => { const g = innerWidth <= 820 ? 10 : 14, min = innerWidth <= 820 ? 150 : 240; return layout === 'list' ? 1 : Math.max(1, Math.floor(($('notes').clientWidth + g) / (min + g))); };
    function gridHtml(list, sec) {
        const n = colCount();
        const cols = Array.from({ length: n }, () => []);
        list.forEach((x, i) => cols[i % n].push(cardHtml(x)));
        return `<div class="nt-cols" data-sec="${sec}" style="--cols:${n}">${cols.map(c => `<div class="nt-col">${c.join('')}</div>`).join('')}</div>`;
    }
    const titles = { all: 'Notes', archive: 'Archive', trash: 'Trash', nobook: 'Notes without a notebook' };
    function render() {
        const list = DEK ? visible() : [];
        for (const id of [...sel]) if (!list.some(n => n.id === id)) sel.delete(id);   // hidden notes leave the selection
        renderHead(list);
        const box = $('notes');
        box.className = 'nt-notes is-' + layout + (sel.size ? ' has-sel' : '');
        selKey = [...sel].join(',');
        if (!DEK) { box.innerHTML = ''; renderNav(); return; }
        $('storageBox').classList.toggle('is-on', view.type === 'storage');
        if (view.type === 'storage') { renderNav(); return renderStorage(); }
        const pinned = list.filter(n => n.pinned && !n.trashed), rest = list.filter(n => !n.pinned || n.trashed);
        const trashHead = tr() && list.length ? `<div class="nt-trash-head"><span>Notes in the trash are deleted automatically after ${trashDays} days.</span><button type="button" class="nt-btn is-danger" id="emptyTrash">${I.trash}Empty trash</button></div>` : '';
        const empty = {
            all: $('search').value ? 'Nothing found.' : 'No notes yet. Start with the "New note" button.',
            archive: 'The archive is empty.', trash: 'The trash is empty.', book: 'No notes in this notebook.', tag: 'No notes with this tag.', nobook: 'No notes without a notebook.',
        };
        box.innerHTML = trashHead + (list.length
            ? (pinned.length ? `<h4 class="nt-sec">Pinned</h4>${gridHtml(pinned, 'p')}${rest.length ? '<h4 class="nt-sec">Others</h4>' : ''}` : '') + (rest.length ? gridHtml(rest, 'r') : '')
            : `<div class="nt-empty">${I.notes}<p>${empty[view.type]}</p></div>`);
        $('emptyTrash')?.addEventListener('click', async () => {
            if (!(await dialog({ title: 'Empty the trash?', text: 'All notes in it will be deleted <b>for good</b>. This cannot be undone.', ok: 'Empty', danger: true }))) return;
            await post({ action: 'trash_empty' });
            notes = notes.filter(n => !n.trashed);
            render();
        });
        renderNav();
    }
    let lastCols = 0;
    new ResizeObserver(() => { const c = colCount(); if (c !== lastCols) { lastCols = c; if (DEK && view.type !== 'storage') render(); } }).observe($('notes'));

    // Header: normally the name, count, "Select all" and view toggle; with a selection, the selection bar 
    function renderHead(list) {
        const h = $('head');
        if (!DEK) { h.innerHTML = '<h1>Notes</h1>'; return; }
        if (sel.size) {
            const chosen = notes.filter(n => sel.has(n.id));
            const allPinned = chosen.every(n => n.pinned), allArch = chosen.every(n => n.archived);
            const b = (op, icon, label, cls = '') => `<button type="button" class="nt-selbtn ${cls}" data-bulk="${op}">${icon}<span>${label}</span></button>`;
            h.innerHTML = `<div class="nt-selbar"><button type="button" class="nt-mini" data-bulk="clear" title="Clear selection (Esc)">${I.x}</button>
                <b class="nt-selcount">${sel.size} selected</b>
                ${sel.size < list.length ? `<button type="button" class="nt-link-btn" data-bulk="all">Select all (${list.length})</button>` : ''}
                <div class="nt-selacts">${tr()
                    ? b('restore', I.restore, 'Restore') + b('delete', I.trash, 'Delete forever', 'is-danger')
                    : b(allPinned ? 'unpin' : 'pin', I.pin, allPinned ? 'Unpin' : 'Pin') + b('color', I.color, 'Colour') + b('book', I.book, 'Move to notebook') + b('tags', I.tag, 'Tags')
                      + b(allArch ? 'unarchive' : 'archive', allArch ? I.unarchive : I.archive, allArch ? 'Unarchive' : 'Archive') + b('trash', I.trash, 'Delete', 'is-danger')}</div></div>`;
            return;
        }
        if (view.type === 'storage') { h.innerHTML = '<h1>Storage</h1><span class="nt-count">Space used by your notes</span>'; return; }
        const title = view.type === 'book' ? bookName(view.id) : view.type === 'tag' ? '# ' + tagName(view.id) : titles[view.type];
        h.innerHTML = `<h1>${esc(title)}</h1><span class="nt-count">${list.length ? `${list.length} notes` : ''}</span><span class="nt-gap"></span>
            ${list.length ? `<button type="button" class="nt-link-btn" data-bulk="all" title="Ctrl+A">${I.check}Select all</button>` : ''}
            <div class="nt-vt" role="group" aria-label="View">
                <button type="button" class="nt-vt-btn${layout === 'list' ? ' is-on' : ''}" data-layout="list" title="List" aria-label="List view">${svg('<path d="M8 6h13M8 12h13M8 18h13M3.5 6h.01M3.5 12h.01M3.5 18h.01"/>')}</button>
                <button type="button" class="nt-vt-btn${layout === 'grid' ? ' is-on' : ''}" data-layout="grid" title="Grid" aria-label="Grid view">${svg('<rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/>')}</button>
            </div>`;
    }
    $('head').addEventListener('click', e => {
        const lb = e.target.closest('[data-layout]');
        if (lb) { layout = lb.dataset.layout; localStorage.setItem('nt-layout', layout); return render(); }
        const b = e.target.closest('[data-bulk]');
        if (!b) return;
        const op = b.dataset.bulk;
        if (op === 'clear') { sel.clear(); return render(); }
        if (op === 'all') return selectAll();
        if (op === 'color') return pickColor(b, null, c => bulk('color', c));
        if (op === 'book') return pickBook(b, null, id => bulk('book', id || 0));
        if (op === 'tags') return pickTagsBulk(b);
        bulk(op);
    });
    function selectAll() { visible().forEach(n => sel.add(n.id)); render(); }

    /* ---- Storage: sidebar box and detailed view ---- */
    const fmt = b => (b < 1024 ? b + ' B' : b < 1048576 ? (b / 1024).toFixed(1) + ' KB' : b < 1073741824 ? (b / 1048576).toFixed(1) + ' MB' : (b / 1073741824).toFixed(2) + ' GB');
    function setUsage(u) {
        if (!u) return;
        $('storageText').textContent = fmt(u.used) + ' / ' + fmt(u.quota);
        $('storageBar').style.width = Math.min(100, u.percent) + '%';
        $('storageBox').dataset.level = u.level;
        $('storageFoot').textContent = u.level === 'full' ? 'Storage is full' : `${u.percent}% used · ${fmt(u.free)} free`;
    }
    $('storageBox').addEventListener('click', e => { e.preventDefault(); if (DEK) goView('storage', null); });

    const BOOK_COLORS = ['#f0a020', '#e8590c', '#2f9e44', '#1c7ed6', '#ae3ec9', '#d6336c', '#0ca678', '#5c7cfa', '#f59f00', '#868e96'];
    let storageSeq = 0;
    async function renderStorage() {
        const box = $('notes');
        box.className = 'nt-notes is-storage';
        if (!box.querySelector('.nt-sv')) box.innerHTML = '<div class="nt-empty"><p><span class="nt-spin"></span>Calculating…</p></div>';
        const my = ++storageSeq;
        let r;
        try { r = await request(API + '?action=storage'); }
        catch (e) { if (my === storageSeq) box.innerHTML = `<div class="nt-empty"><p>${esc(e.message)}</p></div>`; return; }
        if (my !== storageSeq || view.type !== 'storage') return;
        setUsage(r.usage);
        const u = r.usage, q = Math.max(1, u.quota);
        // Other modules: name and size only (the detailed breakdown is in each module)
        const others = (r.modules || []).filter(m => m.slug !== 'note');
        const pct = s => (s / q * 100);
        const pctTxt = s => { const p = pct(s); return p > 0 && p < .01 ? '<0.01%' : p.toFixed(2) + '%'; };
        const sum = list => list.reduce((a, n) => a + (n.bytes || 0), 0);
        // Note's breakdown exists only here: it is computed in the browser from decrypted data (the server never sees notebook names or titles)
        const total = sum(notes);
        const imgPart = n => {
            const m = n.html.match(/src="data:[^"]+"/g);
            if (!m) return 0;
            return Math.round((n.bytes || 0) * Math.min(1, m.reduce((a, s) => a + s.length, 0) / Math.max(1, n.html.length + n.title.length)));
        };
        const img = notes.reduce((a, n) => a + imgPart(n), 0);
        const states = [
            { label: 'Active notes', color: '#f0a020', list: notes.filter(n => !n.trashed && !n.archived), go: 'view:all' },
            { label: 'Archive', color: '#868e96', list: notes.filter(n => !n.trashed && n.archived), go: 'view:archive' },
            { label: 'Zibil qutusu', color: '#c92a2a', list: notes.filter(n => n.trashed), go: 'view:trash', striped: true },
        ].filter(x => x.list.length).map(x => ({ ...x, size: sum(x.list), sub: `${x.list.length} notes` }));
        const content = total ? [
            { label: 'Text', color: '#f0a020', size: total - img, sub: 'titles, text, lists' },
            img && { label: 'Images', color: '#0ca678', size: img, sub: `${notes.filter(n => imgPart(n)).length} notes` },
        ].filter(Boolean) : [];
        const byBook = [...books.map((b, i) => ({ label: b.name, color: BOOK_COLORS[i % BOOK_COLORS.length], list: notes.filter(n => n.book === b.id), go: 'book:' + b.id })),
            { label: 'No notebook', color: '#adb5bd', list: notes.filter(n => n.book === null), go: books.length ? 'view:nobook' : 'view:all' }]
            .filter(x => x.list.length).map(x => ({ ...x, size: sum(x.list), sub: `${x.list.length} notes` })).sort((a, b) => b.size - a.size);
        const biggest = [...notes].sort((a, b) => (b.bytes || 0) - (a.bytes || 0)).slice(0, 8)
            .map(n => ({ label: n.title || n.text.slice(0, 60) || 'Untitled note', color: COLORS[n.color]?.[1] || '#adb5bd', size: n.bytes || 0, sub: n.trashed ? 'in the trash' : n.archived ? 'archived' : (n.book ? bookName(n.book) : 'no notebook'), go: 'note:' + n.id }));
        const row = (x, of) => `<button type="button" class="nt-sv-item" style="--x:${x.color}" ${x.go ? `data-go="${esc(x.go)}"` : 'disabled'}>
                <span class="nt-sv-dot${x.striped ? ' is-striped' : ''}"></span>
                <span class="nt-sv-name"><b>${esc(x.label)}</b><small>${esc(x.sub || '')}</small></span>
                <span class="nt-sv-mini"><i style="width:${of ? Math.max(1.5, x.size / of * 100) : 0}%"></i></span>
                <span class="nt-sv-size"><b>${fmt(x.size)}</b><small>${pctTxt(x.size)}</small></span></button>`;
        const section = (title, extra, items, of) => items.length ? `<section class="nt-sv-box"><div class="nt-sv-h"><span>${title}</span><span>${extra}</span></div><div class="nt-sv-list">${items.map(x => row(x, of)).join('')}</div></section>` : '';
        // Bar: Note by state (active, archived, trash), then other modules as one segment
        const segs = [...states.map(x => ({ label: 'Note — ' + x.label.toLowerCase(), color: x.color, size: x.size, striped: x.striped })), ...others.map(m => ({ label: m.title, color: m.color, size: m.size }))].filter(x => x.size);
        box.innerHTML = `<div class="nt-sv">
            <div class="nt-sv-card">
                <div class="nt-sv-top">
                    <div><div class="nt-sv-big">${fmt(u.used)}</div><div class="nt-muted">${fmt(u.quota)} storage · ${u.percent}%</div></div>
                    <div class="nt-sv-free"><b>${fmt(u.free)}</b><span>free</span></div>
                </div>
                <div class="nt-sv-bar" role="img" aria-label="Storage breakdown">${segs.map(m => `<span class="nt-sv-seg${m.striped ? ' is-striped' : ''}" style="width:${Math.max(.5, pct(m.size))}%;--x:${m.color}" data-tip="${esc(m.label)}: ${fmt(m.size)} · ${pctTxt(m.size)}"></span>`).join('')}<span class="nt-sv-seg is-free" data-tip="Free: ${fmt(u.free)}"></span></div>
                <div class="nt-sv-legend"><span><i style="background:#f0a020"></i>Note <b>${fmt(total)}</b></span>${others.map(m => `<span><i style="background:${m.color}"></i>${esc(m.title)} <b>${fmt(m.size)}</b></span>`).join('')}<span><i class="is-free"></i>Free <b>${fmt(u.free)}</b></span></div>
            </div>
            <div class="nt-sv-grid">
                ${section('<b>Note</b> · by state', `${fmt(total)} · ${notes.length} notes`, states, total)}
                ${section('<b>Note</b> · content', '', content, total)}
                ${section('<b>Note</b> · notebooks', `${books.length} notebooks`, byBook, total)}
                ${section('<b>Note</b> · largest notes', '', biggest, total)}
                ${others.length ? `<section class="nt-sv-box is-others"><div class="nt-sv-h"><span>Other modules</span><span>${fmt(others.reduce((a, m) => a + m.size, 0))}</span></div><div class="nt-sv-list">${others.map(m => `<a class="nt-sv-item is-module" href="${esc(m.url)}" style="--x:${m.color}" data-tip="Open for the detailed breakdown"><span class="nt-sv-dot"></span><span class="nt-sv-name"><b>${esc(m.title)}</b></span><span class="nt-sv-size"><b>${fmt(m.size)}</b><small>${pctTxt(m.size)}</small></span></a>`).join('')}</div></section>` : ''}
            </div>
            ${notes.length ? '' : '<p class="nt-muted nt-sv-empty">No notes yet.</p>'}
            <p class="nt-sv-note">${I.lock}Sizes are the encrypted (server-side) sizes, which is what counts towards the storage limit. Notebook names, titles and image share are only computed in your browser; the server never sees them.</p>
        </div>`;
    }
    $('notes').addEventListener('click', e => {
        const b = e.target.closest('.nt-sv-item[data-go]');
        if (!b) return;
        const [kind, val] = [b.dataset.go.slice(0, b.dataset.go.indexOf(':')), b.dataset.go.slice(b.dataset.go.indexOf(':') + 1)];
        if (kind === 'url') location.href = val;
        else if (kind === 'view') goView(val, null);
        else if (kind === 'book') goView('book', +val);
        else if (kind === 'note') { const n = notes.find(x => x.id === +val); if (n) openEditor(n); }
    });

    /* ---- Bulk actions ---- */
    const confirmTrash = k => dialog({ title: k > 1 ? `Delete ${k} notes?` : 'Delete the note?', text: `${k > 1 ? 'The selected notes' : 'The note'} will go to the trash; you can restore ${k > 1 ? 'them' : 'it'} within ${trashDays} days.`, ok: 'Delete', danger: true });
    async function bulk(op, value = 0, ids = null) {
        const fromSel = !ids;
        ids = ids || [...sel];
        if (!ids.length) return;
        if (op === 'trash' && !(await confirmTrash(ids.length))) return;
        if (op === 'delete' && !(await dialog({ title: ids.length > 1 ? `Delete ${ids.length} notes for good?` : 'Delete for good?', text: 'This cannot be undone.', ok: 'Delete forever', danger: true }))) return;
        try { await post({ action: 'note_bulk', ids: JSON.stringify(ids), op, value }); }
        catch (e) { return toast(e.message, 'error'); }
        const set = new Set(ids), now = new Date().toISOString();
        for (const n of notes) {
            if (!set.has(n.id)) continue;
            if (op === 'pin') n.pinned = true;
            else if (op === 'unpin') n.pinned = false;
            else if (op === 'archive') { n.archived = true; n.pinned = false; }
            else if (op === 'unarchive') n.archived = false;
            else if (op === 'trash') { n.trashed = now; n.pinned = false; }
            else if (op === 'restore') n.trashed = null;
            else if (op === 'color') n.color = value;
            else if (op === 'book') n.book = value || null;
            else if (op === 'tag_add' && !n.tags.includes(value)) n.tags.push(value);
            else if (op === 'tag_remove') n.tags = n.tags.filter(t => t !== value);
        }
        if (op === 'delete') notes = notes.filter(n => !set.has(n.id));
        const msg = { pin: 'Pinned', unpin: 'Unpinned', archive: 'Archived', unarchive: 'Unarchived', trash: 'Moved to the trash', restore: 'Restored', delete: 'Deleted for good', book: 'Moved to the notebook' }[op];
        if (fromSel && !['color', 'tag_add', 'tag_remove'].includes(op)) sel.clear();
        else if (op === 'delete' || op === 'trash' || op === 'restore') ids.forEach(id => sel.delete(id));
        render();
        if (op === 'trash') toastUndo(`${ids.length > 1 ? ids.length + ' notes' : 'Note'} moved to the trash`, () => bulk('restore', 0, ids));
        else if (msg && (ids.length > 1 || !['pin', 'unpin', 'book'].includes(op))) toast(`${msg}${ids.length > 1 ? ` (${ids.length})` : ''}`, op === 'delete' ? 'info' : 'success');
    }

    /* ---- Selection menus (card, editor, bulk) ---- */
    function pickColor(anchor, cur, cb) {
        popup(anchor, `<div class="nt-colors">${COLORS.map(([name, c], i) => `<button type="button" class="nt-sw${cur === i ? ' is-on' : ''}" data-c="${i}" title="${esc(name)}" style="${c ? `--nc:${c}` : ''}">${cur === i ? I.check : ''}</button>`).join('')}</div>`, (e, close) => {
            const b = e.target.closest('[data-c]');
            if (!b) return;
            close();
            cb(+b.dataset.c);
        });
    }
    function colorPop(anchor, n, after) { pickColor(anchor, n.color, c => { n.color = c; after(); }); }
    function pickBook(anchor, cur, cb) {
        popup(anchor, `<div class="nt-menu"><h5>Move to notebook</h5>
            <button type="button" data-b="" class="${cur === null ? 'is-on' : ''}">${I.x}No notebook</button>
            ${books.map(b => `<button type="button" data-b="${b.id}" class="${cur === b.id ? 'is-on' : ''}">${I.book}${esc(b.name)}</button>`).join('')}
            <button type="button" data-new="1" class="is-add">${I.plus}New notebook…</button></div>`, async (e, close) => {
            const b = e.target.closest('[data-b], [data-new]');
            if (!b) return;
            close();
            if (b.dataset.new) { await createNamed('book', obj => cb(obj.id)); return; }
            cb(b.dataset.b ? +b.dataset.b : null);
        });
    }
    // Bulk tags: if all have it, it is removed; if none or some have it, it is added to all
    function pickTagsBulk(anchor, ids = [...sel]) {
        const chosen = () => notes.filter(n => ids.includes(n.id));
        const state = id => { const c = chosen(); const k = c.filter(n => n.tags.includes(id)).length; return k === 0 ? 'none' : k === c.length ? 'all' : 'some'; };
        const draw = () => `<div class="nt-menu"><h5>Tags (${ids.length} notes)</h5>
            ${tags.map(t => `<button type="button" data-t="${t.id}" class="nt-tagrow is-${state(t.id)}"><i class="nt-cb"></i>${esc(t.name)}</button>`).join('') || '<p class="nt-muted">No tags yet</p>'}
            <button type="button" data-new="1" class="is-add">${I.plus}New tag…</button></div>`;
        popup(anchor, draw(), async (e, close) => {
            const b = e.target.closest('[data-t]');
            if (b) { const id = +b.dataset.t; await bulk(state(id) === 'all' ? 'tag_remove' : 'tag_add', id, ids); $('pop').innerHTML = draw(); return; }
            if (e.target.closest('[data-new]')) { close(); await createNamed('tag', obj => bulk('tag_add', obj.id, ids)); }
        });
    }

    /* ---- Sol menyu ---- */
    function renderNav() {
        const live = notes.filter(n => !n.trashed);
        const cnt = f => live.filter(f).length;
        const item = (type, id, icon, label, count, more = '') =>
            `<button type="button" class="nt-nav-item${view.type === type && view.id === id ? ' is-on' : ''}" data-view="${type}" data-id="${id ?? ''}">
                <span class="nt-nav-ic">${icon}</span><span class="nt-nav-lbl">${esc(label)}</span>
                <span class="nt-nav-end">${count ? `<em>${count}</em>` : ''}${more ? `<i class="nt-nav-more" data-more="${more}" data-id="${id}" title="More" role="button">${svg('<circle cx="5" cy="12" r="1.4" fill="currentColor"/><circle cx="12" cy="12" r="1.4" fill="currentColor"/><circle cx="19" cy="12" r="1.4" fill="currentColor"/>')}</i>` : ''}</span></button>`;
        const sec = (title, kind, body, hint) => `<section class="nt-nav-sec"><div class="nt-nav-h"><span>${title}</span><button type="button" class="nt-nav-add" data-add="${kind}" title="${kind === 'book' ? 'New notebook' : 'New tag'}">${I.plus}</button></div>${body || `<p class="nt-nav-hint">${hint}</p>`}</section>`;
        $('nav').innerHTML = !DEK ? '' : `
            <div class="nt-nav-grp">${item('all', null, I.notes, 'All notes', cnt(n => !n.archived))}</div>
            ${sec('Notebooks', 'book', books.map(b => item('book', b.id, I.book, b.name, cnt(n => n.book === b.id && !n.archived), 'book')).join('')
                + (live.some(n => n.book === null) && books.length ? item('nobook', null, svg('<path d="M4 5a2 2 0 0 1 2-2h13v16H6a2 2 0 0 0-2 2Z" stroke-dasharray="3 3"/>'), 'No notebook', cnt(n => n.book === null && !n.archived)) : ''), 'Create notebooks to sort notes by topic')}
            ${sec('Tags', 'tag', tags.map(t => item('tag', t.id, I.tag, t.name, cnt(n => n.tags.includes(t.id)), 'tag')).join(''), 'Group notes with tags (e.g. important)')}
            <div class="nt-nav-grp">${item('archive', null, I.archive, 'Archive', cnt(n => n.archived))}${item('trash', null, I.trash, 'Trash', notes.filter(n => n.trashed).length)}</div>`;
    }
    $('nav').addEventListener('click', async e => {
        const more = e.target.closest('[data-more]'), add = e.target.closest('[data-add]');
        if (more || add) { e.stopPropagation(); e.preventDefault(); }
        if (add) return createNamed(add.dataset.add);
        if (more) {
            const kind = more.dataset.more, id = +more.dataset.id;
            return popup(more, `<div class="nt-menu"><button type="button" data-m="ren">${I.edit}Rename</button><button type="button" data-m="del" class="is-danger">${I.trash}Delete</button></div>`, (ev, close) => {
                const m = ev.target.closest('[data-m]')?.dataset.m;
                if (!m) return;
                close();
                (m === 'ren' ? renameNamed : deleteNamed)(kind, id);
            });
        }
        const it = e.target.closest('[data-view]');
        if (it) goView(it.dataset.view, it.dataset.id ? +it.dataset.id : null);
    });
    // Context menu on notebooks and tags
    $('nav').addEventListener('contextmenu', e => {
        const it = e.target.closest('[data-view="book"], [data-view="tag"]');
        if (!it) return;
        e.preventDefault();
        popClose?.();
        const kind = it.dataset.view, id = +it.dataset.id;
        it.classList.add('is-ctx');
        openCtx(e.clientX, e.clientY, [
            ['open', kind === 'book' ? I.book : I.tag, 'Open'],
            ['new', I.plus, kind === 'book' ? 'New note in this notebook' : 'New note with this tag'],
            '-',
            ['ren', I.edit, 'Rename'],
            ['del', I.trash, kind === 'book' ? 'Delete notebook' : 'Delete tag', 'is-danger'],
        ], cmd => {
            if (cmd === 'open' || cmd === 'new') { goView(kind, id); if (cmd === 'new') openEditor(null); }
            else if (cmd === 'ren') renameNamed(kind, id);
            else if (cmd === 'del') deleteNamed(kind, id);
        });
    });
    function goView(type, id) {
        view = { type, id };
        // #yaddas: a direct link to the storage view 
        history.replaceState(null, '', type === 'storage' ? '#yaddas' : location.pathname + location.search);
        sel.clear();
        document.body.classList.remove('is-nav');
        render();
    }
    async function renameNamed(kind, id) {
        const cur = kind === 'book' ? bookName(id) : tagName(id);
        const name = await dialog({ title: kind === 'book' ? 'Notebook name' : 'Tag name', input: { value: cur }, ok: 'Save' });
        if (!name || name === cur) return;
        await post({ action: kind + '_save', id, cipher: await seal({ n: name }) });
        (kind === 'book' ? books : tags).find(x => x.id === id).name = name;
        render();
    }
    async function deleteNamed(kind, id) {
        const ok = await dialog({ title: kind === 'book' ? 'Delete the notebook?' : 'Delete the tag?', text: kind === 'book' ? `<b>${esc(bookName(id))}</b> will be deleted. Its notes are kept and move to "No notebook".` : `The tag <b>${esc(tagName(id))}</b> will be removed from all notes. The notes are kept.`, ok: 'Delete', danger: true });
        if (!ok) return;
        await post({ action: kind + '_delete', id });
        if (kind === 'book') { books = books.filter(b => b.id !== id); notes.forEach(n => { if (n.book === id) n.book = null; }); }
        else { tags = tags.filter(t => t.id !== id); notes.forEach(n => { n.tags = n.tags.filter(t => t !== id); }); }
        if (view.type === kind && view.id === id) view = { type: 'all', id: null };
        render();
    }
    async function createNamed(kind, then) {
        const name = await dialog({ title: kind === 'book' ? 'New notebook' : 'New tag', input: { placeholder: kind === 'book' ? 'e.g. Work, Personal, Travel' : 'e.g. important, shopping' }, ok: 'Create' });
        if (!name) return null;
        const r = await post({ action: kind + '_save', cipher: await seal({ n: name }) });
        const obj = { id: r.id, name };
        (kind === 'book' ? books : tags).push(obj);
        (kind === 'book' ? books : tags).sort((a, b) => a.name.localeCompare(b.name, 'az'));
        render();
        await then?.(obj);
        return obj;
    }

    $('search').addEventListener('input', () => { sel.clear(); render(); });
    $('menuBtn').onclick = () => document.body.classList.toggle('is-nav');

    /* ================= Saxlama ================= */
    const saving = new Map();   // id → Promise (sequential)
    async function saveNote(n) {
        const run = async () => {
            const r = await post({
                action: 'note_save', id: n.id || '', book_id: n.book || '', color: n.color, pinned: n.pinned ? 1 : '', archived: n.archived ? 1 : '',
                tags: JSON.stringify(n.tags), cipher: await seal({ v: 1, t: n.title, h: n.html }),
            });
            n.id = r.note.id; n.updated = r.note.updated; n.created = r.note.created; n.pos = r.note.pos; n.bytes = r.note.bytes;
            if (!notes.includes(n)) notes.unshift(n);
        };
        const key = n.id || n;
        const p = (saving.get(key) || Promise.resolve()).then(run, run);
        saving.set(key, p);
        return p;
    }
    const meta = n => saveNote(n).then(render).catch(e => toast(e.message, 'error'));

    /* ================= Cards: click, selection, dragging, context menu ================= */
    const main = $('main');
    const cardEls = () => [...$('notes').querySelectorAll('.nt-card')];
    const noteOf = el => notes.find(x => x.id === +el.dataset.id);
    // When the selection changes, only the card marks and the header are redrawn, not the whole list
    function refreshSel() {
        const k = [...sel].join(',');
        if (k === selKey && $('notes').classList.contains('has-sel') === sel.size > 0) return;
        selKey = k;
        cardEls().forEach(c => c.classList.toggle('is-sel', sel.has(+c.dataset.id)));
        $('notes').classList.toggle('has-sel', sel.size > 0);
        renderHead(visible());
    }

    $('main').addEventListener('click', async e => {
        if (suppressClick) { suppressClick = false; return; }
        const card = e.target.closest('.nt-card');
        // Clicking empty space clears the selection
        if (!card) { if (sel.size && !e.ctrlKey && !e.metaKey && !e.shiftKey && !e.target.closest('button, a, input, .nt-selbar')) { sel.clear(); refreshSel(); } return; }
        const n = noteOf(card);
        if (!n) return;
        const btn = e.target.closest('[data-a]'), a = btn?.dataset.a;
        // Selection: the select button, Ctrl/⌘+click, Shift+click (range), a plain click in selection mode
        if (a === 'select' || e.ctrlKey || e.metaKey || e.shiftKey || (sel.size && !a)) {
            e.preventDefault();
            const ids = visible().map(x => x.id);
            if (e.shiftKey && lastSel !== null && ids.includes(lastSel)) {
                const i = ids.indexOf(lastSel), j = ids.indexOf(n.id);
                if (!e.ctrlKey && !e.metaKey) sel.clear();
                for (let k = Math.min(i, j); k <= Math.max(i, j); k++) sel.add(ids[k]);
            } else {
                sel.has(n.id) ? sel.delete(n.id) : sel.add(n.id);
                lastSel = n.id;
            }
            return refreshSel();
        }
        // Checklists on a card can be ticked directly
        const li = e.target.closest('.nt-card-body ul.nt-check > li');
        if (!a && li && !n.trashed && e.offsetX < 22) {
            const all = [...card.querySelectorAll('.nt-card-body ul.nt-check > li')];
            const idx = all.indexOf(li);
            const d = new DOMParser().parseFromString('<body>' + n.html, 'text/html');
            const target = [...d.querySelectorAll('ul.nt-check > li')][idx];
            if (target) { target.setAttribute('data-checked', target.getAttribute('data-checked') === 'true' ? 'false' : 'true'); n.html = sanitize(d.body.innerHTML); n.text = plain(n.html); meta(n); render(); }
            return;
        }
        if (!a) return openEditor(n);
        e.stopPropagation();
        if (a === 'color') return pickColor(btn, n.color, c => bulk('color', c, [n.id]));
        const op = { pin: n.pinned ? 'unpin' : 'pin', archive: n.archived ? 'unarchive' : 'archive', trash: 'trash', restore: 'restore', destroy: 'delete' }[a];
        if (op) bulk(op, 0, [n.id]);
    });
    $('notes').addEventListener('keydown', e => { if (e.key === 'Enter' && e.target.classList.contains('nt-card')) openEditor(noteOf(e.target)); });

    // Keyboard: Ctrl+A selects all, Esc clears the selection, Delete deletes
    document.addEventListener('keydown', e => {
        if (!DEK || ed || !$('dlg').hidden || !$('pop').hidden || !lock.hidden) return;
        if (e.target.closest('input, textarea, [contenteditable]')) return;
        if ((e.ctrlKey || e.metaKey) && !e.altKey && e.key.toLowerCase() === 'a') { e.preventDefault(); selectAll(); }
        else if (e.key === 'Escape' && sel.size) { sel.clear(); refreshSel(); }
        else if (e.key === 'Delete' && sel.size) { e.preventDefault(); bulk(tr() ? 'delete' : 'trash'); }
    });

    function toastUndo(text, undo) {
        const t = document.createElement('div');
        t.className = 'nt-toast is-info';
        t.innerHTML = `<span>${esc(text)}</span><button type="button">Undo</button>`;
        $('toasts').appendChild(t);
        t.querySelector('button').onclick = () => { t.remove(); undo(); };
        setTimeout(() => t.classList.add('is-out'), 5500);
        setTimeout(() => t.remove(), 6000);
    }

    /* ---- Context menu ---- */
    const ctx = Object.assign(document.createElement('div'), { className: 'nt-ctx', hidden: true });
    ctx.setAttribute('role', 'menu');
    document.body.appendChild(ctx);
    let ctxRun = null;
    function openCtx(x, y, items, run) {
        ctx.innerHTML = items.filter(Boolean).map(it => it === '-' ? '<div class="nt-ctx-sep"></div>'
            : `<button type="button" class="nt-ctx-item ${it[3] || ''}" data-ctx="${it[0]}" role="menuitem">${it[1]}<span>${it[2]}</span></button>`).join('');
        ctx.hidden = false;
        const r = ctx.getBoundingClientRect();
        ctx.style.left = Math.max(8, Math.min(x, innerWidth - r.width - 8)) + 'px';
        ctx.style.top = Math.max(8, Math.min(y, innerHeight - r.height - 8)) + 'px';
        ctxRun = run;
    }
    function closeCtx() { ctx.hidden = true; ctxRun = null; document.querySelectorAll('.is-ctx').forEach(x => x.classList.remove('is-ctx')); }
    ctx.addEventListener('click', e => {
        const b = e.target.closest('[data-ctx]');
        if (!b) return;
        const r = b.getBoundingClientRect(), run = ctxRun;
        closeCtx();
        // Submenus (colour, notebook, tag) open where the item was pressed
        run?.(b.dataset.ctx, { getBoundingClientRect: () => r, contains: () => false });
    });
    document.addEventListener('pointerdown', e => { if (!ctx.hidden && !ctx.contains(e.target)) closeCtx(); }, true);
    document.addEventListener('keydown', e => { if (e.key === 'Escape' && !ctx.hidden) { e.stopPropagation(); closeCtx(); } }, true);
    window.addEventListener('blur', closeCtx);
    window.addEventListener('resize', closeCtx);
    main.addEventListener('scroll', closeCtx, { passive: true });

    main.addEventListener('contextmenu', e => {
        if (view.type === 'storage') return;
        if (!DEK || e.target.closest('input, textarea, [contenteditable], .nt-head, a')) return;
        e.preventDefault();
        popClose?.();
        const card = e.target.closest('.nt-card');
        if (!card) {
            const list = visible();
            return openCtx(e.clientX, e.clientY, [
                !tr() && ['new', I.plus, 'New note'],
                list.length && ['all', I.check, `Select all (${list.length})`],
                sel.size && ['clear', I.x, 'Clear selection'],
                '-',
                ['grid', svg('<rect x="3" y="3" width="7" height="7" rx="1.5"/><rect x="14" y="3" width="7" height="7" rx="1.5"/><rect x="3" y="14" width="7" height="7" rx="1.5"/><rect x="14" y="14" width="7" height="7" rx="1.5"/>'), 'Grid view', layout === 'grid' ? 'is-on' : ''],
                ['list', svg('<path d="M8 6h13M8 12h13M8 18h13M3.5 6h.01M3.5 12h.01M3.5 18h.01"/>'), 'List view', layout === 'list' ? 'is-on' : ''],
                tr() && list.length && '-',
                tr() && list.length && ['empty', I.trash, 'Empty trash', 'is-danger'],
            ], cmd => {
                if (cmd === 'new') openEditor(null);
                else if (cmd === 'all') selectAll();
                else if (cmd === 'clear') { sel.clear(); refreshSel(); }
                else if (cmd === 'grid' || cmd === 'list') { layout = cmd; localStorage.setItem('nt-layout', layout); render(); }
                else if (cmd === 'empty') $('emptyTrash')?.click();
            });
        }
        const n = noteOf(card);
        if (!n) return;
        const multi = sel.has(n.id) && sel.size > 1;
        const ids = multi ? null : [n.id];          // null → the selected notes
        const group = multi ? notes.filter(x => sel.has(x.id)) : [n];
        const allPinned = group.every(x => x.pinned), allArch = group.every(x => x.archived);
        card.classList.add('is-ctx');
        const items = tr()
            ? [!multi && ['open', I.notes, 'Open'], ['restore', I.restore, multi ? `Restore (${sel.size})` : 'Restore'], '-', ['delete', I.trash, multi ? `Delete forever (${sel.size})` : 'Delete forever', 'is-danger']]
            : [
                !multi && ['open', I.notes, 'Open'],
                !multi && ['select', I.check, sel.has(n.id) ? 'Deselect' : 'Select'],
                multi && ['clear', I.x, `Clear selection (${sel.size})`],
                '-',
                [allPinned ? 'unpin' : 'pin', I.pin, allPinned ? 'Unpin' : 'Pin to top'],
                ['color', I.color, 'Colour'],
                ['book', I.book, 'Move to notebook'],
                ['tags', I.tag, 'Tags'],
                !multi && ['dup', svg('<rect x="8" y="8" width="13" height="13" rx="2"/><path d="M16 8V5a2 2 0 0 0-2-2H5a2 2 0 0 0-2 2v9a2 2 0 0 0 2 2h3"/>'), 'Duplicate'],
                '-',
                [allArch ? 'unarchive' : 'archive', allArch ? I.unarchive : I.archive, allArch ? 'Unarchive' : 'Archive'],
                ['trash', I.trash, multi ? `Delete (${sel.size})` : 'Delete', 'is-danger'],
            ];
        openCtx(e.clientX, e.clientY, items, (cmd, anchor) => {
            if (cmd === 'open') return openEditor(n);
            if (cmd === 'select') { sel.has(n.id) ? sel.delete(n.id) : sel.add(n.id); lastSel = n.id; return refreshSel(); }
            if (cmd === 'clear') { sel.clear(); return refreshSel(); }
            if (cmd === 'color') return pickColor(anchor, multi ? null : n.color, c => bulk('color', c, ids));
            if (cmd === 'book') return pickBook(anchor, multi ? undefined : n.book, id => bulk('book', id || 0, ids));
            if (cmd === 'tags') return pickTagsBulk(anchor, ids || [...sel]);
            if (cmd === 'dup') return duplicate(n);
            bulk(cmd, 0, ids);
        });
    });
    async function duplicate(n) {
        const copy = { id: null, title: n.title, html: n.html, text: n.text, color: n.color, pinned: false, archived: n.archived, trashed: null, book: n.book, tags: [...n.tags] };
        try { await saveNote(copy); render(); toast('Duplicated', 'success'); }
        catch (e) { toast(e.message, 'error'); }
    }

    /* ---- Auto-scroll near the edges (during area selection and card dragging) ---- */
    let autoRaf = 0, autoY = 0, autoCb = null;
    function autoscroll(y, cb) { autoY = y; autoCb = cb; if (!autoRaf) autoRaf = requestAnimationFrame(stepAuto); }
    function stepAuto() {
        autoRaf = 0;
        if (!autoCb) return;
        const r = main.getBoundingClientRect();
        const d = autoY < r.top + 50 ? autoY - (r.top + 50) : autoY > r.bottom - 50 ? autoY - (r.bottom - 50) : 0;
        if (!d) return;
        const before = main.scrollTop;
        main.scrollTop += Math.max(-22, Math.min(22, d / 2));
        if (main.scrollTop === before) return;
        autoCb();
        autoRaf = requestAnimationFrame(stepAuto);
    }
    const stopAuto = () => { autoCb = null; cancelAnimationFrame(autoRaf); autoRaf = 0; };
    const releaseClick = () => { suppressClick = true; setTimeout(() => { suppressClick = false; }); };

    // Mouse: from empty space, area selection (like Windows); from a card, drag to reorder
    main.addEventListener('pointerdown', e => {
        if (e.button !== 0 || !DEK || e.pointerType === 'touch') return;
        if (e.target.closest('button, a, input, textarea, [contenteditable], .nt-head, .nt-trash-head')) return;
        const card = e.target.closest('.nt-card');
        if (card) return startCardDrag(e, card);
        startMarquee(e);
    });
    main.addEventListener('mousedown', e => {
        // Shift+click and dragging from empty space must not select text
        if (e.shiftKey || !e.target.closest('.nt-card, .nt-head, .nt-trash-head, input, textarea, [contenteditable]')) e.preventDefault();
    });

    const mq = Object.assign(document.createElement('div'), { className: 'nt-marquee', hidden: true });
    document.body.appendChild(mq);
    function startMarquee(e) {
        const base = e.ctrlKey || e.metaKey || e.shiftKey ? new Set(sel) : new Set();
        const sx = e.clientX, sy = e.clientY + main.scrollTop;   // start point relative to the content (so it stays put while scrolling)
        let x = sx, y = e.clientY, moved = false;
        const update = () => {
            const mr = main.getBoundingClientRect();
            const top = Math.min(sy - main.scrollTop, y), bottom = Math.max(sy - main.scrollTop, y);
            const left = Math.min(sx, x), right = Math.max(sx, x);
            const vt = Math.max(mr.top, top), vb = Math.min(mr.bottom, bottom);
            Object.assign(mq.style, { left: left + 'px', top: vt + 'px', width: right - left + 'px', height: Math.max(0, vb - vt) + 'px' });
            sel.clear();
            base.forEach(id => sel.add(id));
            for (const c of cardEls()) {
                const r = c.getBoundingClientRect();
                if (r.right > left && r.left < right && r.bottom > top && r.top < bottom) sel.add(+c.dataset.id);
            }
            refreshSel();
        };
        const move = ev => {
            x = ev.clientX; y = ev.clientY;
            if (!moved) {
                if (Math.hypot(x - sx, y - e.clientY) < 5) return;
                moved = true;
                mq.hidden = false;
                document.documentElement.classList.add('is-marquee');
            }
            update();
            autoscroll(y, update);
        };
        const scroll = () => { if (moved) update(); };
        const up = () => {
            removeEventListener('pointermove', move);
            removeEventListener('pointerup', up);
            removeEventListener('pointercancel', up);
            main.removeEventListener('scroll', scroll);
            stopAuto();
            mq.hidden = true;
            document.documentElement.classList.remove('is-marquee');
            if (moved) releaseClick();
        };
        addEventListener('pointermove', move);
        addEventListener('pointerup', up);
        addEventListener('pointercancel', up);
        main.addEventListener('scroll', scroll, { passive: true });
    }

    // Place the cards in the columns in the new order (FLIP, with a smooth transition)
    function layoutCols(box, ord) {
        const cols = [...box.children];
        const els = new Map([...box.querySelectorAll('.nt-card')].map(c => [+c.dataset.id, c]));
        const before = new Map([...els].map(([k, c]) => [k, c.getBoundingClientRect()]));
        ord.forEach((id, i) => cols[i % cols.length].appendChild(els.get(id)));
        for (const [k, c] of els) {
            const a = before.get(k), b = c.getBoundingClientRect();
            const dx = a.left - b.left, dy = a.top - b.top;
            if (!dx && !dy) continue;
            c.style.transition = 'none';
            c.style.transform = `translate(${dx}px, ${dy}px)`;
            c.offsetWidth;   // let the browser "remember" the old position
            c.style.transition = 'transform .2s ease';
            c.style.transform = '';
        }
    }
    function startCardDrag(e, card) {
        if (tr() || e.shiftKey || e.ctrlKey || e.metaKey) return;   // the trash has no order; Shift/Ctrl are for selection
        const sx = e.clientX, sy = e.clientY, id = +card.dataset.id, sec = card.dataset.sec;
        let d = null;
        const begin = () => {
            const r = card.getBoundingClientRect();
            const ghost = card.cloneNode(true);
            ghost.classList.add('nt-ghost');
            ghost.classList.remove('is-sel');
            ghost.style.width = r.width + 'px';
            document.body.appendChild(ghost);
            card.classList.add('is-drag-src');
            document.documentElement.classList.add('is-dragging');
            closeCtx();
            const ord = visible().filter(n => (n.pinned && !n.trashed ? 'p' : 'r') === sec).map(n => n.id);
            return { ghost, box: card.closest('.nt-cols'), ord, start: ord.indexOf(id), ox: sx - r.left, oy: sy - r.top, x: sx, y: sy, last: null, lock: 0 };
        };
        const hover = () => {
            const el = document.elementFromPoint(d.x, d.y)?.closest('.nt-card');
            const tid = el && el.closest('.nt-cols') === d.box ? +el.dataset.id : null;
            if (tid === null || tid === id) { if (tid === null) d.last = null; return; }
            if (tid === d.last || performance.now() < d.lock) return;
            d.last = tid;
            d.ord.splice(d.ord.indexOf(id), 1);
            d.ord.splice(d.ord.indexOf(tid) + (d.ord.indexOf(tid) >= d.start ? 1 : 0), 0, id);
            d.start = d.ord.indexOf(id);
            layoutCols(d.box, d.ord);
            d.lock = performance.now() + 220;
        };
        const move = ev => {
            if (!d) {
                if (Math.hypot(ev.clientX - sx, ev.clientY - sy) < 6) return;
                d = begin();
            }
            d.x = ev.clientX; d.y = ev.clientY;
            d.ghost.style.transform = `translate(${d.x - d.ox}px, ${d.y - d.oy}px) rotate(1.5deg)`;
            hover();
            autoscroll(d.y, hover);
        };
        const up = async () => {
            removeEventListener('pointermove', move);
            removeEventListener('pointerup', up);
            removeEventListener('pointercancel', up);
            stopAuto();
            if (!d) return;
            releaseClick();
            const r = card.getBoundingClientRect();
            d.ghost.style.transition = 'transform .18s ease';
            d.ghost.style.transform = `translate(${r.left}px, ${r.top}px)`;
            setTimeout(() => { d.ghost.remove(); card.classList.remove('is-drag-src'); }, 180);
            document.documentElement.classList.remove('is-dragging');
            const orig = visible().filter(n => (n.pinned && !n.trashed ? 'p' : 'r') === sec).map(n => n.id);
            if (orig.join() === d.ord.join()) return;
            // New position: the middle of the neighbours (a larger pos is higher). If there is no gap left, the section is renumbered.
            const P = id2 => notes.find(x => x.id === id2).pos;
            const i = d.ord.indexOf(id), n = notes.find(x => x.id === id);
            const prev = i > 0 ? P(d.ord[i - 1]) : null, next = i < d.ord.length - 1 ? P(d.ord[i + 1]) : null;
            const pos = prev !== null && next !== null ? (prev + next) / 2 : prev !== null ? prev - 1 : next + 1;
            try {
                if ((prev === null || pos < prev) && (next === null || pos > next)) {
                    n.pos = pos;
                    await post({ action: 'note_move', id, pos });
                } else {
                    const top = Math.max(...d.ord.map(P)) + d.ord.length;
                    for (const [k, nid] of d.ord.entries()) {
                        const m = notes.find(x => x.id === nid);
                        if (m.pos !== top - k) { m.pos = top - k; await post({ action: 'note_move', id: nid, pos: m.pos }); }
                    }
                }
            } catch (err) { toast(err.message, 'error'); }
            setTimeout(render, 200);
        };
        addEventListener('pointermove', move);
        addEventListener('pointerup', up);
        addEventListener('pointercancel', up);
    }

    /* ================= Redaktor ================= */
    let ed = null;   // { n, el, timer, dirty }
    $('newBtn').onclick = () => openEditor(null);
    document.addEventListener('keydown', e => {
        if (!DEK || ed || e.ctrlKey || e.metaKey || e.altKey) return;
        if (e.target.closest('input, textarea, [contenteditable]')) return;
        if (e.key === 'n' || e.key === 'N') { e.preventDefault(); openEditor(null); }
        if (e.key === '/') { e.preventDefault(); $('search').focus(); }
    });

    const TB = [
        ['h', 'Heading', svg('<path d="M6 4v16M18 4v16M6 12h12"/>')],
        ['b', 'Bold (Ctrl+B)', svg('<path d="M7 5h6a3.5 3.5 0 0 1 0 7H7zM7 12h7a3.5 3.5 0 0 1 0 7H7z"/>')],
        ['i', 'Kursiv (Ctrl+I)', svg('<path d="M10 5h8M6 19h8M14 5l-4 14"/>')],
        ['u', 'Underline (Ctrl+U)', svg('<path d="M7 4v7a5 5 0 0 0 10 0V4M5 20h14"/>')],
        ['s', 'Strikethrough', svg('<path d="M5 12h14M16 7a4 3 0 0 0-8 0c0 4 8 3 8 7a4 3 0 0 1-8 1"/>')],
        null,
        ['ul', 'List', svg('<path d="M9 6h11M9 12h11M9 18h11M4.5 6h.01M4.5 12h.01M4.5 18h.01"/>')],
        ['ol', 'Numbered list', svg('<path d="M10 6h10M10 12h10M10 18h10M4 4.5h1v4M4 18h2l-2-2.5a1 1 0 1 1 2-1"/>')],
        ['check', 'Checklist', svg('<rect x="3" y="4" width="6" height="6" rx="1"/><path d="m4.5 7 1 1 2-2M13 7h8M3 14h6v6H3zM13 17h8"/>')],
        ['quote', 'Sitat', svg('<path d="M7 7h4v4c0 3-2 5-4 6M15 7h4v4c0 3-2 5-4 6"/>')],
        ['code', 'Kod', svg('<path d="m8 8-4 4 4 4M16 8l4 4-4 4"/>')],
        null,
        ['link', 'Link', svg('<path d="M10 14a4 4 0 0 0 5.7 0l3-3a4 4 0 0 0-5.7-5.7l-1 1M14 10a4 4 0 0 0-5.7 0l-3 3a4 4 0 0 0 5.7 5.7l1-1"/>')],
        ['img', 'Image', I.image],
        ['hr', 'Divider', svg('<path d="M4 12h16"/>')],
        ['clear', 'Clear formatting', svg('<path d="M6 4h12M12 4l-4 16M4 20l16-16"/>')],
    ];

    // A new note gets a random colour (different from the previous one)
    let lastColor = 0;
    const randomColor = () => { let c; do c = 1 + Math.floor(Math.random() * (COLORS.length - 1)); while (c === lastColor); return (lastColor = c); };
    function openEditor(n) {
        if (!DEK) return;
        if (ed) closeEditor();
        const isNew = !n;
        n = n || { id: null, title: '', html: '', text: '', color: randomColor(), pinned: false, archived: view.type === 'archive', trashed: null, book: view.type === 'book' ? view.id : null, tags: view.type === 'tag' ? [view.id] : [] };
        const ro = !!n.trashed;
        const w = $('edWrap');
        const c = COLORS[n.color]?.[1] || '';
        w.innerHTML = `<div class="nt-ed${c ? ' has-color' : ''}" role="dialog" aria-modal="true" aria-label="Note" style="${c ? `--nc:${c}` : ''}">
            ${ro ? `<div class="nt-ed-ro">${I.trash}In the trash: restore it to edit <button type="button" class="nt-btn" data-e="restore">Restore</button></div>` : ''}
            <div class="nt-ed-top"><input class="nt-ed-title" placeholder="Title" value="${esc(n.title)}" ${ro ? 'readonly' : ''} maxlength="300">
                ${ro ? '' : `<button type="button" class="nt-pin${n.pinned ? ' is-on' : ''}" data-e="pin" title="Pin to top">${I.pin}</button>`}</div>
            ${ro ? '' : `<div class="nt-tb" role="toolbar">${TB.map(b => (b ? `<button type="button" data-tb="${b[0]}" title="${esc(b[1])}" aria-label="${esc(b[1])}">${b[2]}</button>` : '<span class="nt-tb-sep"></span>')).join('')}</div>`}
            <div class="nt-ed-body" ${ro ? '' : 'contenteditable="true"'} data-ph="Write a note…" spellcheck="true">${n.html}</div>
            <div class="nt-ed-meta" id="edMeta"></div>
            <div class="nt-ed-foot">
                ${ro ? '' : `<button type="button" class="nt-mini" data-e="color" title="Colour">${I.color}</button>
                <button type="button" class="nt-mini" data-e="book" title="Notebook">${I.book}</button>
                <button type="button" class="nt-mini" data-e="tag" title="Tags">${I.tag}</button>
                <button type="button" class="nt-mini" data-e="archive" title="${n.archived ? 'Unarchive' : 'Archive'}">${n.archived ? I.unarchive : I.archive}</button>
                <button type="button" class="nt-mini" data-e="trash" title="Move to the trash">${I.trash}</button>`}
                <span class="nt-ed-status" id="edStatus">${isNew ? '' : `${I.lock}Encrypted · ${azDate(n.updated)}`}</span>
                <button type="button" class="nt-btn" data-e="close">Close</button>
            </div>
            <input type="file" accept="image/*" id="edImg" multiple hidden></div>`;
        w.hidden = false;
        document.body.classList.add('is-editing');
        const el = w.querySelector('.nt-ed');
        ed = { n, el, isNew, timer: 0, dirty: false };
        renderEdMeta();
        const body = el.querySelector('.nt-ed-body'), title = el.querySelector('.nt-ed-title');
        (isNew ? title : body).focus();
        if (ro) return wireEditorClose(w);
        const changed = () => { ed.dirty = true; $('edStatus').innerHTML = '<span class="nt-spin"></span>Saving…'; clearTimeout(ed.timer); ed.timer = setTimeout(flush, 700); };
        title.addEventListener('input', changed);
        body.addEventListener('input', changed);
        title.addEventListener('keydown', e => { if (e.key === 'Enter') { e.preventDefault(); body.focus(); } });
        // Checklist: clicking the box ticks it; Enter starts a new unticked item
        body.addEventListener('click', e => {
            const li = e.target.closest('ul.nt-check > li');
            if (li && e.offsetX < 24) { li.setAttribute('data-checked', li.getAttribute('data-checked') === 'true' ? 'false' : 'true'); changed(); }
        });
        body.addEventListener('keydown', e => {
            if (e.key === 'Enter' && !e.shiftKey) {
                const li = window.getSelection().anchorNode?.parentElement?.closest('ul.nt-check > li');
                if (li) setTimeout(() => { const cur = window.getSelection().anchorNode?.parentElement?.closest('ul.nt-check > li') || window.getSelection().anchorNode?.closest?.('li'); if (cur && cur !== li) cur.setAttribute('data-checked', 'false'); });
            }
        });
        // Paste: image → resized into the note; HTML → sanitized; text → as is
        body.addEventListener('paste', async e => {
            const files = [...(e.clipboardData?.files || [])].filter(f => f.type.startsWith('image/'));
            if (files.length) { e.preventDefault(); for (const f of files) await insertImage(f); return; }
            const html = e.clipboardData?.getData('text/html');
            e.preventDefault();
            if (html) document.execCommand('insertHTML', false, sanitize(html));
            else document.execCommand('insertText', false, e.clipboardData?.getData('text/plain') || '');
        });
        body.addEventListener('drop', async e => {
            const files = [...(e.dataTransfer?.files || [])].filter(f => f.type.startsWith('image/'));
            if (!files.length) return;
            e.preventDefault();
            for (const f of files) await insertImage(f);
        });
        el.querySelector('.nt-tb').addEventListener('mousedown', e => { if (e.target.closest('[data-tb]')) e.preventDefault(); });   // keep the focus in the editor
        el.querySelector('.nt-tb').addEventListener('click', e => { const b = e.target.closest('[data-tb]'); if (b) tool(b.dataset.tb, body); });
        $('edImg').onchange = async e => { for (const f of e.target.files) await insertImage(f); e.target.value = ''; };
        el.querySelector('.nt-ed-foot').addEventListener('click', async e => {
            const b = e.target.closest('[data-e]');
            if (!b) return;
            const a = b.dataset.e;
            if (a === 'color') return colorPop(b, n, () => { const cc = COLORS[n.color]?.[1] || ''; el.classList.toggle('has-color', !!cc); el.style.setProperty('--nc', cc || 'transparent'); changed(); });
            if (a === 'book') return bookPop(b, n, () => { renderEdMeta(); changed(); });
            if (a === 'tag') return tagPop(b, n, () => { renderEdMeta(); changed(); });
            if (a === 'archive') { n.archived = !n.archived; n.pinned = false; await flush(true); closeEditor(); toast(n.archived ? 'Archived' : 'Unarchived', 'info'); return; }
            if (a === 'trash') { if (n.id && !(await confirmTrash(1))) return; await flush(true); if (n.id) { await post({ action: 'note_trash', id: n.id }); n.trashed = new Date().toISOString(); n.pinned = false; } closeEditor(); if (n.id) toastUndo('Moved to the trash', async () => { await post({ action: 'note_restore', id: n.id }); n.trashed = null; render(); }); return; }
        });
        el.querySelector('[data-e="pin"]').onclick = e => { n.pinned = !n.pinned; e.currentTarget.classList.toggle('is-on', n.pinned); changed(); };
        wireEditorClose(w);
    }
    function wireEditorClose(w) {
        w.onclick = e => { if (e.target === w) closeEditor(); };
        w.querySelector('[data-e="close"]').onclick = () => closeEditor();
        w.querySelector('[data-e="restore"]')?.addEventListener('click', async () => { const n = ed.n; await post({ action: 'note_restore', id: n.id }); n.trashed = null; closeEditor(); openEditor(n); });
        w.onkeydown = e => { if (e.key === 'Escape' && $('pop').hidden && $('dlg').hidden) { e.preventDefault(); closeEditor(); } };
    }
    function renderEdMeta() {
        const n = ed.n;
        $('edMeta').innerHTML = (n.book ? `<span class="nt-chip is-book">${I.book}${esc(bookName(n.book))}</span>` : '') + n.tags.map(t => `<span class="nt-chip">${esc(tagName(t))}</span>`).join('');
    }
    async function flush(force = false) {
        if (!ed) return;
        clearTimeout(ed.timer);
        const { n, el } = ed;
        const body = el.querySelector('.nt-ed-body');
        if (!body.isContentEditable && !force) return;
        n.title = el.querySelector('.nt-ed-title').value.trim();
        n.html = sanitize(body.innerHTML);
        n.text = plain(n.html);
        const empty = !n.title && !n.text && !n.html.includes('<img');
        if (!n.id && empty) { $('edStatus').textContent = ''; ed.dirty = false; return; }   // an empty new note is not saved
        if (n.html.length > 8.5 * 1048576) { $('edStatus').textContent = 'The note is too large: use fewer images'; return toast('The note is too large (use fewer images)', 'error'); }
        try {
            await saveNote(n);
            ed && ed.n === n && ($('edStatus').innerHTML = `${I.lock}Encrypted and saved`);
            if (ed) ed.dirty = false;
        } catch (e) { ed && ($('edStatus').textContent = 'Not saved: ' + e.message); toast(e.message, 'error'); }
    }
    function closeEditor(silent = false) {
        if (!ed) return;
        const cur = ed;
        if (!silent && cur.dirty) flush(true).then(render);
        clearTimeout(cur.timer);
        popClose?.();
        ed = null;
        $('edWrap').hidden = true;
        $('edWrap').innerHTML = '';
        document.body.classList.remove('is-editing');
        render();
    }
    window.addEventListener('beforeunload', e => { if (ed?.dirty) { flush(true); e.preventDefault(); e.returnValue = ''; } });

    function tool(t, body) {
        body.focus();
        const sel = window.getSelection();
        const inside = sel.anchorNode && body.contains(sel.anchorNode);
        if (!inside) { const r = document.createRange(); r.selectNodeContents(body); r.collapse(false); sel.removeAllRanges(); sel.addRange(r); }
        const block = () => sel.anchorNode && (sel.anchorNode.nodeType === 1 ? sel.anchorNode : sel.anchorNode.parentElement);
        const x = cmd => document.execCommand(cmd, false, null);
        if (t === 'h') { const h = block()?.closest('h2'); document.execCommand('formatBlock', false, h ? 'p' : 'h2'); }
        else if (t === 'b') x('bold'); else if (t === 'i') x('italic'); else if (t === 'u') x('underline'); else if (t === 's') x('strikeThrough');
        else if (t === 'ul') x('insertUnorderedList'); else if (t === 'ol') x('insertOrderedList');
        else if (t === 'check') {
            const ul = block()?.closest('ul');
            if (ul && ul.classList.contains('nt-check')) { ul.removeAttribute('class'); ul.querySelectorAll('li').forEach(li => li.removeAttribute('data-checked')); }
            else {
                if (!ul) x('insertUnorderedList');
                const u = block()?.closest('ul');
                if (u) { u.className = 'nt-check'; u.querySelectorAll(':scope > li').forEach(li => li.hasAttribute('data-checked') || li.setAttribute('data-checked', 'false')); }
            }
        }
        else if (t === 'quote') { const q = block()?.closest('blockquote'); document.execCommand('formatBlock', false, q ? 'p' : 'blockquote'); }
        else if (t === 'code') { const q = block()?.closest('pre'); document.execCommand('formatBlock', false, q ? 'p' : 'pre'); }
        else if (t === 'hr') x('insertHorizontalRule');
        else if (t === 'clear') { x('removeFormat'); document.execCommand('formatBlock', false, 'p'); }
        else if (t === 'img') return $('edImg').click();
        else if (t === 'link') {
            const range = sel.rangeCount ? sel.getRangeAt(0).cloneRange() : null;
            dialog({ title: 'Link', input: { value: 'https://', placeholder: 'https://…' }, ok: 'Add' }).then(url => {
                if (!url) return;
                if (!/^(https?:\/\/|mailto:)/i.test(url)) url = 'https://' + url;
                body.focus();
                if (range) { sel.removeAllRanges(); sel.addRange(range); }
                if (sel.isCollapsed) document.execCommand('insertHTML', false, `<a href="${esc(url)}">${esc(url)}</a>&nbsp;`);
                else document.execCommand('createLink', false, url);
                body.dispatchEvent(new Event('input'));
            });
            return;
        }
        body.dispatchEvent(new Event('input'));
    }
    // Images: at most 1600 px, WebP, to keep notes light (stored inside the encrypted note)
    async function insertImage(file) {
        try {
            const bmp = await createImageBitmap(file);
            const k = Math.min(1, 1600 / Math.max(bmp.width, bmp.height));
            const cv = Object.assign(document.createElement('canvas'), { width: Math.round(bmp.width * k), height: Math.round(bmp.height * k) });
            cv.getContext('2d').drawImage(bmp, 0, 0, cv.width, cv.height);
            const url = cv.toDataURL('image/webp', 0.85);
            const body = ed.el.querySelector('.nt-ed-body');
            body.focus();
            document.execCommand('insertHTML', false, `<img src="${url}" alt=""><br>`);
            body.dispatchEvent(new Event('input'));
        } catch (e) { toast('Could not add the image: ' + e.message, 'error'); }
    }
    function bookPop(anchor, n, after) {
        popup(anchor, `<div class="nt-menu"><h5>Notebook</h5>
            <button type="button" data-b="" class="${n.book ? '' : 'is-on'}">${I.x}No notebook</button>
            ${books.map(b => `<button type="button" data-b="${b.id}" class="${n.book === b.id ? 'is-on' : ''}">${I.book}${esc(b.name)}</button>`).join('')}
            <button type="button" data-new="1" class="is-add">${I.plus}New notebook…</button></div>`, async (e, close) => {
            const b = e.target.closest('[data-b], [data-new]');
            if (!b) return;
            close();
            if (b.dataset.new) { await createNamed('book', obj => { n.book = obj.id; after(); }); return; }
            n.book = b.dataset.b ? +b.dataset.b : null;
            after();
        });
    }
    function tagPop(anchor, n, after) {
        const draw = () => `<div class="nt-menu"><h5>Tags</h5>
            ${tags.map(t => `<label class="nt-menu-check"><input type="checkbox" data-t="${t.id}"${n.tags.includes(t.id) ? ' checked' : ''}>${esc(t.name)}</label>`).join('') || '<p class="nt-muted">No tags yet</p>'}
            <button type="button" data-new="1" class="is-add">${I.plus}New tag…</button></div>`;
        popup(anchor, draw(), async (e, close) => {
            const cb = e.target.closest('[data-t]');
            if (cb) { const id = +cb.dataset.t; n.tags = cb.checked ? [...new Set([...n.tags, id])] : n.tags.filter(x => x !== id); after(); return; }
            if (e.target.closest('[data-new]')) { close(); await createNamed('tag', obj => { n.tags.push(obj.id); after(); }); }
        });
    }

    /* ================= Start ================= */
    async function start() {
        try {
            const r = await loadState();
            await decryptAll(r);
        } catch (e) {
            DEK = null;
            await KDB.del();
            return showUnlock(e.name === 'OperationError' ? 'The key saved on this device no longer works. Enter the password again.' : e.message);
        }
        unlocked();
        render();
    }
    async function boot() {
        try { await loadState(); } catch (e) { return toast(e.message, 'error'); }
        render();
        if (!keys) return showSetup();
        const saved = await KDB.get();
        if (saved) { DEK = saved; return start(); }
        showUnlock();
    }
    boot();
})();
