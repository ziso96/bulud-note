# ./bulud Note — end-to-end encrypted notes (PHP + vanilla JS)

[![tests](https://github.com/ziso96/bulud-note/actions/workflows/tests.yml/badge.svg)](https://github.com/ziso96/bulud-note/actions/workflows/tests.yml)

A note-taking app where **the server never sees your notes**. Titles, text, notebook and tag names are encrypted in the browser with the Web Crypto API; the server stores and returns only ciphertext. Notebooks, tags, pinning, colours, archive, trash, drag-and-drop ordering, bulk actions, a rich-text editor with checklists and pasted images, and a storage view.

This is the **Note** module of [./bulud](https://bulud.site), taken out as a standalone app: same interface and API, with its own small PHP core and an SQLite database instead of the platform's shared services.

![Notes, dark theme](docs/screenshot.png)

| Unlock screen | Editor | Light theme |
|---|---|---|
| ![Unlock](docs/lock.png) | ![Editor](docs/editor.png) | ![Light theme](docs/screenshot-light.png) |

## Demo account

| | |
|---|---|
| Email | `demo@note.test` |
| Password | `demo-password` |
| Note password | `demo-notes` (unlocks the encrypted notes) |

The demo account is **off by default**, because its password is public. To try it, set `'demo' => true` in `config.php` (copy `config.example.php`) or the environment variable `APP_DEMO=1` before the first run. It is then created with a new database and shown on the sign-in page, with a one-click **"Sign in with the demo account"** button. Its notes are encrypted on the server exactly as the browser would do it, so the demo shows the real thing. Leave it off for a real installation.

The app has **its own accounts** (the `users` table in its SQLite database): it is not connected to bulud.site or any other sign-in.

## How the encryption works

All of this runs in the browser ([`assets/js/notes.js`](assets/js/notes.js)); the server only checks that the values are base64 and enforces ownership and quota.

| Step | What happens |
|---|---|
| Data key | A random **AES-256-GCM** key (DEK) is created once, in the browser |
| Note password | Turned into a key-encryption key with **PBKDF2-SHA256, 600 000 iterations** and a random salt; it wraps the DEK |
| Recovery code | A random 32-character code wraps a second copy of the DEK, so a forgotten password does not mean lost notes |
| Each note | `{title, html}` → JSON → AES-GCM with a fresh 12-byte IV → base64 → server |
| "Keep unlocked on this device" | The DEK is stored in IndexedDB as a **non-extractable** `CryptoKey`: scripts can use it but cannot read it out |
| Pasted HTML | Cleaned by an allow-list sanitizer (tags and attributes); scripts, event handlers, iframes and remote images are dropped |

The server stores only the wrapped keys (`note_keys`) and ciphertext (`notes`, `note_books`, `note_tags`). Without the note password or the recovery code nobody, including the server owner, can read a note.

## Features

- Notebooks and tags (their names are encrypted too), "no notebook" view, search over decrypted text
- Pin, 11 colours, archive, trash with automatic emptying after 30 days, restore
- Drag cards to reorder; rubber-band selection with the mouse and bulk actions (pin, archive, colour, notebook, tags, trash, delete)
- Rich-text editor: headings, lists, checklists, quotes, code, links, images pasted or dropped (scaled to 1600 px WebP in the browser, then encrypted with the note)
- Grid and list layouts, light and dark theme, right-click menu
- Storage view: how much space active, archived and trashed notes, notebooks and images take (computed in the browser from decrypted data)

## Under the hood

| Area | How |
|---|---|
| Backend | Plain PHP 8.2+, PDO, one JSON endpoint: [`api/notes.php`](api/notes.php) |
| Database | SQLite, created on the first request from [`schema.sql`](schema.sql); foreign keys with `ON DELETE CASCADE / SET NULL` |
| Security | Session cookies (`HttpOnly`, `SameSite=Lax`), CSRF token on every POST, `password_hash`, sign-in throttling, per-user ownership checks on every query, headers against framing and MIME sniffing |
| Storage quota | Per-user limit (`quota_mb`); a save that would exceed it is refused with HTTP 413 |
| Frontend | Vanilla JavaScript (no framework, no build step), CSS custom properties for the themes |
| Tests | [`tests/run.php`](tests/run.php): integration tests over real HTTP against PHP's built-in server and a throw-away database; run on PHP 8.2–8.4 in GitHub Actions |

```
├── index.php            app page
├── login.php            sign in / create account
├── api/notes.php        JSON API (state, setup, notes, notebooks, tags, bulk actions)
├── includes/app.php     core: config, SQLite, session, CSRF, auth, quota
├── assets/js/notes.js   encryption, editor and the whole interface
├── schema.sql           SQLite schema
└── tests/               integration tests
```

## Run it

Requirements: PHP 8.2 or newer with `pdo_sqlite` (enabled in most PHP builds).

```bash
git clone https://github.com/ziso96/bulud-note.git
cd bulud-note
php -S localhost:8000 router.php
```

Open http://localhost:8000 and create your account, then choose a note password (or turn on the demo account, see above). The database appears in `storage/app.sqlite`.

Under **Apache** the folder works as it is (also in a sub-folder): `.htaccess` keeps `includes/`, `storage/` and the schema private. To change the app name, quota or time zone, copy `config.example.php` to `config.php`.

Run the tests:

```bash
php tests/run.php
```

## License

Source-available: you may read the code and run it locally for evaluation. See [LICENSE](LICENSE).
