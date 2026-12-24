<?php
// Demo account, created with a new database only when config 'demo' is true (or APP_DEMO=1). Off by default: its password is public.
// The notes are encrypted here exactly as the browser does it (assets/js/notes.js):
//   PBKDF2-SHA256 (600 000 iterations) → key-encryption key → wraps a random AES-256-GCM data key;
//   every note / notebook / tag name: JSON → AES-GCM (random 12-byte IV) → base64(iv | ciphertext | tag).
// So the demo shows the real thing: the server still only holds ciphertext.

const DEMO_ACCOUNT = [
    'name'          => 'Demo User',
    'email'         => 'demo@note.test',
    'password'      => 'demo-password',   // sign-in password
    'note_password' => 'demo-notes',      // separate password that unlocks the notes
];

function demo_enabled(): bool
{
    return (bool) config('demo');
}

// The demo account's id, or 0 when there is none
function demo_user_id(): int
{
    if (!demo_enabled()) return 0;
    $st = db()->prepare('SELECT id FROM users WHERE email = ?');
    $st->execute([DEMO_ACCOUNT['email']]);
    return (int) $st->fetchColumn();
}

function demo_seed(PDO $pdo): void
{
    $kek = fn(string $secret, string $salt) => hash_pbkdf2('sha256', $secret, $salt, 600000, 32, true);
    $gcm = function (string $plain, string $key): string {
        $iv = random_bytes(12);
        $ct = openssl_encrypt($plain, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag, '', 16);
        return base64_encode($iv . $ct . $tag);
    };
    $now = now();
    $pdo->prepare('INSERT INTO users (name, email, password_hash, created_at) VALUES (?, ?, ?, ?)')
        ->execute([DEMO_ACCOUNT['name'], DEMO_ACCOUNT['email'], password_hash(DEMO_ACCOUNT['password'], PASSWORD_DEFAULT), $now]);
    $uid = (int) $pdo->lastInsertId();

    $dek = random_bytes(32);
    $salt = random_bytes(16);
    $rsalt = random_bytes(16);
    $recovery = strtoupper(bin2hex(random_bytes(16)));   // never shown: the demo is opened with the note password
    $pdo->prepare('INSERT INTO note_keys (user_id, salt, iterations, wrapped_pass, recovery_salt, wrapped_recovery, created_at, updated_at) VALUES (?, ?, 600000, ?, ?, ?, ?, ?)')
        ->execute([$uid, base64_encode($salt), $gcm($dek, $kek(DEMO_ACCOUNT['note_password'], $salt)), base64_encode($rsalt), $gcm($dek, $kek($recovery, $rsalt)), $now, $now]);

    $seal = fn(array $o) => $gcm(json_encode($o, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES), $dek);
    $named = function (string $table, string $name) use ($pdo, $uid, $seal, $now): int {
        $pdo->prepare("INSERT INTO $table (user_id, cipher, created_at) VALUES (?, ?, ?)")->execute([$uid, $seal(['n' => $name]), $now]);
        return (int) $pdo->lastInsertId();
    };
    $work = $named('note_books', 'Work');
    $home = $named('note_books', 'Personal');
    $urgent = $named('note_tags', 'vacib');
    $idea = $named('note_tags', 'ideya');

    // [title, html, notebook, tags, colour, pinned]
    $notes = [
        ['Groceries', '<ul class="nt-check"><li data-checked="false">Milk</li><li data-checked="true">Bread</li><li data-checked="false">Apples</li><li data-checked="false">Coffee</li></ul>', $home, [], 4, false],
        ['Reading list', '<ol><li>Designing Data-Intensive Applications</li><li>Clean Architecture</li><li>The Pragmatic Programmer</li><li>Refactoring UI</li></ol>', $home, [], 10, false],
        ['Idea: offline mode', '<p>Read notes <b>offline</b> with a Service Worker and sync when the network is back. Encryption happens in the browser, so nothing changes on the server.</p>', $home, [$idea], 7, false],
        ['Meeting notes: client', '<p><b>Requirements:</b> mobile friendly, two languages, admin panel.</p><blockquote>Deadline: the 28th</blockquote>', $work, [$urgent], 2, false],
        ['Deploy steps', '<p>Before going to production:</p><pre><code>php artisan migrate --force' . "\n" . 'npm run build' . "\n" . 'php artisan optimize</code></pre>', $work, [], 0, true],
        ['About this demo', '<p>These notes are stored <b>encrypted</b> on the server: the database holds only ciphertext. Opening them needs the note password.</p><p>Write a new note, add notebooks and tags, drag the cards around: it is all here to try.</p>', null, [$idea], 6, true],
        ['Sprint 14: planning', '<p>Main tasks agreed with the team:</p><ul class="nt-check"><li data-checked="true">Rate limiting for the API</li><li data-checked="true">Tests for the payment webhooks</li><li data-checked="false">Latency chart on the dashboard</li><li data-checked="false">Release notes</li></ul>', $work, [$urgent], 9, true],
    ];
    $ins = $pdo->prepare('INSERT INTO notes (user_id, book_id, color, pinned, archived, pos, cipher, bytes, created_at, updated_at) VALUES (?, ?, ?, ?, 0, ?, ?, ?, ?, ?)');
    $map = $pdo->prepare('INSERT INTO note_tag_map (note_id, tag_id) VALUES (?, ?)');
    foreach ($notes as $i => [$title, $html, $book, $tags, $color, $pinned]) {
        $cipher = $seal(['v' => 1, 't' => $title, 'h' => $html]);
        $when = date('Y-m-d H:i:s', time() - (count($notes) - $i) * 3600);
        $ins->execute([$uid, $book, $color, $pinned ? 1 : 0, time() - (count($notes) - $i), $cipher, strlen($cipher), $when, $when]);
        $nid = (int) $pdo->lastInsertId();
        foreach ($tags as $t) $map->execute([$nid, $t]);
    }
}
