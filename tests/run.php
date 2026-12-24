<?php
// Integration tests: php tests/run.php   (needs only PHP 8.2+ with pdo_sqlite)
declare(strict_types=1);
require __DIR__ . '/lib.php';

$c = fn(string $s) => base64_encode($s);           // stand-in for browser-side ciphertext: the server only checks base64
$keys = ['salt' => $c(random_bytes(16)), 'iterations' => 600000, 'wrapped_pass' => $c(random_bytes(60)),
    'recovery_salt' => $c(random_bytes(16)), 'wrapped_recovery' => $c(random_bytes(60))];

T::start(demo: true);
try {
    echo "Pages and access\n";
    [$s, $h] = T::http('GET', '');
    T::ok($s === 302 && str_contains($h['location'] ?? '', 'login.php'), 'app page sends guests to login');
    T::eq(401, T::json('GET', 'api/notes.php?action=state')['_status'], 'API answers 401 without a session');
    foreach (['storage/app.sqlite', 'includes/app.php', 'schema.sql'] as $p) T::eq(404, T::http('GET', $p)[0], "$p is not served");
    [, $h] = T::http('GET', 'login.php');
    T::eq('nosniff', $h['x-content-type-options'] ?? null, 'MIME sniffing is off');
    T::ok(str_contains($h['content-security-policy'] ?? '', "frame-ancestors 'self'"), 'other sites cannot frame the app');

    echo "Account\n";
    $csrf = T::login('ana@example.test', 'correct-horse', true);
    T::ok(strlen($csrf) === 64, 'app page carries a CSRF token');

    echo "Key envelope\n";
    $st = T::json('GET', 'api/notes.php?action=state');
    T::ok($st['ok'] && $st['keys'] === null && $st['notes'] === [], 'new account has no key and no notes');
    T::eq(403, T::json('POST', 'api/notes.php', ['action' => 'setup'] + $keys)['_status'], 'POST without CSRF token is refused');
    T::ok(T::json('POST', 'api/notes.php', ['action' => 'setup'] + $keys, $csrf)['ok'], 'key envelope is stored');
    T::eq(409, T::json('POST', 'api/notes.php', ['action' => 'setup'] + $keys, $csrf)['_status'], 'second setup is refused');
    T::eq(400, T::json('POST', 'api/notes.php', ['action' => 'rekey', 'salt' => 'x', 'iterations' => 1000, 'wrapped_pass' => 'y'], $csrf)['_status'], 'weak iteration count is refused');

    echo "Notes, notebooks, tags\n";
    $book = T::json('POST', 'api/notes.php', ['action' => 'book_save', 'cipher' => $c('{"n":"Work"}')], $csrf)['id'];
    $tag = T::json('POST', 'api/notes.php', ['action' => 'tag_save', 'cipher' => $c('{"n":"urgent"}')], $csrf)['id'];
    T::eq(400, T::json('POST', 'api/notes.php', ['action' => 'note_save', 'cipher' => 'not base64!'], $csrf)['_status'], 'non-base64 ciphertext is refused');
    $n1 = T::json('POST', 'api/notes.php', ['action' => 'note_save', 'cipher' => $c(str_repeat('a', 300)), 'book_id' => $book, 'color' => 3, 'tags' => json_encode([$tag])], $csrf);
    T::ok($n1['ok'] && $n1['note']['book'] === $book && $n1['note']['tags'] === [$tag], 'note is saved with notebook and tag');
    T::eq(400, $n1['note']['bytes'], 'size is counted from the ciphertext');
    T::eq(400, $n1['usage']['used'], 'storage usage follows the notes');
    $n2 = T::json('POST', 'api/notes.php', ['action' => 'note_save', 'cipher' => $c('second')], $csrf)['note'];
    T::ok($n2['pos'] > $n1['note']['pos'], 'a new note goes on top');
    $id1 = $n1['note']['id'];
    $id2 = $n2['id'];

    T::ok(T::json('POST', 'api/notes.php', ['action' => 'note_bulk', 'ids' => json_encode([$id1, $id2]), 'op' => 'tag_add', 'value' => $tag], $csrf)['ok'], 'bulk tag add');
    T::ok(T::json('POST', 'api/notes.php', ['action' => 'note_bulk', 'ids' => json_encode([$id1, $id2]), 'op' => 'tag_add', 'value' => $tag], $csrf)['ok'], 'adding the same tag twice is harmless');
    T::ok(T::json('POST', 'api/notes.php', ['action' => 'note_bulk', 'ids' => json_encode([$id1]), 'op' => 'pin'], $csrf)['ok'], 'bulk pin');
    $st = T::json('GET', 'api/notes.php?action=state');
    $byId = array_column($st['notes'], null, 'id');
    T::eq([$tag], $byId[$id2]['tags'], 'note has the tag once');
    T::ok($byId[$id1]['pinned'] && !$byId[$id2]['pinned'], 'only the chosen note is pinned');

    T::ok(T::json('POST', 'api/notes.php', ['action' => 'book_delete', 'id' => $book], $csrf)['ok'], 'notebook delete');
    $st = T::json('GET', 'api/notes.php?action=state');
    T::eq(null, array_column($st['notes'], null, 'id')[$id1]['book'], 'its notes stay, without a notebook');

    echo "Trash\n";
    T::eq(['ok' => true, 'usage' => $st['usage'], '_status' => 200], T::json('POST', 'api/notes.php', ['action' => 'note_delete', 'id' => $id2], $csrf), 'note_delete answers ok');
    T::ok(isset(array_column(T::json('GET', 'api/notes.php?action=state')['notes'], null, 'id')[$id2]), '…but a note outside the trash is not deleted');
    T::json('POST', 'api/notes.php', ['action' => 'note_trash', 'id' => $id1], $csrf);
    $trashed = array_column(T::json('GET', 'api/notes.php?action=state')['notes'], null, 'id')[$id1];
    T::ok($trashed['trashed'] !== null && !$trashed['pinned'], 'trashed note is unpinned');
    T::json('POST', 'api/notes.php', ['action' => 'note_restore', 'id' => $id1], $csrf);
    T::eq(null, array_column(T::json('GET', 'api/notes.php?action=state')['notes'], null, 'id')[$id1]['trashed'], 'note is restored');

    // A note trashed 31 days ago disappears on the next request
    T::json('POST', 'api/notes.php', ['action' => 'note_trash', 'id' => $id2], $csrf);
    (new PDO('sqlite:' . T::$db))->prepare('UPDATE notes SET trashed_at = ? WHERE id = ?')->execute([date('Y-m-d H:i:s', time() - 31 * 86400), $id2]);
    T::ok(!isset(array_column(T::json('GET', 'api/notes.php?action=state')['notes'], null, 'id')[$id2]), 'trash older than 30 days is emptied');

    echo "Isolation\n";
    T::forget();
    $csrf2 = T::login('bob@example.test', 'another-pass', true);
    T::eq([], T::json('GET', 'api/notes.php?action=state')['notes'], 'second user sees none of the first user\'s notes');
    T::eq(404, T::json('POST', 'api/notes.php', ['action' => 'note_trash', 'id' => $id1], $csrf2)['_status'], 'and cannot touch them');
    T::eq(404, T::json('POST', 'api/notes.php', ['action' => 'note_save', 'id' => $id1, 'cipher' => $c('x')], $csrf2)['_status'], 'nor overwrite them');

    echo "Sign out and sign in\n";
    T::http('POST', 'logout.php', ['_csrf' => $csrf2]);
    T::eq(401, T::json('GET', 'api/notes.php?action=state')['_status'], 'session ends after sign out');
    T::login('ana@example.test', 'correct-horse');
    T::eq(1, count(T::json('GET', 'api/notes.php?action=state')['notes']), 'first user finds the note again');

    echo "Demo account\n";
    T::forget();
    [, , $page] = T::http('GET', 'login.php');
    T::ok(str_contains($page, 'demo@note.test') && str_contains($page, 'demo-notes'), 'sign-in page shows the demo account and note password');
    T::ok(str_contains($page, 'not connected to bulud.site accounts'), 'sign-in page says the accounts are the app\'s own');
    T::login('demo@note.test', 'demo-password');
    $st = T::json('GET', 'api/notes.php?action=state');
    T::eq(7, count($st['notes']), 'demo account has its notes');
    // Open them the way the browser does: PBKDF2 → unwrap the data key → AES-GCM
    $open = function (string $b64, string $key): string|false {
        $raw = base64_decode($b64);
        return openssl_decrypt(substr($raw, 12, -16), 'aes-256-gcm', $key, OPENSSL_RAW_DATA, substr($raw, 0, 12), substr($raw, -16));
    };
    $kek = hash_pbkdf2('sha256', 'demo-notes', base64_decode($st['keys']['salt']), $st['keys']['iterations'], 32, true);
    $dek = $open($st['keys']['wrapped_pass'], $kek);
    T::ok(is_string($dek) && strlen($dek) === 32, 'the demo note password unwraps the data key');
    $titles = array_map(fn($n) => json_decode((string) $open($n['cipher'], (string) $dek), true)['t'] ?? null, $st['notes']);
    T::ok(in_array('Groceries', $titles, true), '…and the notes decrypt');
    T::ok($open($st['keys']['wrapped_pass'], hash_pbkdf2('sha256', 'wrong', base64_decode($st['keys']['salt']), $st['keys']['iterations'], 32, true)) === false, 'a wrong note password does not');
    T::ok(str_contains(T::http('GET', '')[2], 'NOTE_DEMO_PASSWORD'), 'the unlock screen gets the demo hint');

    echo "Password guessing\n";
    T::forget();
    [, , $page] = T::http('GET', 'login.php');
    preg_match('/name="_csrf" value="([^"]+)"/', $page, $m);
    for ($i = 0; $i < 5; $i++) [, , $body] = T::http('POST', 'login.php', ['_csrf' => $m[1], 'm' => 'login', 'email' => 'ana@example.test', 'password' => 'wrong']);
    T::ok(str_contains($body, 'Wait'), 'five wrong passwords → a wait');
    [$s, , $body] = T::http('POST', 'login.php', ['_csrf' => $m[1], 'm' => 'login', 'email' => 'ana@example.test', 'password' => 'correct-horse']);
    T::ok($s === 200 && str_contains($body, 'Wait'), 'even the right password waits until the block ends');

    echo "Demo account is off by default\n";
    T::stop();
    T::forget();
    T::start();
    [, , $page] = T::http('GET', 'login.php');
    T::ok(!str_contains($page, 'demo@note.test') && !str_contains($page, 'demo-password'), 'a new installation does not offer the demo account');
    $pdo = new PDO('sqlite:' . T::$db);
    T::eq(0, (int) $pdo->query('SELECT COUNT(*) FROM users')->fetchColumn(), 'and does not create it');
    $pdo->prepare('INSERT INTO users (name, email, password_hash, created_at) VALUES (?, ?, ?, ?)')
        ->execute(['Demo User', 'demo@note.test', password_hash('demo-password', PASSWORD_DEFAULT), date('Y-m-d H:i:s')]);
    $pdo = null;
    [, , $page] = T::http('GET', 'login.php');
    preg_match('/name="_csrf" value="([^"]+)"/', $page, $m);
    [$s, , $body] = T::http('POST', 'login.php', ['_csrf' => $m[1], 'm' => 'login', 'email' => 'demo@note.test', 'password' => 'demo-password']);
    T::ok($s === 200 && str_contains($body, 'Wrong email or password'), 'a demo account left in an older database cannot sign in');
} catch (Throwable $e) {
    T::ok(false, 'unexpected: ' . $e->getMessage());
}
T::done();
