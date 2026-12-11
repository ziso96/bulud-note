<?php
// Note API — end-to-end encrypted notes (ported from ./bulud; SQLite).
// Notes, end-to-end encrypted. The server never sees the content: titles, text, notebook and tag names are encrypted in the browser
// with a key derived from the user's note password (AES-256-GCM) and arrive here only as "cipher".
//   GET  ?action=state                           → key envelope, notebooks, tags, notes (all encrypted)
//   POST setup        salt, iterations, wrapped_pass, recovery_salt, wrapped_recovery   (first time)
//   POST rekey        salt, iterations, wrapped_pass            (change the note password)
//   POST rekey_recovery recovery_salt, wrapped_recovery         (new recovery code)
//   POST reset_all    confirm=DELETE                               (both password and recovery code are lost: everything is deleted)
//   POST note_save    id?, book_id, color, pinned, archived, cipher, tags(JSON)
//   POST note_trash | note_restore | note_delete  id ;  trash_empty
//   POST book_save id?, cipher ; book_delete id ;  tag_save id?, cipher ; tag_delete id
//   POST note_move   id, pos                     (drag and drop: a larger pos is higher)
//   POST note_bulk   ids(JSON), op, value       (bulk: pin, unpin, archive, unarchive, trash, restore, delete, color, book, tag_add, tag_remove)
require_once __DIR__ . '/../includes/app.php';

const NOTE_MAX_CIPHER = 12 * 1024 * 1024;   // one note (with images): at most ~12 MB encrypted
const NOTE_TRASH_DAYS = 30;

$user = api_user();
$uid = (int) $user['id'];
$action = (string) ($_GET['action'] ?? $_POST['action'] ?? '');

// Notes in the trash for more than 30 days are deleted for good
db()->prepare('DELETE FROM notes WHERE user_id = ? AND trashed_at IS NOT NULL AND trashed_at < ?')->execute([$uid, days_ago(NOTE_TRASH_DAYS)]);

$b64 = fn(string $s, int $max = 512): bool => $s !== '' && strlen($s) <= $max && (bool) preg_match('/^[A-Za-z0-9+\/]+={0,2}$/', $s);

function note_json(array $n, array $tags): array
{
    return [
        'id' => (int) $n['id'], 'book' => $n['book_id'] !== null ? (int) $n['book_id'] : null, 'color' => (int) $n['color'],
        'pinned' => (bool) $n['pinned'], 'archived' => (bool) $n['archived'], 'pos' => (float) $n['pos'],
        'trashed' => $n['trashed_at'] ? date('c', strtotime($n['trashed_at'])) : null,
        'cipher' => $n['cipher'], 'tags' => $tags, 'bytes' => (int) $n['bytes'],
        'created' => date('c', strtotime($n['created_at'])), 'updated' => date('c', strtotime($n['updated_at'])),
    ];
}

if ($_SERVER['REQUEST_METHOD'] === 'GET') {
    api_release_session();
    if ($action === 'storage') json_out(['ok' => true, 'usage' => usage_json($uid), 'modules' => usage_modules($uid)]);
    if ($action !== 'state') json_error('Unknown action.');
    $st = db()->prepare('SELECT salt, iterations, wrapped_pass, recovery_salt, wrapped_recovery FROM note_keys WHERE user_id = ?');
    $st->execute([$uid]);
    $keys = $st->fetch() ?: null;
    if ($keys) $keys['iterations'] = (int) $keys['iterations'];
    $books = db()->prepare('SELECT id, cipher, sort FROM note_books WHERE user_id = ? ORDER BY sort, id');
    $books->execute([$uid]);
    $tags = db()->prepare('SELECT id, cipher FROM note_tags WHERE user_id = ? ORDER BY id');
    $tags->execute([$uid]);
    $map = db()->prepare('SELECT m.note_id, m.tag_id FROM note_tag_map m JOIN notes n ON n.id = m.note_id WHERE n.user_id = ?');
    $map->execute([$uid]);
    $byNote = [];
    foreach ($map->fetchAll() as $r) $byNote[(int) $r['note_id']][] = (int) $r['tag_id'];
    $notes = db()->prepare('SELECT * FROM notes WHERE user_id = ? ORDER BY pos DESC, id DESC');
    $notes->execute([$uid]);
    json_out([
        'ok' => true,
        'keys' => $keys,
        'books' => array_map(fn($b) => ['id' => (int) $b['id'], 'cipher' => $b['cipher'], 'sort' => (int) $b['sort']], $books->fetchAll()),
        'tags' => array_map(fn($t) => ['id' => (int) $t['id'], 'cipher' => $t['cipher']], $tags->fetchAll()),
        'notes' => array_map(fn($n) => note_json($n, $byNote[(int) $n['id']] ?? []), $notes->fetchAll()),
        'trash_days' => NOTE_TRASH_DAYS,
        'usage' => usage_json($uid),
    ]);
}

api_require_post_csrf();
api_release_session();
$id = (int) ($_POST['id'] ?? 0);
$own = function (string $table, int $id) use ($uid): bool {
    $st = db()->prepare("SELECT COUNT(*) FROM $table WHERE id = ? AND user_id = ?");
    $st->execute([$id, $uid]);
    return (bool) $st->fetchColumn();
};

switch ($action) {
    case 'setup': {
        $f = ['salt', 'wrapped_pass', 'recovery_salt', 'wrapped_recovery'];
        foreach ($f as $k) if (!$b64((string) ($_POST[$k] ?? ''))) json_error('Invalid key data.');
        $it = (int) ($_POST['iterations'] ?? 0);
        if ($it < 100000 || $it > 5000000) json_error('Invalid key data.');
        try {
            db()->prepare('INSERT INTO note_keys (user_id, salt, iterations, wrapped_pass, recovery_salt, wrapped_recovery, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, NOW(), NOW())')
                ->execute([$uid, $_POST['salt'], $it, $_POST['wrapped_pass'], $_POST['recovery_salt'], $_POST['wrapped_recovery']]);
        } catch (PDOException $e) { json_error('The note password is already set.', 409); }
        json_out(['ok' => true]);
    }
    case 'rekey': {
        foreach (['salt', 'wrapped_pass'] as $k) if (!$b64((string) ($_POST[$k] ?? ''))) json_error('Invalid key data.');
        $it = (int) ($_POST['iterations'] ?? 0);
        if ($it < 100000 || $it > 5000000) json_error('Invalid key data.');
        db()->prepare('UPDATE note_keys SET salt = ?, iterations = ?, wrapped_pass = ?, updated_at = NOW() WHERE user_id = ?')->execute([$_POST['salt'], $it, $_POST['wrapped_pass'], $uid]);
        json_out(['ok' => true]);
    }
    case 'rekey_recovery': {
        foreach (['recovery_salt', 'wrapped_recovery'] as $k) if (!$b64((string) ($_POST[$k] ?? ''))) json_error('Invalid key data.');
        db()->prepare('UPDATE note_keys SET recovery_salt = ?, wrapped_recovery = ?, updated_at = NOW() WHERE user_id = ?')->execute([$_POST['recovery_salt'], $_POST['wrapped_recovery'], $uid]);
        json_out(['ok' => true]);
    }
    case 'reset_all': {
        if (($_POST['confirm'] ?? '') !== 'DELETE') json_error('Confirmation required.');
        foreach (['notes', 'note_books', 'note_tags', 'note_keys'] as $t) db()->prepare("DELETE FROM $t WHERE user_id = ?")->execute([$uid]);
        json_out(['ok' => true, 'usage' => usage_json($uid)]);
    }

    case 'note_save': {
        $cipher = (string) ($_POST['cipher'] ?? '');
        if (!$b64($cipher, NOTE_MAX_CIPHER)) json_error(strlen($cipher) > NOTE_MAX_CIPHER ? 'The note is too large (make the images smaller).' : 'Invalid note.', strlen($cipher) > NOTE_MAX_CIPHER ? 413 : 400);
        $book = (int) ($_POST['book_id'] ?? 0) ?: null;
        if ($book && !$own('note_books', $book)) json_error('Notebook not found.', 404);
        $color = max(0, min(11, (int) ($_POST['color'] ?? 0)));
        $pinned = !empty($_POST['pinned']) ? 1 : 0;
        $archived = !empty($_POST['archived']) ? 1 : 0;
        $tags = array_values(array_unique(array_filter(array_map('intval', (array) json_decode((string) ($_POST['tags'] ?? '[]'), true)))));
        foreach ($tags as $t) if (!$own('note_tags', $t)) json_error('Tag not found.', 404);
        $bytes = strlen($cipher);
        // Storage limit (notes count too): only the growth is checked
        $old = 0;
        if ($id) {
            $st = db()->prepare('SELECT bytes FROM notes WHERE id = ? AND user_id = ?');
            $st->execute([$id, $uid]);
            $o = $st->fetchColumn();
            if ($o === false) json_error('Note not found.', 404);
            $old = (int) $o;
        }
        if ($bytes > $old) {
            $used = user_usage($uid);
            $quota = user_quota($uid);
            if ($used + $bytes - $old > $quota) quota_error($uid, $used, $quota, $bytes - $old);
        }
        if ($id) {
            db()->prepare('UPDATE notes SET book_id = ?, color = ?, pinned = ?, archived = ?, cipher = ?, bytes = ?, updated_at = NOW() WHERE id = ? AND user_id = ?')
                ->execute([$book, $color, $pinned, $archived, $cipher, $bytes, $id, $uid]);
        } else {
            $top = db()->prepare('SELECT COALESCE(MAX(pos), 0) + 1 FROM notes WHERE user_id = ?');
            $top->execute([$uid]);
            db()->prepare('INSERT INTO notes (user_id, book_id, color, pinned, archived, pos, cipher, bytes, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, NOW(), NOW())')
                ->execute([$uid, $book, $color, $pinned, $archived, max((float) $top->fetchColumn(), (float) time()), $cipher, $bytes]);
            $id = (int) db()->lastInsertId();
        }
        db()->prepare('DELETE FROM note_tag_map WHERE note_id = ?')->execute([$id]);
        $ins = db()->prepare('INSERT INTO note_tag_map (note_id, tag_id) VALUES (?, ?)');
        foreach ($tags as $t) $ins->execute([$id, $t]);
        $st = db()->prepare('SELECT * FROM notes WHERE id = ?');
        $st->execute([$id]);
        json_out(['ok' => true, 'note' => note_json($st->fetch(), $tags), 'usage' => usage_json($uid)]);
    }
    case 'note_trash':
    case 'note_restore': {
        if (!$own('notes', $id)) json_error('Note not found.', 404);
        // Trashing also unpins (a bound "1" is text in SQLite and would not equal 1, so the choice is made here)
        db()->prepare('UPDATE notes SET ' . ($action === 'note_trash' ? 'trashed_at = NOW(), pinned = 0' : 'trashed_at = NULL') . ' WHERE id = ? AND user_id = ?')
            ->execute([$id, $uid]);
        json_out(['ok' => true]);
    }
    case 'note_delete': {
        db()->prepare('DELETE FROM notes WHERE id = ? AND user_id = ? AND trashed_at IS NOT NULL')->execute([$id, $uid]);
        json_out(['ok' => true, 'usage' => usage_json($uid)]);
    }
    case 'note_move': {
        $pos = (float) ($_POST['pos'] ?? 0);
        if (!is_finite($pos)) json_error('Invalid position.');
        db()->prepare('UPDATE notes SET pos = ? WHERE id = ? AND user_id = ?')->execute([$pos, $id, $uid]);
        json_out(['ok' => true]);
    }
    case 'note_bulk': {
        $ids = array_values(array_unique(array_filter(array_map('intval', (array) json_decode((string) ($_POST['ids'] ?? '[]'), true)))));
        if (!$ids || count($ids) > 5000) json_error('No notes selected.');
        $in = implode(',', array_fill(0, count($ids), '?'));
        $where = "user_id = ? AND id IN ($in)";
        $args = [$uid, ...$ids];
        $op = (string) ($_POST['op'] ?? '');
        $value = (int) ($_POST['value'] ?? 0);
        $upd = fn(string $set, array $extra = []) => db()->prepare("UPDATE notes SET $set WHERE $where")->execute([...$extra, ...$args]);
        switch ($op) {
            case 'pin': $upd('pinned = 1'); break;
            case 'unpin': $upd('pinned = 0'); break;
            case 'archive': $upd('archived = 1, pinned = 0'); break;
            case 'unarchive': $upd('archived = 0'); break;
            case 'trash': $upd('trashed_at = NOW(), pinned = 0'); break;
            case 'restore': $upd('trashed_at = NULL'); break;
            case 'delete': db()->prepare("DELETE FROM notes WHERE $where AND trashed_at IS NOT NULL")->execute($args); break;
            case 'color': $upd('color = ?', [max(0, min(11, $value))]); break;
            case 'book':
                if ($value && !$own('note_books', $value)) json_error('Notebook not found.', 404);
                $upd('book_id = ?', [$value ?: null]);
                break;
            case 'tag_add':
            case 'tag_remove':
                if (!$own('note_tags', $value)) json_error('Tag not found.', 404);
                $mine = db()->prepare("SELECT id FROM notes WHERE $where");
                $mine->execute($args);
                $q = db()->prepare($op === 'tag_add' ? 'INSERT OR IGNORE INTO note_tag_map (note_id, tag_id) VALUES (?, ?)' : 'DELETE FROM note_tag_map WHERE note_id = ? AND tag_id = ?');
                foreach ($mine->fetchAll(PDO::FETCH_COLUMN) as $nid) $q->execute([(int) $nid, $value]);
                break;
            default: json_error('Unknown action.');
        }
        json_out(['ok' => true, 'usage' => usage_json($uid)]);
    }
    case 'trash_empty': {
        db()->prepare('DELETE FROM notes WHERE user_id = ? AND trashed_at IS NOT NULL')->execute([$uid]);
        json_out(['ok' => true, 'usage' => usage_json($uid)]);
    }

    case 'book_save':
    case 'tag_save': {
        $table = $action === 'book_save' ? 'note_books' : 'note_tags';
        $cipher = (string) ($_POST['cipher'] ?? '');
        if (!$b64($cipher, 4096)) json_error('Invalid name.');
        if ($id) {
            if (!$own($table, $id)) json_error('Not found.', 404);
            db()->prepare("UPDATE $table SET cipher = ? WHERE id = ? AND user_id = ?")->execute([$cipher, $id, $uid]);
        } else {
            $cnt = db()->prepare("SELECT COUNT(*) FROM $table WHERE user_id = ?");
            $cnt->execute([$uid]);
            if ((int) $cnt->fetchColumn() >= 500) json_error('Too many created (at most 500).');
            db()->prepare("INSERT INTO $table (user_id, cipher, created_at) VALUES (?, ?, NOW())")->execute([$uid, $cipher]);
            $id = (int) db()->lastInsertId();
        }
        json_out(['ok' => true, 'id' => $id]);
    }
    case 'book_delete':
    case 'tag_delete': {
        $table = $action === 'book_delete' ? 'note_books' : 'note_tags';
        if (!$own($table, $id)) json_error('Not found.', 404);
        // Deleting a notebook keeps its notes: they move to "No notebook" (FK: ON DELETE SET NULL)
        db()->prepare("DELETE FROM $table WHERE id = ? AND user_id = ?")->execute([$id, $uid]);
        json_out(['ok' => true]);
    }
}
json_error('Unknown action.');
