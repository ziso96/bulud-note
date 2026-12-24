<?php
// Core of the standalone app: config, database (SQLite via PDO), session, CSRF, auth, JSON helpers, storage quota.
// Every page and API endpoint starts with:  require_once __DIR__ . '/includes/app.php';
declare(strict_types=1);

const APP_ROOT = __DIR__ . '/..';
// Runtime files (database, sessions, salt, throttle counters). APP_STORAGE_DIR moves them, e.g. for the tests.
define('APP_STORAGE', rtrim(str_replace('\\', '/', getenv('APP_STORAGE_DIR') ?: APP_ROOT . '/storage'), '/'));
require_once __DIR__ . '/module.php';   // per-app settings: APP_MODULE (name, tag, colour, tables)
require_once __DIR__ . '/demo.php';     // DEMO_ACCOUNT and the demo data

/* ---------------- Config ---------------- */
// config.php is optional and git-ignored; config.example.php documents every option.
$GLOBALS['APP_CONFIG'] = array_replace([
    'app_name'   => APP_MODULE['name'],
    'base_url'   => null,                       // null = detected from the folder the app lives in
    'db_path'    => APP_STORAGE . '/app.sqlite',
    'quota_mb'   => 100,                        // storage limit per user
    'timezone'   => 'UTC',
    'allow_register' => true,
    'demo'       => getenv('APP_DEMO') === '1',   // create and show the demo account (public password, so off by default)
], is_file(APP_ROOT . '/config.php') ? (array) require APP_ROOT . '/config.php' : []);

function config(string $key): mixed
{
    return $GLOBALS['APP_CONFIG'][$key] ?? null;
}

date_default_timezone_set((string) config('timezone'));
define('APP_NAME', (string) config('app_name'));

// Base URL: "/" when the app is the web root, "/sub/folder/" otherwise
define('BASE_URL', (function (): string {
    if (config('base_url')) return rtrim((string) config('base_url'), '/') . '/';
    $root = realpath((string) ($_SERVER['DOCUMENT_ROOT'] ?? '')) ?: '';
    $app = realpath(APP_ROOT) ?: '';
    if ($root === '' || stripos($app, $root) !== 0) return '/';
    $rel = str_replace('\\', '/', substr($app, strlen($root)));
    return '/' . trim($rel, '/') . ($rel === '' || trim($rel, '/') === '' ? '' : '/');
})());

function url(string $path = ''): string
{
    return BASE_URL . ltrim($path, '/');
}

// CSS / JS link with a version, so browsers drop the old cache when the file changes
function asset(string $path): string
{
    $file = APP_ROOT . '/' . ltrim($path, '/');
    return url($path) . '?v=' . (is_file($file) ? filemtime($file) : 0);
}

function e(?string $s): string
{
    return htmlspecialchars((string) $s, ENT_QUOTES, 'UTF-8');
}

function brand_name(): string
{
    return '<span class="brand-name"><b>./</b>bulud</span>';
}

function now(): string
{
    return date('Y-m-d H:i:s');
}

// "N days ago" as a datetime string: keeps the SQL portable (no MySQL-only INTERVAL syntax)
function days_ago(int $days): string
{
    return date('Y-m-d H:i:s', time() - $days * 86400);
}

/* ---------------- Database ---------------- */
function db(): PDO
{
    static $pdo = null;
    if ($pdo) return $pdo;
    $file = (string) config('db_path');
    $fresh = !is_file($file);
    if ($fresh && !is_dir(dirname($file))) mkdir(dirname($file), 0700, true);
    $cls = class_exists('Pdo\\Sqlite') ? 'Pdo\\Sqlite' : PDO::class;   // PHP 8.4+ has a driver-specific class
    $pdo = new $cls('sqlite:' . $file, null, null, [
        PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_EMULATE_PREPARES   => false,
    ]);
    // The queries came from a MySQL app: these few MySQL functions are provided in PHP so the SQL stays readable
    $fn = fn(string $name, callable $cb, int $args) => method_exists($pdo, 'createFunction')
        ? $pdo->createFunction($name, $cb, $args) : $pdo->sqliteCreateFunction($name, $cb, $args);
    $fn('NOW', fn() => date('Y-m-d H:i:s'), 0);
    $fn('CURDATE', fn() => date('Y-m-d'), 0);
    $fn('IF', fn($c, $a, $b) => $c ? $a : $b, 3);
    $fn('HOUR', fn($t) => $t === null ? null : (int) substr((string) $t, 11, 2), 1);
    $fn('DAYS_AGO', fn($n) => days_ago((int) $n), 1);   // instead of MySQL 'NOW() - INTERVAL n DAY'
    $pdo->exec('PRAGMA foreign_keys = ON');
    $pdo->exec('PRAGMA journal_mode = WAL');
    $pdo->exec('PRAGMA busy_timeout = 5000');
    // Tables are created on first run: schema.sql is idempotent (CREATE TABLE IF NOT EXISTS)
    if ($fresh || !$pdo->query("SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'users'")->fetchColumn()) {
        $pdo->exec((string) file_get_contents(APP_ROOT . '/schema.sql'));
        if (demo_enabled()) demo_seed($pdo);   // demo account for a quick look (includes/demo.php)
    }
    return $pdo;
}

/* ---------------- Security headers ---------------- */
if (PHP_SAPI !== 'cli') {
    header('X-Content-Type-Options: nosniff');
    header("Content-Security-Policy: frame-ancestors 'self'");   // other sites cannot put the app in a frame (clickjacking)
    header('Referrer-Policy: same-origin');
}

/* ---------------- Session and CSRF ---------------- */
if (PHP_SAPI !== 'cli' && session_status() !== PHP_SESSION_ACTIVE && !defined('APP_NO_SESSION')) {
    $sessDir = APP_STORAGE . '/sessions';
    if (!is_dir($sessDir)) @mkdir($sessDir, 0700, true);
    if (is_dir($sessDir) && is_writable($sessDir)) ini_set('session.save_path', $sessDir);
    ini_set('session.gc_maxlifetime', (string) (30 * 86400));
    ini_set('session.use_strict_mode', '1');
    session_name(APP_MODULE['session']);
    session_set_cookie_params([
        'lifetime' => 30 * 86400,
        'path'     => BASE_URL,
        'secure'   => !empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off',
        'httponly' => true,
        'samesite' => 'Lax',
    ]);
    session_start();
}

function csrf_token(): string
{
    if (empty($_SESSION['csrf'])) $_SESSION['csrf'] = bin2hex(random_bytes(32));
    return $_SESSION['csrf'];
}

function csrf_valid(?string $token): bool
{
    return is_string($token) && $token !== '' && hash_equals(csrf_token(), $token);
}

/* ---------------- Users ---------------- */
function current_user(): ?array
{
    static $user = false;
    if ($user !== false) return $user;
    $user = null;
    if (!empty($_SESSION['uid'])) {
        $st = db()->prepare('SELECT id, name, email, password_hash FROM users WHERE id = ?');
        $st->execute([$_SESSION['uid']]);
        $user = $st->fetch() ?: null;
        // A password change ends the sessions opened with the old password
        if ($user && isset($_SESSION['pwv']) && !hash_equals($_SESSION['pwv'], pw_version($user['password_hash']))) $user = null;
        if ($user) unset($user['password_hash']);
        else unset($_SESSION['uid'], $_SESSION['pwv']);
    }
    return $user;
}

function pw_version(string $hash): string
{
    return substr(hash('sha256', 'pwv|' . $hash), 0, 16);
}

function login_user(int $id, string $hash): void
{
    session_regenerate_id(true);
    $_SESSION['uid'] = $id;
    $_SESSION['pwv'] = pw_version($hash);
}

function logout_user(): void
{
    $_SESSION = [];
    $p = session_get_cookie_params();
    setcookie(session_name(), '', time() - 3600, $p['path'], $p['domain'], $p['secure'], $p['httponly']);
    session_destroy();
}

function require_login(): array
{
    $user = current_user();
    if (!$user) {
        header('Location: ' . url('login.php'));
        exit;
    }
    return $user;
}

// Wrong-password throttle, counted on the server per salted IP hash: 5 failures → 60 s wait
function login_wait(?bool $failed = null): int
{
    $salt = salt();
    $key = substr(hash('sha256', $salt . '|login|' . ($_SERVER['REMOTE_ADDR'] ?? '')), 0, 16);
    return throttle(APP_STORAGE . '/.login-guard.json', $key, $failed);
}

function throttle(string $file, string $key, ?bool $failed, int $max = 5, int $block = 60): int
{
    $fh = @fopen($file, 'c+');
    if (!$fh) return 0;
    flock($fh, LOCK_EX);
    $all = json_decode(stream_get_contents($fh) ?: '{}', true) ?: [];
    $now = time();
    $all = array_filter($all, fn($v) => ($v['until'] ?? 0) > $now || ($v['t'] ?? 0) > $now - 900);
    $f = $all[$key] ?? ['n' => 0, 'until' => 0, 't' => $now];
    if ($failed === true && ($f['until'] ?? 0) <= $now) {
        $f['n']++;
        $f['t'] = $now;
        if ($f['n'] >= $max) $f = ['n' => 0, 'until' => $now + $block, 't' => $now];
        $all[$key] = $f;
    } elseif ($failed === false) {
        unset($all[$key]);
    }
    if ($failed !== null) { ftruncate($fh, 0); rewind($fh); fwrite($fh, json_encode($all)); fflush($fh); }
    flock($fh, LOCK_UN);
    fclose($fh);
    return max(0, ($f['until'] ?? 0) - $now);
}

// Secret salt, generated on first use (storage/ is git-ignored and blocked from the web)
function salt(): string
{
    $f = APP_STORAGE . '/.salt';
    $s = is_file($f) ? trim((string) file_get_contents($f)) : '';
    if (strlen($s) < 32) {
        $s = bin2hex(random_bytes(32));
        @file_put_contents($f, $s, LOCK_EX);
    }
    return $s;
}

/* ---------------- JSON API ---------------- */
function json_out(array $data, int $status = 200): never
{
    http_response_code($status);
    header('Content-Type: application/json; charset=utf-8');
    header('Cache-Control: no-store');
    echo json_encode($data, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    exit;
}

function json_error(string $message, int $status = 400): never
{
    json_out(['ok' => false, 'error' => $message], $status);
}

function api_user(): array
{
    $user = current_user();
    if (!$user) json_error('Session expired. Sign in again.', 401);
    return $user;
}

function api_require_post_csrf(): void
{
    if ($_SERVER['REQUEST_METHOD'] !== 'POST') json_error('Only POST requests are accepted.', 405);
    if (!csrf_valid($_SERVER['HTTP_X_CSRF_TOKEN'] ?? ($_POST['_csrf'] ?? null))) json_error('Security check failed. Reload the page.', 403);
}

// Long requests no longer hold the session lock once the user is known
function api_release_session(): void
{
    if (session_status() === PHP_SESSION_ACTIVE) session_write_close();
}

/* ---------------- Storage quota ---------------- */
function user_usage(int $uid): int
{
    $st = db()->prepare(APP_MODULE['usage_sql']);
    $st->execute([$uid]);
    return (int) $st->fetchColumn();
}

function user_quota(int $uid): int
{
    return (int) round((float) config('quota_mb') * 1048576);
}

function storage_level(int $used, int $quota): string
{
    if ($quota <= 0) return 'full';
    $pct = $used / $quota * 100;
    foreach (['full' => 100, 'critical' => 90, 'high' => 75, 'half' => 50] as $level => $min) if ($pct >= $min) return $level;
    return 'ok';
}

function usage_json(int $uid): array
{
    $used = user_usage($uid);
    $quota = user_quota($uid);
    return [
        'used' => $used, 'quota' => $quota, 'free' => max(0, $quota - $used),
        'percent' => $quota > 0 ? round($used / $quota * 100, 1) : 100,
        'level' => storage_level($used, $quota),
    ];
}

// The storage view lists "modules"; a standalone app has only itself
function usage_modules(int $uid): array
{
    return [['slug' => APP_MODULE['slug'], 'title' => APP_MODULE['tag'], 'color' => APP_MODULE['color'], 'url' => url(), 'size' => user_usage($uid), 'count' => 0]];
}

function quota_error(int $uid, int $used, int $quota, int $size): never
{
    $free = max(0, $quota - $used);
    $msg = $free === 0
        ? 'Your storage is full (' . format_bytes($quota) . ').'
        : 'Not enough space: ' . format_bytes($size) . ' needed, ' . format_bytes($free) . ' free.';
    json_out(['ok' => false, 'error' => $msg, 'code' => 'quota', 'usage' => usage_json($uid)], 413);
}

function format_bytes(int $bytes): string
{
    $units = ['B', 'KB', 'MB', 'GB', 'TB'];
    $i = 0;
    $v = (float) $bytes;
    while ($v >= 1024 && $i < count($units) - 1) { $v /= 1024; $i++; }
    return ($i ? number_format($v, 1, '.', '') : (string) (int) $v) . ' ' . $units[$i];
}
