<?php
// Tiny dependency-free test kit: starts PHP's built-in server with a fresh SQLite database
// in a temporary storage folder and talks to the app over real HTTP (cookies, CSRF, redirects not followed).
declare(strict_types=1);

final class T
{
    public static int $pass = 0;
    public static array $fail = [];
    private static $proc = null;
    public static string $base = '';
    public static string $db = '';
    public static string $dir = '';
    private static array $cookies = [];

    public static function start(bool $demo = false): void
    {
        $port = random_int(20000, 40000);
        self::$dir = sys_get_temp_dir() . '/bulud-test-' . bin2hex(random_bytes(4));
        mkdir(self::$dir, 0700, true);
        self::$db = self::$dir . '/app.sqlite';
        $root = realpath(__DIR__ . '/..');
        $null = PHP_OS_FAMILY === 'Windows' ? 'NUL' : '/dev/null';   // the server logs every request; an unread pipe would fill up and stall it
        $env = array_merge(getenv(), ['APP_STORAGE_DIR' => self::$dir]);
        unset($env['APP_DEMO']);                 // the default is what a new installation gets
        if ($demo) $env['APP_DEMO'] = '1';
        self::$proc = proc_open([PHP_BINARY, '-S', "127.0.0.1:$port", '-t', $root, $root . '/router.php'], [['pipe', 'r'], ['file', $null, 'w'], ['file', $null, 'w']], $pipes, $root, $env);
        self::$base = "http://127.0.0.1:$port/";
        for ($i = 0; $i < 50; $i++) {
            if (@fsockopen('127.0.0.1', $port)) return;
            usleep(100000);
        }
        throw new RuntimeException('server did not start');
    }

    public static function stop(): void
    {
        if (self::$proc) { proc_terminate(self::$proc); proc_close(self::$proc); }
        $rm = function (string $d) use (&$rm) { foreach (glob($d . '/{,.}[!.,!..]*', GLOB_BRACE) ?: [] as $f) is_dir($f) ? $rm($f) : @unlink($f); @rmdir($d); };
        $rm(self::$dir);
    }

    public static function forget(): void
    {
        self::$cookies = [];
    }

    // → [status, headers (lower-case keys), body]
    public static function http(string $method, string $path, array $form = [], array $headers = []): array
    {
        $h = ['User-Agent: ' . ($headers['ua'] ?? 'Mozilla/5.0 (Windows NT 10.0) Chrome/130.0 Safari/537.36')];
        unset($headers['ua']);
        foreach ($headers as $k => $v) $h[] = "$k: $v";
        if (self::$cookies) $h[] = 'Cookie: ' . implode('; ', array_map(fn($k, $v) => "$k=$v", array_keys(self::$cookies), self::$cookies));
        $opts = ['method' => $method, 'ignore_errors' => true, 'follow_location' => 0, 'header' => ''];
        if ($method === 'POST') {
            $h[] = 'Content-Type: application/x-www-form-urlencoded';
            $opts['content'] = http_build_query($form);
        }
        $opts['header'] = implode("\r\n", $h);
        $body = (string) @file_get_contents(self::$base . ltrim($path, '/'), false, stream_context_create(['http' => $opts]));
        $status = 0;
        $out = [];
        foreach ($http_response_header ?? [] as $line) {
            if (preg_match('~^HTTP/\S+ (\d+)~', $line, $m)) { $status = (int) $m[1]; continue; }
            [$k, $v] = array_map('trim', explode(':', $line, 2) + [1 => '']);
            $out[strtolower($k)] = $v;
            if (strtolower($k) === 'set-cookie' && preg_match('/^([^=]+)=([^;]*)/', $v, $c)) {
                if ($c[2] === 'deleted' || $c[2] === '') unset(self::$cookies[$c[1]]); else self::$cookies[$c[1]] = $c[2];
            }
        }
        return [$status, $out, $body];
    }

    public static function json(string $method, string $path, array $form = [], ?string $csrf = null): array
    {
        [$s, , $b] = self::http($method, $path, $form, $csrf ? ['X-CSRF-Token' => $csrf] : []);
        $j = json_decode($b, true);
        if (!is_array($j)) throw new RuntimeException("not JSON ($s): " . substr($b, 0, 300));
        $j['_status'] = $s;
        return $j;
    }

    // Signs up (first account) or signs in, then reads the CSRF token from the app page
    public static function login(string $email, string $password, bool $register = false): string
    {
        [, , $page] = self::http('GET', 'login.php' . ($register ? '?m=register' : ''));
        preg_match('/name="_csrf" value="([^"]+)"/', $page, $m);
        [$s, $h] = self::http('POST', 'login.php', ['_csrf' => $m[1] ?? '', 'm' => $register ? 'register' : 'login', 'name' => 'Test User', 'email' => $email, 'password' => $password]);
        self::ok($s === 302 && str_ends_with($h['location'] ?? '', '/'), ($register ? 'register' : 'login') . " $email redirects to the app");
        [, , $app] = self::http('GET', '');
        preg_match('/name="csrf-token" content="([^"]+)"/', $app, $m);
        return $m[1] ?? '';
    }

    public static function ok(bool $cond, string $name): void
    {
        if ($cond) { self::$pass++; echo "  ✓ $name\n"; }
        else { self::$fail[] = $name; echo "  ✗ $name\n"; }
    }

    public static function eq(mixed $expected, mixed $actual, string $name): void
    {
        self::ok($expected === $actual, $name . ($expected === $actual ? '' : ' — expected ' . var_export($expected, true) . ', got ' . var_export($actual, true)));
    }

    public static function done(): never
    {
        self::stop();
        echo "\n" . self::$pass . ' passed, ' . count(self::$fail) . " failed\n";
        exit(self::$fail ? 1 : 0);
    }
}
