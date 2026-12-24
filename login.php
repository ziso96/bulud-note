<?php
// Sign in / create an account. The app has its own accounts (users table in its SQLite database):
// it is not connected to bulud.site or any other sign-in. The first account can always be created; more only when allow_register is on.
require_once __DIR__ . '/includes/app.php';
if (current_user()) { header('Location: ' . url()); exit; }

$mode = ($_GET['m'] ?? $_POST['m'] ?? '') === 'register' ? 'register' : 'login';
$hasUsers = (bool) db()->query('SELECT 1 FROM users LIMIT 1')->fetchColumn();
$canRegister = !$hasUsers || config('allow_register');
if (!$hasUsers) $mode = 'register';
if (!$canRegister) $mode = 'login';
$error = '';
$old = ['name' => '', 'email' => ''];

if ($_SERVER['REQUEST_METHOD'] === 'POST') {
    $email = mb_strtolower(trim((string) ($_POST['email'] ?? '')));
    $pass = (string) ($_POST['password'] ?? '');
    $old = ['name' => trim((string) ($_POST['name'] ?? '')), 'email' => $email];
    if (!csrf_valid($_POST['_csrf'] ?? null)) {
        $error = 'Security check failed. Reload the page.';
    } elseif ($wait = login_wait()) {
        $error = "Too many wrong attempts. Wait {$wait} seconds.";
    } elseif ($mode === 'register') {
        if (mb_strlen($old['name']) < 2 || mb_strlen($old['name']) > 60) $error = 'The name must be 2–60 characters.';
        elseif (!filter_var($email, FILTER_VALIDATE_EMAIL)) $error = 'Invalid email address.';
        elseif (mb_strlen($pass) < 8) $error = 'The password must be at least 8 characters.';
        else {
            $hash = password_hash($pass, PASSWORD_DEFAULT);
            try {
                db()->prepare('INSERT INTO users (name, email, password_hash, created_at) VALUES (?, ?, ?, ?)')->execute([$old['name'], $email, $hash, now()]);
                login_user((int) db()->lastInsertId(), $hash);
                header('Location: ' . url());
                exit;
            } catch (PDOException $e) {
                $error = 'An account with this email already exists.';
            }
        }
    } else {
        $st = db()->prepare('SELECT id, password_hash FROM users WHERE email = ?');
        $st->execute([$email]);
        $row = $st->fetch();
        // The published demo password never works while the demo is off, even if an older database still holds the account
        $demoOff = !demo_enabled() && $email === DEMO_ACCOUNT['email'] && $pass === DEMO_ACCOUNT['password'];
        if ($row && !$demoOff && password_verify($pass, $row['password_hash'])) {
            login_wait(false);
            login_user((int) $row['id'], $row['password_hash']);
            header('Location: ' . url());
            exit;
        }
        $wait = login_wait(true);
        $error = $wait ? "Too many wrong attempts. Wait {$wait} seconds." : 'Wrong email or password.';
    }
}
$accent = APP_MODULE['color'];
$demo = demo_user_id() > 0;
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <?php require __DIR__ . '/includes/head.php'; ?>
    <title><?= $mode === 'register' ? 'Create an account' : 'Sign in' ?> — <?= e(APP_NAME) ?></title>
    <style>
        .au { min-height: 100%; display: grid; place-items: center; padding: 24px 16px; --ac: <?= e($accent) ?>; }
        .au-card { width: min(400px, 100%); padding: 30px 26px; border: 1px solid var(--border); border-radius: 20px; background: var(--surface); box-shadow: var(--shadow-lg); }
        .au-top { display: flex; align-items: center; justify-content: space-between; margin-bottom: 22px; }
        .au-brand { display: inline-flex; align-items: center; gap: 8px; font-size: 19px; font-weight: 700; color: var(--text); text-decoration: none; }
        .au-brand svg { width: 26px; height: 26px; color: var(--primary); }
        .au-brand small { padding: 2px 8px; border-radius: 99px; background: color-mix(in srgb, var(--ac) 16%, transparent); color: var(--ac); font-size: 12px; font-weight: 700; }
        .au h1 { margin: 0 0 6px; font-size: 22px; }
        .au p.au-sub { margin: 0 0 20px; color: var(--muted); font-size: 14px; line-height: 1.55; }
        .au form { display: grid; gap: 12px; }
        .au label { display: grid; gap: 6px; font-size: 13px; font-weight: 600; color: var(--muted); }
        .au input { width: 100%; height: 44px; padding: 0 14px; border: 1px solid var(--border); border-radius: 12px; background: var(--surface-2); color: var(--text); font: 15px Inter, system-ui, sans-serif; outline: 0; box-sizing: border-box; }
        .au input:focus { border-color: var(--ac); box-shadow: 0 0 0 3px color-mix(in srgb, var(--ac) 18%, transparent); }
        .au button[type=submit] { height: 46px; margin-top: 4px; border: 0; border-radius: 12px; background: var(--ac); color: #fff; font: 600 15px Inter, system-ui, sans-serif; cursor: pointer; }
        .au-err { margin: 0; padding: 10px 12px; border-radius: 10px; background: var(--danger-soft); color: var(--danger); font-size: 13px; font-weight: 600; }
        .au-switch { margin: 18px 0 0; text-align: center; font-size: 14px; color: var(--muted); }
        .au-switch a { color: var(--ac); font-weight: 600; text-decoration: none; }
        .au-demo { margin-top: 18px; padding: 14px 16px; border: 1px dashed color-mix(in srgb, var(--ac) 55%, var(--border)); border-radius: 14px; background: color-mix(in srgb, var(--ac) 7%, transparent); }
        .au-demo-h { display: flex; align-items: baseline; justify-content: space-between; gap: 8px; margin-bottom: 8px; font-size: 14px; font-weight: 700; color: var(--text); }
        .au-demo-h span { font-size: 12px; font-weight: 500; color: var(--muted); }
        .au-demo dl { display: grid; grid-template-columns: auto 1fr; gap: 6px 12px; margin: 0 0 12px; font-size: 13px; }
        .au-demo dt { color: var(--muted); }
        .au-demo dd { margin: 0; }
        .au-demo code { padding: 2px 7px; border-radius: 6px; background: var(--surface-2); color: var(--text); font: 600 12.5px ui-monospace, Consolas, monospace; user-select: all; }
        .au .au-demo button { width: 100%; height: 40px; margin: 0; border: 1px solid var(--ac); background: transparent; color: var(--ac); }
        .au .au-demo button:hover { background: var(--ac); color: #fff; }
        .au-own { margin: 16px 0 0; text-align: center; font-size: 12px; color: var(--muted); line-height: 1.5; }
    </style>
</head>
<body class="glow-bg">
<main class="au">
    <div class="au-card">
        <div class="au-top">
            <span class="au-brand">
                <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M17.5 19H9a7 7 0 1 1 6.71-9h1.79a4.5 4.5 0 1 1 0 9Z"/></svg>
                <?= brand_name() ?> <small><?= e(APP_MODULE['tag']) ?></small>
            </span>
            <?php require __DIR__ . '/includes/top-actions.php'; ?>
        </div>
        <h1><?= $mode === 'register' ? ($hasUsers ? 'Create an account' : 'Create the first account') : 'Welcome' ?></h1>
        <p class="au-sub"><?= e(APP_MODULE['pitch']) ?></p>
        <form method="post" novalidate>
            <input type="hidden" name="_csrf" value="<?= e(csrf_token()) ?>">
            <input type="hidden" name="m" value="<?= $mode ?>">
            <?php if ($mode === 'register'): ?>
            <label>Name <input name="name" value="<?= e($old['name']) ?>" autocomplete="name" required></label>
            <?php endif; ?>
            <label>Email <input type="email" name="email" value="<?= e($old['email']) ?>" autocomplete="email" required></label>
            <label>Password <input type="password" name="password" autocomplete="<?= $mode === 'register' ? 'new-password' : 'current-password' ?>" required></label>
            <?php if ($error): ?><p class="au-err"><?= e($error) ?></p><?php endif; ?>
            <button type="submit"><?= $mode === 'register' ? 'Create an account' : 'Sign in' ?></button>
        </form>
        <?php if ($hasUsers && $canRegister): ?>
        <p class="au-switch"><?= $mode === 'register' ? 'Have an account? <a href="?m=login">Sign in</a>' : 'No account yet? <a href="?m=register">Create one</a>' ?></p>
        <?php endif; ?>
        <?php if ($demo): ?>
        <!-- Demo account: shown while config 'demo' is on (see includes/demo.php) -->
        <form method="post" class="au-demo" aria-label="Demo account">
            <div class="au-demo-h">Demo account <span>to try it out</span></div>
            <dl>
                <dt>Email</dt><dd><code><?= e(DEMO_ACCOUNT['email']) ?></code></dd>
                <dt>Password</dt><dd><code><?= e(DEMO_ACCOUNT['password']) ?></code></dd>
                <?php if (isset(DEMO_ACCOUNT['note_password'])): ?>
                <dt>Note password</dt><dd><code><?= e(DEMO_ACCOUNT['note_password']) ?></code> <small>(unlocks the notes)</small></dd>
                <?php endif; ?>
            </dl>
            <input type="hidden" name="_csrf" value="<?= e(csrf_token()) ?>">
            <input type="hidden" name="m" value="login">
            <input type="hidden" name="email" value="<?= e(DEMO_ACCOUNT['email']) ?>">
            <input type="hidden" name="password" value="<?= e(DEMO_ACCOUNT['password']) ?>">
            <button type="submit">Sign in with the demo account</button>
        </form>
        <?php endif; ?>
        <p class="au-own">This app has its own accounts, not connected to bulud.site accounts.</p>
    </div>
</main>
</body>
</html>
