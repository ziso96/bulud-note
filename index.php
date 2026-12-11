<?php
require_once __DIR__ . '/includes/app.php';
$user = require_login();          // not signed in → sign-in page
$currentModule = 'note';
$usage = usage_json((int) $user['id']);   // used, quota, percent, free, level

$ico = fn(string $d) => '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">' . $d . '</svg>';
?>
<!DOCTYPE html>
<html lang="az">
<head>
    <?php require __DIR__ . '/includes/head.php'; ?>
    <title>Note — <?= e(APP_NAME) ?></title>
    <meta name="csrf-token" content="<?= e(csrf_token()) ?>">
    <meta name="api-base" content="<?= e(url('api/')) ?>">
    <?php if ((int) $user['id'] === demo_user_id()): ?><script>window.NOTE_DEMO_PASSWORD = <?= json_encode(DEMO_ACCOUNT['note_password']) ?>;</script><?php endif; ?>
    <script>window.BULUD_ME = <?= (int) $user['id'] ?>;</script>
    <link rel="stylesheet" href="<?= asset('assets/css/notes.css') ?>">
</head>
<body>
<div class="nt-app" id="app">
    <header class="nt-top anim-down">
        <button type="button" class="nt-icon nt-menu-btn" id="menuBtn" aria-label="Menyu"><?= $ico('<path d="M4 6h16M4 12h16M4 18h16"/>') ?></button>
        <a href="<?= url() ?>" class="mod-brand" title="Notes">
            <svg class="brand-logo logo-draw" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path pathLength="100" d="M17.5 19H9a7 7 0 1 1 6.71-9h1.79a4.5 4.5 0 1 1 0 9Z"/></svg>
            <?= brand_name() ?> <small class="mod-brand-tag">Note</small>
        </a>
        <label class="nt-search">
            <?= $ico('<circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/>') ?>
            <input type="search" id="search" placeholder="Search notes…" autocomplete="off" disabled>
            <button type="button" class="nt-search-x" id="searchClose" aria-label="Close search" title="Close search"><?= $ico('<path d="M6 6l12 12M18 6 6 18"/>') ?></button>
        </label>
        <span class="nt-gap"></span>
        <button type="button" class="nt-icon" id="lockBtn" title="Lock notes: remove the key from this device (nobody can open them without the password)" aria-label="Lock notes" hidden><?= $ico('<circle cx="7.5" cy="15.5" r="4.5"/><path d="m10.7 12.3 9.8-9.8M17 6l3 3M14.5 8.5l2.5 2.5"/>') ?></button>
        <?php require __DIR__ . '/includes/top-actions.php'; ?>
    </header>

    <div class="nt-body">
        <aside class="nt-side" id="side">
            <button type="button" class="nt-new" id="newBtn" disabled><?= $ico('<path d="M12 5v14M5 12h14"/>') ?>New note</button>
            <nav class="nt-nav" id="nav"></nav>
            <!-- Storage: click to open the detailed view -->
            <a href="#yaddas" class="nt-storage" id="storageBox" data-level="<?= e($usage['level']) ?>" title="Detailed storage breakdown">
                <div class="nt-storage-head"><span>Storage</span><span id="storageText"><?= e(format_bytes($usage['used'])) ?> / <?= e(format_bytes($usage['quota'])) ?></span></div>
                <div class="nt-progress"><i id="storageBar" style="width:<?= min(100, $usage['percent']) ?>%"></i></div>
                <div class="nt-storage-foot" id="storageFoot"><?= e($usage['percent']) ?>% used · <?= e(format_bytes($usage['free'])) ?> free</div>
            </a>
            <div class="nt-side-foot">
                <button type="button" class="nt-link" id="settingsBtn" hidden><?= $ico('<rect x="5" y="11" width="14" height="10" rx="2"/><path d="M8 11V7a4 4 0 0 1 8 0v4"/>') ?>Note password and recovery code</button>
                <p class="nt-e2e"><?= $ico('<path d="M12 3 4.5 6v5.5c0 4.6 3.2 8.3 7.5 9.5 4.3-1.2 7.5-4.9 7.5-9.5V6Z"/><path d="m9 12 2 2 4-4"/>') ?>End-to-end encrypted: only you can read your notes.</p>
            </div>
        </aside>
        <main class="nt-main" id="main">
            <div class="nt-head" id="head"><h1>Notes</h1></div>
            <div id="notes" data-no-snap></div>
        </main>
    </div>
</div>

<!-- Lock: first setup / unlock / recovery -->
<div class="nt-lock" id="lock" hidden></div>
<!-- Redaktor -->
<div class="nt-ed-wrap" id="edWrap" hidden></div>
<div class="nt-dlg-wrap" id="dlg" hidden></div>
<div class="nt-pop" id="pop" hidden></div>
<div class="nt-toasts" id="toasts" aria-live="polite"></div>

<script src="<?= asset('assets/js/notes.js') ?>"></script>
</body>
</html>
