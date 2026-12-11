<?php
// Right side of the top bar: light / dark switch and the account menu (name, e-mail, sign out)
$u = current_user();
?>
<button type="button" class="theme-toggle" data-theme-toggle aria-label="Dark / light theme" title="Change theme">
    <svg class="i-moon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M20.5 14.5A8.5 8.5 0 0 1 9.5 3.5a8.5 8.5 0 1 0 11 11Z"/></svg>
    <svg class="i-sun" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4"/></svg>
</button>
<?php if ($u): ?>
<div class="acct">
    <div class="user-menu" data-user-menu>
        <button type="button" class="avatar-btn" aria-haspopup="menu" aria-expanded="false" title="<?= e($u['name']) ?>" data-user-menu-btn><?= e(mb_strtoupper(mb_substr($u['name'], 0, 1))) ?></button>
        <div class="user-pop" role="menu" hidden data-user-menu-pop>
            <div class="user-pop-head">
                <span class="avatar-lg"><?= e(mb_strtoupper(mb_substr($u['name'], 0, 1))) ?></span>
                <div class="user-pop-id"><strong><?= e($u['name']) ?></strong><span><?= e($u['email']) ?></span></div>
            </div>
            <form method="post" action="<?= url('logout.php') ?>">
                <input type="hidden" name="_csrf" value="<?= e(csrf_token()) ?>">
                <button type="submit" class="user-pop-item is-danger" role="menuitem">
                    <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M15 4h3a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2h-3M10 17l-5-5 5-5M5 12h11"/></svg>
                    Sign out
                </button>
            </form>
        </div>
    </div>
</div>
<?php endif; ?>
