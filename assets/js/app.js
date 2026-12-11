// Shared page behaviour: light / dark switch and the account menu
(() => {
    'use strict';
    const root = document.documentElement;
    document.addEventListener('click', e => {
        const t = e.target.closest('[data-theme-toggle]');
        if (t) {
            const next = root.getAttribute('data-theme') === 'dark' ? 'light' : 'dark';
            root.setAttribute('data-theme', next);
            try { localStorage.setItem('bulud-theme', next); } catch (err) { /* private mode */ }
            document.getElementById('themeColor')?.setAttribute('content', next === 'dark' ? '#0b1020' : '#f4f6fb');
            window.dispatchEvent(new Event('themechange'));
            return;
        }
        const btn = e.target.closest('[data-user-menu-btn]');
        document.querySelectorAll('[data-user-menu-pop]').forEach(pop => {
            const mine = btn && pop.parentElement.contains(btn);
            const open = mine ? pop.hidden : false;
            if (!mine && pop.contains(e.target)) return;
            pop.hidden = !open;
            pop.parentElement.querySelector('[data-user-menu-btn]')?.setAttribute('aria-expanded', String(open));
        });
    });
    document.addEventListener('keydown', e => {
        if (e.key === 'Escape') document.querySelectorAll('[data-user-menu-pop]').forEach(p => { p.hidden = true; });
    });
})();
