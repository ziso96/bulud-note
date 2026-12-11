<?php // Shared <head> contents: meta, theme (set before paint, no white flash), font, favicon, base styles ?>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0, interactive-widget=resizes-content">
<meta name="theme-color" content="#f4f6fb" id="themeColor">
<script>
    (function () {
        var t;
        try { t = localStorage.getItem('bulud-theme'); } catch (e) {}
        if (t !== 'light' && t !== 'dark') t = matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
        document.documentElement.setAttribute('data-theme', t);
        document.getElementById('themeColor').setAttribute('content', t === 'dark' ? '#0b1020' : '#f4f6fb');
    })();
</script>
<link rel="preconnect" href="https://fonts.googleapis.com">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;500;600;700;800&display=swap" rel="stylesheet">
<link rel="icon" type="image/svg+xml" href="<?= asset('assets/favicon.svg') ?>">
<link rel="stylesheet" href="<?= asset('assets/css/base.css') ?>">
<script src="<?= asset('assets/js/app.js') ?>" defer></script>
