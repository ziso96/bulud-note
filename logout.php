<?php
require_once __DIR__ . '/includes/app.php';
// Only a POST with a valid token signs out (a link or image elsewhere cannot log the user out)
if ($_SERVER['REQUEST_METHOD'] === 'POST' && csrf_valid($_POST['_csrf'] ?? null)) logout_user();
header('Location: ' . url('login.php'));
