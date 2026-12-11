<?php
// Router for PHP's built-in server, which ignores .htaccess:  php -S localhost:8000 router.php
// Keeps code and data private, the way .htaccess does under Apache.
$path = rawurldecode((string) parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH));
if (preg_match('~^/(includes|storage|tests|bin)(/|$)|^/(config(\.example)?\.php|schema\.sql|router\.php)$|/\.~', $path)) {
    http_response_code(404);
    exit('Not found');
}
return false;   // everything else: served as usual
