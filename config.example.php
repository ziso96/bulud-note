<?php
// Copy to config.php to change any option. config.php is git-ignored; every key is optional.
return [
    'app_name'       => './bulud Note',
    'base_url'       => null,                          // e.g. '/note/'; null = detected automatically
    'db_path'        => __DIR__ . '/storage/app.sqlite', // SQLite file; keep it outside the web root in production
    'quota_mb'       => 100,                           // storage limit per user (encrypted notes count against it)
    'timezone'       => 'UTC',
    'allow_register' => true,                          // false = only the first account can be created
    'demo'           => false,                         // true = create a demo account with a public password (only for trying the app out)
];
