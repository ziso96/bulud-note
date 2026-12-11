<?php
// Settings that make this copy of the core "Note"
const APP_MODULE = [
    'name'      => './bulud Note',
    'slug'      => 'note',
    'tag'       => 'Note',
    'color'     => '#f0a020',
    'session'   => 'bulud_note_sid',
    'pitch'     => 'End-to-end encrypted notes: titles, text, notebooks and tags are encrypted in the browser, so the server cannot read anything.',
    'usage_sql' => 'SELECT COALESCE(SUM(bytes), 0) FROM notes WHERE user_id = ?',
];
