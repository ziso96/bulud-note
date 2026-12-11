-- SQLite schema. Applied automatically on the first request (includes/app.php → db()).
-- Notes are end-to-end encrypted: the server stores only base64 ciphertext ("cipher" columns) and key envelopes.

CREATE TABLE IF NOT EXISTS users (
    id            INTEGER PRIMARY KEY AUTOINCREMENT,
    name          TEXT    NOT NULL,
    email         TEXT    NOT NULL UNIQUE,
    password_hash TEXT    NOT NULL,
    created_at    TEXT    NOT NULL
);

-- Data key (AES-256-GCM) wrapped twice: with a key derived from the note password and with the recovery code
CREATE TABLE IF NOT EXISTS note_keys (
    user_id          INTEGER PRIMARY KEY REFERENCES users (id) ON DELETE CASCADE,
    salt             TEXT    NOT NULL,
    iterations       INTEGER NOT NULL,
    wrapped_pass     TEXT    NOT NULL,
    recovery_salt    TEXT    NOT NULL,
    wrapped_recovery TEXT    NOT NULL,
    created_at       TEXT    NOT NULL,
    updated_at       TEXT    NOT NULL
);

CREATE TABLE IF NOT EXISTS note_books (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id    INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    cipher     TEXT    NOT NULL,
    sort       INTEGER NOT NULL DEFAULT 0,
    created_at TEXT    NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_nb_user ON note_books (user_id);

CREATE TABLE IF NOT EXISTS note_tags (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id    INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    cipher     TEXT    NOT NULL,
    created_at TEXT    NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_nt_user ON note_tags (user_id);

CREATE TABLE IF NOT EXISTS notes (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id    INTEGER NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    book_id    INTEGER NULL REFERENCES note_books (id) ON DELETE SET NULL,
    color      INTEGER NOT NULL DEFAULT 0,
    pinned     INTEGER NOT NULL DEFAULT 0,
    archived   INTEGER NOT NULL DEFAULT 0,
    pos        REAL    NOT NULL DEFAULT 0,
    trashed_at TEXT    NULL,
    cipher     TEXT    NOT NULL,
    bytes      INTEGER NOT NULL DEFAULT 0,
    created_at TEXT    NOT NULL,
    updated_at TEXT    NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_notes_user ON notes (user_id, updated_at);
CREATE INDEX IF NOT EXISTS ix_notes_book ON notes (book_id);
CREATE INDEX IF NOT EXISTS ix_notes_pos  ON notes (user_id, pos);

CREATE TABLE IF NOT EXISTS note_tag_map (
    note_id INTEGER NOT NULL REFERENCES notes (id) ON DELETE CASCADE,
    tag_id  INTEGER NOT NULL REFERENCES note_tags (id) ON DELETE CASCADE,
    PRIMARY KEY (note_id, tag_id)
);
CREATE INDEX IF NOT EXISTS ix_ntm_tag ON note_tag_map (tag_id);
