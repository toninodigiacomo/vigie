<?php
declare(strict_types=1);

// Connection to the existing MariaDB. Settings come from the container environment.
function vigie_db(): PDO
{
    static $pdo = null;
    if ($pdo instanceof PDO) {
        return $pdo;
    }
    $dsn = sprintf(
        'mysql:host=%s;port=%d;dbname=%s;charset=utf8mb4',
        getenv('DB_HOST') ?: '8190-mariadb',
        (int) (getenv('DB_PORT') ?: 3306),
        getenv('DB_NAME') ?: 'VIGIE'
    );
    $pdo = new PDO($dsn, getenv('DB_USER') ?: 'vigie', (string) getenv('DB_PASSWORD'), [
        PDO::ATTR_ERRMODE            => PDO::ERRMODE_EXCEPTION,
        PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        PDO::ATTR_EMULATE_PREPARES   => false,
        PDO::ATTR_STRINGIFY_FETCHES  => false,
    ]);
    return $pdo;
}

/**
 * Applies schema.sql when the database is older than this code (idempotent).
 * Called on every request: forgetting "vigie-admin db:init" after an upgrade
 * must not break the application.
 */
function vigie_schema_ensure(bool $force = false): bool
{
    $db = vigie_db();
    if (!$force) {
        try {
            $v = $db->query("SELECT v FROM app_state WHERE k = 'schema_version'")->fetchColumn();
            if ((int) $v >= VIGIE_SCHEMA_VERSION) return false;
        } catch (PDOException $e) {
            // app_state missing: brand new or very old database, apply the schema
        }
    }
    // One statement at a time: run as a single batch, a failing statement in the
    // middle raises no error, and the following ones are silently skipped.
    foreach (vigie_schema_statements((string) file_get_contents(__DIR__ . '/../schema.sql')) as $sql) {
        try {
            $db->exec($sql);
        } catch (PDOException $e) {
            $head = preg_replace('/\s+/', ' ', mb_substr($sql, 0, 120));
            error_log("vigie: schema update failed on: {$head}… — " . $e->getMessage());
            throw new PDOException("schema update failed on \"{$head}…\": " . $e->getMessage(), 0, $e);
        }
    }
    $db->prepare("INSERT INTO app_state (k, v) VALUES ('schema_version', ?) ON DUPLICATE KEY UPDATE v = VALUES(v)")
       ->execute([(string) VIGIE_SCHEMA_VERSION]);
    error_log('vigie: database schema updated to version ' . VIGIE_SCHEMA_VERSION);
    return true;
}

/** Splits schema.sql into statements: comment lines removed, ";" at the end of a line. */
function vigie_schema_statements(string $sql): array
{
    $lines = array_filter(preg_split('/\R/', $sql), fn($l) => !preg_match('/^\s*--/', $l));
    $out = [];
    foreach (preg_split('/;\s*$/m', implode("\n", $lines)) as $st) {
        $st = trim(preg_replace('/\s--\s[^\n]*/', '', $st));
        if ($st !== '') $out[] = $st;
    }
    return $out;
}

function vigie_audit(string $actor, string $action, string $detail = ''): void
{
    vigie_db()->prepare('INSERT INTO audit (at, actor, action, detail) VALUES (?, ?, ?, ?)')
        ->execute([time(), $actor, $action, $detail]);
}
