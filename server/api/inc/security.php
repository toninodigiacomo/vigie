<?php
declare(strict_types=1);

// Network inventory sent by the net-scan task, and the Security page built from it.
// Vigie compares each scan with what the administrator approved: devices, the
// ports they expose, and the devices marked as important that must stay present.

const VIGIE_MAC_RE  = '~^([0-9a-f]{2}:){5}[0-9a-f]{2}$~';
const VIGIE_IP_RE   = '~^(25[0-5]|2[0-4]\d|1?\d?\d)(\.(25[0-5]|2[0-4]\d|1?\d?\d)){3}$~';
const VIGIE_PORT_RE = '~^(\d{1,5})/(tcp|udp)( [A-Za-z0-9._+-]{1,40})?$~';

/** "22/tcp ssh" → "22/tcp": the comparison ignores the service name nmap guessed. */
function net_port_key(string $p): string
{
    return explode(' ', $p, 2)[0];
}

/** Ports added and removed between a reference and the latest scan. */
function net_port_diff(?array $reference, ?array $current): array
{
    if ($reference === null || $current === null) return ['added' => [], 'removed' => []];
    $ref = []; foreach ($reference as $p) $ref[net_port_key($p)] = $p;
    $cur = []; foreach ($current as $p) $cur[net_port_key($p)] = $p;
    return ['added' => array_values(array_diff_key($cur, $ref)), 'removed' => array_values(array_diff_key($ref, $cur))];
}

function net_sort_ports(array $ports): array
{
    $proto = fn($p) => explode(' ', explode('/', $p)[1] ?? '')[0];
    usort($ports, fn($a, $b) => [$proto($a), (int) $a] <=> [$proto($b), (int) $b]);
    return $ports;
}

function net_event(?int $deviceId, string $kind, string $detail = ''): void
{
    vigie_db()->prepare('INSERT INTO net_events (at, device_id, kind, detail) VALUES (?, ?, ?, ?)')
        ->execute([time(), $deviceId, $kind, mb_substr($detail, 0, 500)]);
}

/** Counts shown on the Security page, the dashboard and sent back to the agent. */
function net_counts(): array
{
    $db = vigie_db();
    $c = ['new' => 0, 'ports' => 0, 'absent' => 0, 'rejected' => 0];
    foreach ($db->query('SELECT approved, rejected, important, present, last_seen, ports, ports_baseline FROM net_devices') as $d) {
        if ($d['rejected']) { if ($d['present'] && (int) $d['last_seen'] > 0) $c['rejected']++; continue; }
        if (!$d['approved']) { $c['new']++; continue; }
        if ($d['important'] && !$d['present'] && (int) $d['last_seen'] > 0) $c['absent']++;
        $diff = net_port_diff(json_decode((string) $d['ports_baseline'], true), json_decode((string) $d['ports'], true));
        if ($diff['added'] || $diff['removed']) $c['ports']++;
    }
    return $c;
}

/** Stores one scan. $data = {networks, ports_scanned, devices: [{ip, mac, vendor, hostname, static, ports?}]} */
function net_ingest(array $srv, array $svc, array $data): array
{
    $db = vigie_db();
    $now = time();
    $portsScanned = !empty($data['ports_scanned']);
    $devices = is_array($data['devices'] ?? null) ? array_slice($data['devices'], 0, 4096) : [];
    $seen = [];

    $find = $db->prepare('SELECT * FROM net_devices WHERE dkey = ?');
    $insert = $db->prepare(<<<'SQL'
        INSERT INTO net_devices (dkey, mac, ip, hostname, vendor, static_lease, first_seen, last_seen, ports, ports_at, service_id)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        SQL);
    $update = $db->prepare(<<<'SQL'
        UPDATE net_devices SET ip = ?, hostname = COALESCE(?, hostname), vendor = COALESCE(?, vendor), static_lease = ?,
               last_seen = ?, present = 1, service_id = ? WHERE id = ?
        SQL);
    $setPorts = $db->prepare('UPDATE net_devices SET ports = ?, ports_at = ?, ports_baseline = ? WHERE id = ?');
    $setProbes = $db->prepare('UPDATE net_devices SET versions = ?, exposures = ? WHERE id = ?');
    $probed = $portsScanned && !empty($data['probed']);

    $db->beginTransaction();
    foreach ($devices as $d) {
        if (!is_array($d)) continue;
        $ip = (string) ($d['ip'] ?? '');
        $mac = strtolower((string) ($d['mac'] ?? ''));
        if (!preg_match(VIGIE_IP_RE, $ip)) continue;
        if ($mac !== '' && !preg_match(VIGIE_MAC_RE, $mac)) $mac = '';
        $key = $mac !== '' ? $mac : "ip:$ip";
        if (isset($seen[$key])) continue;
        $host = mb_substr(trim((string) ($d['hostname'] ?? '')), 0, 100) ?: null;
        $vendor = mb_substr(trim((string) ($d['vendor'] ?? '')), 0, 100) ?: null;
        $static = !empty($d['static']) ? 1 : 0;
        $ports = null;
        if ($portsScanned && is_array($d['ports'] ?? null)) {
            $ports = net_sort_ports(array_values(array_unique(array_filter(array_map('strval', $d['ports']),
                fn($p) => (bool) preg_match(VIGIE_PORT_RE, $p)))));
        }

        $find->execute([$key]);
        $row = $find->fetch();
        if (!$row) {
            $insert->execute([$key, $mac ?: null, $ip, $host, $vendor, $static, $now, $now,
                $ports === null ? null : json_encode($ports, JSON_UNESCAPED_SLASHES), $ports === null ? null : $now, $svc['id']]);
            $id = (int) $db->lastInsertId();
            net_event($id, 'new', trim("$ip " . ($host ?? $vendor ?? '')));
        } else {
            $id = (int) $row['id'];
            $update->execute([$ip, $host, $vendor, $static, $now, $svc['id'], $id]);
            if (!$row['present'] && $row['rejected']) net_event($id, 'rejected', trim("$ip " . ($host ?? $vendor ?? '')));
            elseif (!$row['present'] && $row['important']) net_event($id, 'back', $ip);
            if ($ports !== null) {
                $before = $row['ports'] !== null ? json_decode($row['ports'], true) : null;
                $diff = net_port_diff($before, $ports);
                if ($diff['added'] || $diff['removed']) {
                    net_event($id, 'ports', implode(' ', array_merge(
                        array_map(fn($p) => '+' . net_port_key($p), $diff['added']),
                        array_map(fn($p) => '-' . net_port_key($p), $diff['removed']))));
                }
                // An approved device gets its reference at its first port scan
                $baseline = $row['ports_baseline'] ?? ($row['approved'] ? json_encode($ports, JSON_UNESCAPED_SLASHES) : null);
                $setPorts->execute([json_encode($ports, JSON_UNESCAPED_SLASHES), $now, $baseline, $id]);
            }
        }
        if ($probed && $ports !== null) {
            // Software behind each open port, and services answering without credentials
            $versions = [];
            foreach (is_array($d['versions'] ?? null) ? $d['versions'] : [] as $p => $v) {
                if (preg_match('~^\d{1,5}/(tcp|udp)$~', (string) $p) && is_scalar($v)) $versions[$p] = mb_substr(trim((string) $v), 0, 120);
            }
            $exposures = array_values(array_unique(array_filter(array_map('strval', is_array($d['exposures'] ?? null) ? $d['exposures'] : []),
                fn($e) => (bool) preg_match('~^\d{1,5}/tcp [a-z-]{1,30}$~', $e))));
            $setProbes->execute([json_encode($versions, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE | JSON_FORCE_OBJECT),
                json_encode($exposures, JSON_UNESCAPED_SLASHES), $id]);
        }
        $seen[$key] = true;
    }

    // Devices this scan used to see, and did not see now
    $st = $db->prepare('SELECT id, dkey, important, ip FROM net_devices WHERE service_id = ? AND present = 1');
    $st->execute([$svc['id']]);
    $gone = $db->prepare('UPDATE net_devices SET present = 0 WHERE id = ?');
    foreach ($st->fetchAll() as $d) {
        if (isset($seen[$d['dkey']])) continue;
        $gone->execute([$d['id']]);
        if ($d['important']) net_event((int) $d['id'], 'absent', (string) $d['ip']);
    }

    $db->prepare('INSERT INTO net_scans (service_id, at, networks, hosts, ports_scanned) VALUES (?, ?, ?, ?, ?)')
       ->execute([$svc['id'], $now, mb_substr((string) ($data['networks'] ?? ''), 0, 200), count($seen), $portsScanned ? 1 : 0]);
    $db->commit();

    if (random_int(1, 20) === 1) {
        $db->prepare('DELETE FROM net_events WHERE at < ?')->execute([$now - 365 * 86400]);
        $db->prepare('DELETE FROM net_scans WHERE at < ?')->execute([$now - 90 * 86400]);
    }
    return net_counts() + ['devices' => count($seen)];
}

// POST /api/agent/data  {token, service_id, run_id, kind, data}
function agent_data(): never
{
    $d = vigie_body();
    $srv = agent_auth($d);
    $svc = agent_service($srv, $d['service_id'] ?? 0);
    $kind = $d['kind'] ?? '';
    if (!in_array($kind, ['network', 'docker'], true) || !is_array($d['data'] ?? null)) vigie_error('data_kind_invalid');
    vigie_db()->prepare('UPDATE servers SET last_seen = ? WHERE id = ?')->execute([time(), $srv['id']]);
    if ($kind === 'docker') {
        $r = docker_ingest($srv, $svc, $d['data']);
        vigie_text(["containers {$r['containers']}", "published {$r['published']}", "risks {$r['risks']}"]);
    }
    $r = net_ingest($srv, $svc, $d['data']);
    vigie_text(["new {$r['new']}", "ports {$r['ports']}", "absent {$r['absent']}", "rejected {$r['rejected']}", "devices {$r['devices']}"]);
}

// ── Security page ───────────────────────────────────────────────────────────

// ── Families and their address ranges ──────────────────────────────────────

/**
 * Parses "192.168.1.2-9, 192.168.1.20-192.168.1.29, 192.168.1.64/28, 192.168.1.6"
 * into [[start, end, text], …] (addresses as integers). Throws on an invalid item.
 */
function net_parse_ranges(string $text): array
{
    $out = [];
    foreach (preg_split('/[\s,;]+/', trim($text), -1, PREG_SPLIT_NO_EMPTY) as $item) {
        $ok = false;
        if (preg_match('~^(\d+\.\d+\.\d+\.\d+)/(\d{1,2})$~', $item, $m) && preg_match(VIGIE_IP_RE, $m[1]) && $m[2] <= 32) {
            $mask = $m[2] == 0 ? 0 : (0xFFFFFFFF << (32 - (int) $m[2])) & 0xFFFFFFFF;
            $start = ip2long($m[1]) & $mask; $end = $start | (~$mask & 0xFFFFFFFF); $ok = true;
        } elseif (preg_match('~^(\d+\.\d+\.\d+\.\d+)(?:-(\d+(?:\.\d+\.\d+\.\d+)?))?$~', $item, $m) && preg_match(VIGIE_IP_RE, $m[1])) {
            $start = ip2long($m[1]);
            if (!isset($m[2])) { $end = $start; $ok = true; }
            elseif (preg_match(VIGIE_IP_RE, $m[2])) { $end = ip2long($m[2]); $ok = $end >= $start; }
            elseif ((int) $m[2] <= 255) { $end = ($start & 0xFFFFFF00) | (int) $m[2]; $ok = $end >= $start; }
        }
        if (!$ok) throw new VigieError('ranges_invalid', ['range' => $item]);
        $out[] = [$start, $end, $item];
    }
    return $out;
}

function net_families(): array
{
    $out = [];
    foreach (vigie_db()->query('SELECT * FROM net_families ORDER BY position, id') as $f) {
        $out[] = ['id' => (int) $f['id'], 'name' => $f['name'], 'ranges' => (string) $f['ranges'], 'color' => $f['color'],
                  'parsed' => net_parse_ranges((string) $f['ranges'])];
    }
    return $out;
}

/** Family whose ranges contain $ip, or null. */
function net_family_for_ip(array $families, ?string $ip): ?array
{
    if (!$ip) return null;
    $n = ip2long($ip);
    foreach ($families as $f) foreach ($f['parsed'] as [$a, $b]) if ($n >= $a && $n <= $b) return $f;
    return null;
}

function security_family_save(?int $id, array $in, string $actor): int
{
    $db = vigie_db();
    $name = mb_substr(trim((string) ($in['name'] ?? '')), 0, 61);
    if ($name === '' || mb_strlen($name) > 60) throw new VigieError('family_name_required');
    $ranges = trim(preg_replace('/[\s,;]+/', ', ', trim((string) ($in['ranges'] ?? ''))), ', ');
    $parsed = net_parse_ranges($ranges);
    $color = trim((string) ($in['color'] ?? ''));
    if ($color !== '' && !preg_match('/^#[0-9a-fA-F]{6}$/', $color)) throw new VigieError('color_invalid');
    // Ranges must not overlap another family's: an address belongs to one family only
    foreach (net_families() as $f) {
        if ($f['id'] === $id) continue;
        if (mb_strtolower($f['name']) === mb_strtolower($name)) throw new VigieError('family_exists', ['name' => $name], 409);
        foreach ($parsed as [$a, $b, $txt]) foreach ($f['parsed'] as [$c, $d]) {
            if ($a <= $d && $c <= $b) throw new VigieError('ranges_overlap', ['range' => $txt, 'name' => $f['name']]);
        }
    }
    if ($id === null) {
        $db->prepare('INSERT INTO net_families (name, ranges, color, position) SELECT ?, ?, ?, COALESCE(MAX(position), 0) + 1 FROM net_families')
           ->execute([$name, $ranges ?: null, $color ?: null]);
        $id = (int) $db->lastInsertId();
        vigie_audit($actor, 'family.add', "$name $ranges");
    } else {
        $st = $db->prepare('SELECT name FROM net_families WHERE id = ?'); $st->execute([$id]);
        $old = $st->fetchColumn();
        if ($old === false) throw new VigieError('family_not_found', [], 404);
        $db->prepare('UPDATE net_families SET name = ?, ranges = ?, color = ? WHERE id = ?')->execute([$name, $ranges ?: null, $color ?: null, $id]);
        // Devices placed in this family by hand follow the new name
        if ($old !== $name) $db->prepare('UPDATE net_devices SET category = ? WHERE category = ?')->execute([$name, $old]);
        vigie_audit($actor, 'family.set', "$name $ranges");
    }
    return $id;
}

function security_family_delete(int $id, string $actor): void
{
    $st = vigie_db()->prepare('SELECT name FROM net_families WHERE id = ?'); $st->execute([$id]);
    $name = $st->fetchColumn();
    if ($name === false) throw new VigieError('family_not_found', [], 404);
    vigie_db()->prepare('DELETE FROM net_families WHERE id = ?')->execute([$id]);
    // Devices placed in it by hand fall back to the family of their address ranges
    vigie_db()->prepare('UPDATE net_devices SET category = NULL WHERE category = ?')->execute([$name]);
    vigie_audit($actor, 'family.delete', (string) $name);
}

function security_family_order(array $ids, string $actor): void
{
    $ids = array_values(array_map('intval', $ids));
    $rest = array_diff(array_map('intval', vigie_db()->query('SELECT id FROM net_families ORDER BY position, id')->fetchAll(PDO::FETCH_COLUMN)), $ids);
    $up = vigie_db()->prepare('UPDATE net_families SET position = ? WHERE id = ?');
    foreach (array_merge($ids, array_values($rest)) as $i => $id) $up->execute([$i + 1, $id]);
    vigie_audit($actor, 'family.order', implode(', ', $ids));
}

/**
 * Every family used on a device gets a family of its own (without ranges), so that
 * it can be reordered, renamed and coloured like the others.
 */
function net_families_sync(): void
{
    vigie_db()->exec(<<<'SQL'
        INSERT IGNORE INTO net_families (name, position)
        SELECT d.category, 1000000 FROM net_devices d
        WHERE d.category IS NOT NULL AND d.category <> ''
          AND NOT EXISTS (SELECT 1 FROM net_families f WHERE f.name = d.category)
        GROUP BY d.category
        SQL);
}

function security_report(): array
{
    net_families_sync();
    $db = vigie_db();
    $now = time();

    // Latest scan of each net-scan service, with its freshness
    $scans = [];
    foreach ($db->query(<<<'SQL'
        SELECT n.*, s.name AS service_name, s.schedule, s.enabled, s.max_age, v.name AS server_name
        FROM net_scans n JOIN services s ON s.id = n.service_id JOIN servers v ON v.id = s.server_id
        WHERE n.id IN (SELECT MAX(id) FROM net_scans GROUP BY service_id) ORDER BY n.at DESC
        SQL) as $r) {
        $limit = vigie_max_age($r['max_age'] !== null ? (int) $r['max_age'] : null, $r['schedule'], (bool) $r['enabled'], 1560) * 60;
        $scans[] = [
            'service_id' => (int) $r['service_id'], 'service' => $r['service_name'], 'server' => $r['server_name'],
            'at' => (int) $r['at'], 'hosts' => (int) $r['hosts'], 'networks' => $r['networks'],
            'ports_scanned' => (bool) $r['ports_scanned'], 'stale' => $now - (int) $r['at'] > $limit,
        ];
    }

    $families = net_families();
    $devices = [];
    foreach ($db->query('SELECT * FROM net_devices ORDER BY INET_ATON(ip), id') as $r) {
        // Family: chosen by hand, otherwise the one whose ranges contain the address
        $byIp = net_family_for_ip($families, $r['ip']);
        $family = $r['category'] ?: ($byIp['name'] ?? null);
        $outOfRange = null;
        if ($r['category'] && $r['ip']) {
            foreach ($families as $f) {
                if (mb_strtolower($f['name']) !== mb_strtolower($r['category']) || !$f['parsed']) continue;
                if (($byIp['id'] ?? null) !== $f['id']) $outOfRange = $f['ranges'];
            }
        }
        $ports = $r['ports'] !== null ? json_decode($r['ports'], true) : null;
        $baseline = $r['ports_baseline'] !== null ? json_decode($r['ports_baseline'], true) : null;
        $diff = net_port_diff($baseline, $ports);
        $seen = (int) $r['last_seen'] > 0;
        $state = $r['rejected'] ? ($r['present'] && $seen ? 'rejected' : 'blocked')
            : (!$r['approved'] ? 'new'
            : (($r['important'] && !$r['present'] && $seen) ? 'absent'
            : (($diff['added'] || $diff['removed']) ? 'ports'
            : ($seen ? 'ok' : 'waiting'))));
        $devices[] = [
            'id' => (int) $r['id'], 'mac' => $r['mac'], 'ip' => $r['ip'], 'hostname' => $r['hostname'],
            'vendor' => $r['vendor'], 'static' => (bool) $r['static_lease'], 'label' => $r['label'], 'notes' => $r['notes'],
            'category' => $r['category'], 'family' => $family, 'family_auto' => !$r['category'] && $family !== null,
            'out_of_range' => $outOfRange, 'rejected' => (bool) $r['rejected'], 'seen' => $seen,
            'approved' => (bool) $r['approved'], 'important' => (bool) $r['important'], 'present' => (bool) $r['present'],
            'first_seen' => (int) $r['first_seen'], 'last_seen' => (int) $r['last_seen'],
            'ports' => $ports, 'ports_at' => $r['ports_at'] !== null ? (int) $r['ports_at'] : null, 'baseline' => $baseline,
            'added' => $diff['added'], 'removed' => $diff['removed'], 'state' => $state,
            'versions' => $r['versions'] !== null ? (json_decode($r['versions'], true) ?: null) : null,
            'exposures' => $r['exposures'] !== null ? json_decode($r['exposures'], true) : null,
        ];
    }

    $events = $db->query(<<<'SQL'
        SELECT e.id, e.at, e.kind, e.detail, e.device_id, d.label, d.hostname, d.ip, d.mac
        FROM net_events e LEFT JOIN net_devices d ON d.id = e.device_id ORDER BY e.id DESC LIMIT 100
        SQL)->fetchAll();
    foreach ($events as &$e) { $e['at'] = (int) $e['at']; $e['id'] = (int) $e['id']; }

    $counts = net_counts();
    $counts['stale'] = count(array_filter($scans, fn($s) => $s['stale']));
    $families = array_map(fn($f) => ['id' => $f['id'], 'name' => $f['name'], 'ranges' => $f['ranges'], 'color' => $f['color'],
        'devices' => count(array_filter($devices, fn($d) => $d['family'] !== null && mb_strtolower($d['family']) === mb_strtolower($f['name'])))], $families);
    return ['now' => $now, 'scans' => $scans, 'counts' => $counts, 'families' => $families, 'devices' => $devices, 'events' => $events,
            'risk' => risk_report()];
}

function security_device(int $id): array
{
    $st = vigie_db()->prepare('SELECT * FROM net_devices WHERE id = ?');
    $st->execute([$id]);
    return $st->fetch() ?: throw new VigieError('device_not_found', [], 404);
}

function security_device_name(array $d): string
{
    return trim(($d['label'] ?: $d['hostname'] ?: $d['vendor'] ?: '') . ' ' . ($d['mac'] ?: $d['ip']));
}

/** Approves, names or flags a device. Approving it also approves the ports seen last. */
function security_device_update(int $id, array $in, string $actor): void
{
    $d = security_device($id);
    $label = array_key_exists('label', $in) ? (mb_substr(trim((string) $in['label']), 0, 100) ?: null) : $d['label'];
    $notes = array_key_exists('notes', $in) ? (mb_substr(trim((string) $in['notes']), 0, 500) ?: null) : $d['notes'];
    $category = array_key_exists('category', $in) ? (mb_substr(trim((string) $in['category']), 0, 60) ?: null) : $d['category'];
    $approved = array_key_exists('approved', $in) ? (int) (bool) $in['approved'] : (int) $d['approved'];
    $rejected = array_key_exists('rejected', $in) ? (int) (bool) $in['rejected'] : (int) $d['rejected'];
    if ($approved && array_key_exists('approved', $in)) $rejected = 0;
    if ($rejected) $approved = 0;
    $important = array_key_exists('important', $in) ? (int) (bool) $in['important'] : (int) $d['important'];
    $baseline = $d['ports_baseline'];
    if ($approved && !$d['approved'] && $d['ports'] !== null) $baseline = $d['ports'];
    vigie_db()->prepare('UPDATE net_devices SET label = ?, category = ?, notes = ?, approved = ?, rejected = ?, important = ?, ports_baseline = ? WHERE id = ?')
        ->execute([$label, $category, $notes, $approved, $rejected, $important, $baseline, $id]);
    if ($rejected && !$d['rejected']) {
        vigie_audit($actor, 'device.reject', security_device_name(['label' => $label] + $d));
    } elseif ($approved !== (int) $d['approved']) {
        vigie_audit($actor, $approved ? 'device.approve' : 'device.unapprove', security_device_name(['label' => $label] + $d));
    } else {
        vigie_audit($actor, 'device.set', security_device_name(['label' => $label] + $d));
    }
}

function security_accept_ports(int $id, string $actor): void
{
    $d = security_device($id);
    vigie_db()->prepare('UPDATE net_devices SET ports_baseline = ports WHERE id = ? AND ports IS NOT NULL')->execute([$id]);
    vigie_audit($actor, 'device.ports_accepted', security_device_name($d) . ' ' . implode(', ', json_decode((string) $d['ports'], true) ?: []));
}

function security_forget(int $id, string $actor): void
{
    $d = security_device($id);
    vigie_db()->prepare('DELETE FROM net_devices WHERE id = ?')->execute([$id]);
    vigie_db()->prepare('UPDATE net_events SET device_id = NULL WHERE device_id = ?')->execute([$id]);
    vigie_audit($actor, 'device.forget', security_device_name($d));
}

/** "74-56-3C-54-77-4E", "74563c54774e", "7456.3c54.774e" → "74:56:3c:54:77:4e", or null. */
function net_norm_mac(string $mac): ?string
{
    $hex = strtolower(preg_replace('/[^0-9A-Fa-f]/', '', $mac));
    return strlen($hex) === 12 && strlen(preg_replace('/[\s:.\-0-9A-Fa-f]/', '', $mac)) === 0 ? implode(':', str_split($hex, 2)) : null;
}

/**
 * Adds a MAC address to the allowed list, before or after the device is first seen.
 * An existing device (new or refused) with this address becomes allowed.
 * Returns 'added' or 'updated'.
 */
function security_allow(string $mac, ?string $label, ?string $category, bool $important, string $actor, bool $audit = true): string
{
    $mac = net_norm_mac($mac) ?? throw new VigieError('mac_invalid');
    $label = mb_substr(trim((string) $label), 0, 100) ?: null;
    $category = mb_substr(trim((string) $category), 0, 60) ?: null;
    $db = vigie_db();
    $st = $db->prepare('SELECT * FROM net_devices WHERE dkey = ?');
    $st->execute([$mac]);
    if ($row = $st->fetch()) {
        $db->prepare(<<<'SQL'
            UPDATE net_devices SET approved = 1, rejected = 0, label = COALESCE(?, label), category = COALESCE(?, category),
                   important = GREATEST(important, ?), ports_baseline = COALESCE(ports_baseline, ports) WHERE id = ?
            SQL)->execute([$label, $category, (int) $important, $row['id']]);
        $result = 'updated';
    } else {
        $db->prepare(<<<'SQL'
            INSERT INTO net_devices (dkey, mac, label, category, approved, important, present, first_seen, last_seen)
            VALUES (?, ?, ?, ?, 1, ?, 0, 0, 0)
            SQL)->execute([$mac, $mac, $label, $category, (int) $important]);
        $result = 'added';
    }
    if ($audit) vigie_audit($actor, 'device.allow', trim("$mac " . ($label ?? '')));
    return $result;
}

/**
 * Imports a list of allowed devices, one per line: MAC [; name [; family [; important]]].
 * Separators: semicolon, tab or comma. Lines starting with # are ignored.
 */
function security_import(string $text, string $actor): array
{
    $r = ['added' => 0, 'updated' => 0, 'errors' => []];
    foreach (preg_split('/\R/', mb_substr($text, 0, 200000)) as $i => $line) {
        $line = trim($line);
        if ($line === '' || $line[0] === '#') continue;
        $f = array_map('trim', preg_split('/[;\t,]/', $line));
        if (net_norm_mac($f[0]) === null) {
            if ($i === 0 && !preg_match('/\d/', $f[0])) continue;       // header line ("mac;name;…")
            $r['errors'][] = $i + 1;
            continue;
        }
        $imp = in_array(strtolower($f[3] ?? ''), ['1', 'yes', 'oui', 'x', 'true', 'important'], true);
        $r[security_allow($f[0], $f[1] ?? null, $f[2] ?? null, $imp, $actor, false)]++;
    }
    vigie_audit($actor, 'device.import', "{$r['added']} added, {$r['updated']} updated, " . count($r['errors']) . ' rejected line(s)');
    return $r;
}

/** First scan of an existing network: approve everything currently listed in one go. */
function security_approve_all(string $actor): int
{
    $db = vigie_db();
    $n = $db->exec('UPDATE net_devices SET approved = 1, ports_baseline = COALESCE(ports_baseline, ports) WHERE approved = 0 AND rejected = 0');
    vigie_audit($actor, 'device.approve_all', "$n device(s)");
    return (int) $n;
}

// GET /api/admin/security · POST /api/admin/devices/{id}[/accept-ports|/forget] · POST /api/admin/devices/approve-all
function security_http(string $method, string $path): never
{
    $actor = 'admin';
    if ($method === 'GET' && $path === '/api/admin/security') vigie_json(security_report());
    if ($method === 'POST' && $path === '/api/admin/families') vigie_json(['id' => security_family_save(null, vigie_body(), $actor)]);
    if ($method === 'POST' && $path === '/api/admin/families/order') {
        $d = vigie_body(); security_family_order(is_array($d['ids'] ?? null) ? $d['ids'] : [], $actor); vigie_json(['ok' => true]);
    }
    if ($method === 'POST' && preg_match('#^/api/admin/families/(\d+)(/delete)?$#', $path, $m)) {
        $d = vigie_body();
        isset($m[2]) ? security_family_delete((int) $m[1], $actor) : security_family_save((int) $m[1], $d, $actor);
        vigie_json(['ok' => true]);
    }
    if ($method === 'POST' && $path === '/api/admin/devices') {
        $d = vigie_body();
        vigie_json(['ok' => true, 'result' => security_allow((string) ($d['mac'] ?? ''), $d['label'] ?? null, $d['category'] ?? null,
            !empty($d['important']), $actor)]);
    }
    if ($method === 'POST' && $path === '/api/admin/devices/import') {
        $d = vigie_body();
        vigie_json(security_import((string) ($d['text'] ?? ''), $actor));
    }
    if ($method === 'POST' && $path === '/api/admin/devices/approve-all') {
        vigie_body();
        vigie_json(['ok' => true, 'approved' => security_approve_all($actor)]);
    }
    if ($method === 'POST' && preg_match('#^/api/admin/devices/(\d+)(?:/([a-z-]+))?$#', $path, $m)) {
        $d = vigie_body();
        $id = (int) $m[1];
        match ($m[2] ?? '') {
            ''             => security_device_update($id, $d, $actor),
            'accept-ports' => security_accept_ports($id, $actor),
            'forget'       => security_forget($id, $actor),
            default        => throw new VigieError('action_unknown', [], 404),
        };
        vigie_json(['ok' => true]);
    }
    vigie_error('unknown_route', [], 404);
}
