<?php
declare(strict_types=1);

// Risk analysis of the Security page.
//
// Inputs: the Docker inventory of each server (docker-inventory task) and the
// network scan (net-scan task, with its service probes). Fixed rules turn them
// into findings, each with a severity, a reason and a fix: the same data always
// gives the same findings. The local language model (optional) only rewrites
// these findings as a short summary; it never decides what is a risk.

const RISK_SEVERITIES = ['high' => 0, 'medium' => 1, 'low' => 2];

/** Rules: severity, then an English description used for the language model and the logs. */
const RISK_RULES = [
    'ctr_db_published'   => ['high',   'Database or internal service of a container published on every network interface',
                                       'Remove the port mapping (containers reach it through the Docker network) or bind it to 127.0.0.1'],
    'ctr_docker_sock'    => ['high',   'Container with access to the Docker socket: it controls Docker, so it is root on the server',
                                       'Remove the mount if possible, or put a socket proxy with read-only rights in front of Docker'],
    'ctr_privileged'     => ['high',   'Privileged container: it has nearly every right of the server',
                                       'Remove "privileged: true" and grant only the devices or capabilities it needs'],
    'ctr_host_network'   => ['medium', 'Container on the host network: every port it opens is reachable, outside Docker\'s control',
                                       'Use a Docker network and publish only the ports needed'],
    'ctr_caps'           => ['medium', 'Container with powerful extra Linux capabilities',
                                       'Remove the capabilities it does not need (cap_add)'],
    'ctr_image_old'      => ['medium', 'Container image not updated for more than a year',
                                       'Pull the current image and recreate the container'],
    'ctr_image_aging'    => ['low',    'Container image not updated for more than six months',
                                       'Pull the current image and recreate the container'],
    'ctr_tag_latest'     => ['low',    'Image without a fixed version ("latest" or no tag): updates are not controlled',
                                       'Pin a version tag in the compose file'],
    'net_rejected'       => ['high',   'Refused device present on the network',
                                       'Find the device and disconnect it; block its MAC address on the router'],
    'net_redis_noauth'   => ['high',   'Redis answering without a password',
                                       'Set a password (requirepass) and stop publishing the port'],
    'net_memcached_open' => ['high',   'Memcached readable by anyone on the network',
                                       'Stop publishing the port, or bind Memcached to 127.0.0.1'],
    'net_docker_api'     => ['high',   'Docker API open without authentication: anyone on the network controls the server',
                                       'Close port 2375 at once; use the local socket or TLS on port 2376'],
    'net_elastic_open'   => ['high',   'Elasticsearch readable without authentication',
                                       'Enable security (xpack.security) and stop publishing the port'],
    'net_mqtt_anonymous' => ['medium', 'MQTT broker accepting anonymous clients',
                                       'Set allow_anonymous false and give each client an account'],
    'net_telnet'         => ['high',   'Telnet open: password sent in clear text',
                                       'Disable Telnet and use SSH'],
    'net_ftp'            => ['medium', 'FTP open: password sent in clear text',
                                       'Use SFTP, or FTPS at least'],
    'net_remote_desktop' => ['medium', 'Remote desktop (VNC or RDP) open on the network',
                                       'Restrict it to the devices that need it, with a strong password, or reach it through a VPN'],
    'net_db_port'        => ['low',    'Database port reachable from the network',
                                       'Check that it must be reachable; otherwise stop publishing it'],
];

/** Container ports that should not be published on the network: port → service. */
const RISK_INTERNAL_PORTS = [
    3306 => 'MySQL/MariaDB', 5432 => 'PostgreSQL', 27017 => 'MongoDB', 6379 => 'Redis', 11211 => 'Memcached',
    9200 => 'Elasticsearch', 5984 => 'CouchDB', 8086 => 'InfluxDB', 1433 => 'SQL Server', 2375 => 'Docker API', 2376 => 'Docker API',
];
const RISK_CAPS = ['ALL', 'CAP_ALL', 'SYS_ADMIN', 'CAP_SYS_ADMIN', 'NET_ADMIN', 'CAP_NET_ADMIN', 'SYS_MODULE', 'CAP_SYS_MODULE',
                   'SYS_PTRACE', 'CAP_SYS_PTRACE', 'DAC_READ_SEARCH', 'CAP_DAC_READ_SEARCH', 'SYS_RAWIO', 'CAP_SYS_RAWIO'];
const RISK_EXPOSURES = [
    'redis-noauth' => 'net_redis_noauth', 'memcached-open' => 'net_memcached_open', 'docker-api-open' => 'net_docker_api',
    'elasticsearch-open' => 'net_elastic_open', 'mqtt-anonymous' => 'net_mqtt_anonymous',
];

// ── Docker inventory ────────────────────────────────────────────────────────

function risk_time(mixed $iso): ?int
{
    if (!is_string($iso) || !preg_match('/^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)/', $iso, $m)) return null;
    $t = strtotime($m[1] . 'Z');
    return $t !== false && $t > 0 ? $t : null;
}

/** Bind address of a published port: all (every interface), local (loopback) or the address itself. */
function risk_scope(string $hostIp): string
{
    if ($hostIp === '' || $hostIp === '0.0.0.0' || $hostIp === '::') return 'all';
    if (str_starts_with($hostIp, '127.') || $hostIp === '::1') return 'local';
    return 'ip';
}

/** Stores the inventory of one server. $data = {docker_version, host_ips, containers: [...], images: [...]} */
function docker_ingest(array $srv, array $svc, array $data): array
{
    $db = vigie_db();
    $now = time();
    $str = fn($v, int $max) => is_scalar($v) ? mb_substr(trim((string) $v), 0, $max) : '';

    $images = [];
    foreach (is_array($data['images'] ?? null) ? $data['images'] : [] as $i) {
        if (!is_array($i) || !is_string($i['id'] ?? null)) continue;
        $images[$i['id']] = risk_time($i['created'] ?? null);
    }
    $ips = array_values(array_filter(is_array($data['host_ips'] ?? null) ? $data['host_ips'] : [],
        fn($ip) => is_string($ip) && preg_match(VIGIE_IP_RE, $ip)));

    $db->beginTransaction();
    $db->prepare('DELETE FROM docker_containers WHERE server_id = ?')->execute([$srv['id']]);
    $ins = $db->prepare(<<<'SQL'
        INSERT INTO docker_containers (server_id, name, image, image_created, state, project, privileged, network_mode,
               user, cap_add, docker_sock, bindings, networks)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        SQL);
    $published = 0; $seen = [];
    foreach (array_slice(is_array($data['containers'] ?? null) ? $data['containers'] : [], 0, 1000) as $c) {
        if (!is_array($c)) continue;
        $name = ltrim($str($c['name'] ?? '', 128), '/');
        if ($name === '' || isset($seen[$name])) continue;
        $seen[$name] = true;

        $bindings = [];
        foreach (is_array($c['bindings'] ?? null) ? $c['bindings'] : [] as $port => $list) {
            if (!preg_match('~^(\d{1,5})/(tcp|udp|sctp)$~', (string) $port, $m) || !is_array($list)) continue;
            foreach ($list as $b) {
                if (!is_array($b)) continue;
                $hostIp = $str($b['HostIp'] ?? '', 45);
                $hostPort = (int) ($b['HostPort'] ?? 0) ?: (int) $m[1];
                $bindings[] = ['host_ip' => $hostIp, 'host_port' => $hostPort, 'port' => (int) $m[1], 'proto' => $m[2]];
            }
        }
        if (array_filter($bindings, fn($b) => risk_scope($b['host_ip']) !== 'local')) $published++;

        $sock = false;
        foreach (is_array($c['mounts'] ?? null) ? $c['mounts'] : [] as $mnt) {
            if (!is_array($mnt)) continue;
            foreach (['Source', 'Destination'] as $k) {
                if (is_string($mnt[$k] ?? null) && preg_match('~/docker\.sock$~', $mnt[$k])) $sock = true;
            }
        }
        $caps = array_values(array_filter(is_array($c['cap_add'] ?? null) ? $c['cap_add'] : [], 'is_string'));
        $nets = is_array($c['networks'] ?? null) ? array_slice(array_map('strval', array_keys($c['networks'])), 0, 20) : [];
        $imageId = is_string($c['image_id'] ?? null) ? $c['image_id'] : '';

        $ins->execute([$srv['id'], $name, $str($c['image'] ?? '', 255), $images[$imageId] ?? null, $str($c['state'] ?? '', 20),
            $str($c['project'] ?? '', 100) ?: null, !empty($c['privileged']) ? 1 : 0, $str($c['network_mode'] ?? '', 100),
            $str($c['user'] ?? '', 100) ?: null, $caps ? mb_substr(implode(' ', $caps), 0, 500) : null, $sock ? 1 : 0,
            json_encode($bindings, JSON_UNESCAPED_SLASHES), json_encode($nets, JSON_UNESCAPED_UNICODE)]);
    }
    $db->prepare(<<<'SQL'
        INSERT INTO docker_hosts (server_id, service_id, at, docker_version, host_ips, containers) VALUES (?, ?, ?, ?, ?, ?)
        ON DUPLICATE KEY UPDATE service_id = VALUES(service_id), at = VALUES(at), docker_version = VALUES(docker_version),
                                host_ips = VALUES(host_ips), containers = VALUES(containers)
        SQL)->execute([$srv['id'], $svc['id'], $now, $str($data['docker_version'] ?? '', 40), implode(' ', $ips), count($seen)]);
    $db->commit();

    $risks = count(array_filter(risk_findings(), fn($f) => !$f['accepted'] && $f['severity'] !== 'low'
        && ($f['server_id'] ?? null) === (int) $srv['id']));
    return ['containers' => count($seen), 'published' => $published, 'risks' => $risks];
}

// ── Rules ───────────────────────────────────────────────────────────────────

function risk_finding(string $key, string $rule, string $target, array $params = [], array $extra = []): array
{
    return ['key' => $key, 'rule' => $rule, 'severity' => RISK_RULES[$rule][0], 'target' => $target, 'params' => $params] + $extra;
}

/** Open ports of each scanned address: ip → ["22/tcp" => true] (only addresses that were port-scanned). */
function risk_open_ports(): array
{
    $open = [];
    foreach (vigie_db()->query('SELECT ip, ports FROM net_devices WHERE ports IS NOT NULL AND ip IS NOT NULL AND present = 1') as $r) {
        foreach (json_decode((string) $r['ports'], true) ?: [] as $p) $open[$r['ip']][net_port_key((string) $p)] = true;
    }
    return $open;
}

function risk_findings(): array
{
    $db = vigie_db();
    $now = time();
    $out = [];
    $covered = [];   // "ip port" already reported by a container rule

    $hosts = [];
    foreach ($db->query('SELECT h.*, s.name AS server_name FROM docker_hosts h JOIN servers s ON s.id = h.server_id') as $h) {
        $hosts[(int) $h['server_id']] = $h;
    }
    foreach ($db->query('SELECT * FROM docker_containers ORDER BY server_id, name') as $c) {
        $sid = (int) $c['server_id'];
        if (!isset($hosts[$sid])) continue;
        $server = $hosts[$sid]['server_name'];
        $base = "ctr:$sid:{$c['name']}";
        $target = "$server / {$c['name']}";
        $x = ['server_id' => $sid, 'server' => $server, 'container' => $c['name']];

        foreach (json_decode((string) $c['bindings'], true) ?: [] as $b) {
            if (risk_scope($b['host_ip']) === 'local' || !isset(RISK_INTERNAL_PORTS[$b['port']])) continue;
            $out[] = risk_finding("$base:db:{$b['host_port']}", 'ctr_db_published', $target,
                ['service' => RISK_INTERNAL_PORTS[$b['port']], 'port' => $b['host_port'] . '/' . $b['proto'],
                 'bind' => $b['host_ip'] === '' ? '0.0.0.0' : $b['host_ip']], $x);
            foreach (explode(' ', (string) $hosts[$sid]['host_ips']) as $ip) $covered["$ip {$b['host_port']}"] = true;
        }
        if ($c['docker_sock'])  $out[] = risk_finding("$base:sock", 'ctr_docker_sock', $target, [], $x);
        if ($c['privileged'])   $out[] = risk_finding("$base:priv", 'ctr_privileged', $target, [], $x);
        if ($c['network_mode'] === 'host') $out[] = risk_finding("$base:hostnet", 'ctr_host_network', $target, [], $x);
        $caps = array_intersect(explode(' ', strtoupper((string) $c['cap_add'])), RISK_CAPS);
        if ($caps) $out[] = risk_finding("$base:caps", 'ctr_caps', $target, ['caps' => implode(', ', $caps)], $x);
        if ($c['image_created'] !== null) {
            $days = intdiv($now - (int) $c['image_created'], 86400);
            if ($days > 365)      $out[] = risk_finding("$base:age", 'ctr_image_old', $target, ['image' => $c['image'], 'days' => $days], $x);
            elseif ($days > 180)  $out[] = risk_finding("$base:age", 'ctr_image_aging', $target, ['image' => $c['image'], 'days' => $days], $x);
        }
        $img = (string) $c['image'];
        if (!str_starts_with($img, 'sha256:') && !str_contains($img, '@')) {
            $tag = preg_match('~:([^:/]+)$~', $img, $m) ? $m[1] : '';
            if ($tag === '' || $tag === 'latest') $out[] = risk_finding("$base:tag", 'ctr_tag_latest', $target, ['image' => $img], $x);
        }
    }

    foreach ($db->query('SELECT * FROM net_devices WHERE present = 1 AND last_seen > 0 ORDER BY INET_ATON(ip), id') as $d) {
        $name = $d['label'] ?: ($d['hostname'] ?: ($d['vendor'] ?: ($d['mac'] ?: $d['ip'])));
        $target = $d['ip'] && $d['ip'] !== $name ? "$name ({$d['ip']})" : (string) $name;
        $base = 'net:' . $d['dkey'];
        $x = ['device_id' => (int) $d['id']];
        // Devices not approved yet are handled by the device list of the Security page
        if ($d['rejected']) $out[] = risk_finding("$base:rejected", 'net_rejected', $target, ['mac' => $d['mac']], $x);

        $versions = json_decode((string) $d['versions'], true) ?: [];
        foreach (json_decode((string) $d['exposures'], true) ?: [] as $e) {
            [$port, $kind] = array_pad(explode(' ', (string) $e, 2), 2, '');
            if (!isset(RISK_EXPOSURES[$kind])) continue;
            $covered["{$d['ip']} " . (int) $port] = true;   // the probe says more than the container rule
            $out[] = risk_finding("$base:x:$port", RISK_EXPOSURES[$kind], $target,
                ['port' => $port, 'software' => $versions[$port] ?? null], $x);
        }
        foreach (json_decode((string) $d['ports'], true) ?: [] as $p) {
            $k = net_port_key((string) $p);
            $n = (int) $k;
            if (!str_ends_with($k, '/tcp')) continue;
            $rule = match (true) {
                $n === 23 => 'net_telnet',
                $n === 21 => 'net_ftp',
                $n === 3389, $n >= 5900 && $n <= 5903 => 'net_remote_desktop',
                isset(RISK_INTERNAL_PORTS[$n]) => 'net_db_port',
                default => null,
            };
            if ($rule === null || ($rule === 'net_db_port' && isset($covered["{$d['ip']} $n"]))) continue;
            $out[] = risk_finding("$base:p:$k", $rule, $target,
                ['port' => $k, 'service' => RISK_INTERNAL_PORTS[$n] ?? null, 'software' => $versions[$k] ?? null], $x);
        }
    }

    $accepted = [];
    foreach ($db->query('SELECT fkey, note, at FROM risk_accepted') as $a) $accepted[$a['fkey']] = $a;
    foreach ($out as &$f) {
        $a = $accepted[$f['key']] ?? null;
        $f['accepted'] = $a !== null;
        $f['note'] = $a['note'] ?? null;
        $f['accepted_at'] = $a !== null ? (int) $a['at'] : null;
    }
    unset($f);
    usort($out, fn($a, $b) => [RISK_SEVERITIES[$a['severity']], $a['target']] <=> [RISK_SEVERITIES[$b['severity']], $b['target']]);
    return $out;
}

/** Published containers of each server, with what the network scan saw of their ports. */
function risk_containers(): array
{
    $db = vigie_db();
    $open = risk_open_ports();
    $servers = [];
    foreach ($db->query(<<<'SQL'
        SELECT h.*, s.name AS server_name, v.schedule, v.enabled, v.max_age
        FROM docker_hosts h JOIN servers s ON s.id = h.server_id LEFT JOIN services v ON v.id = h.service_id
        ORDER BY s.name
        SQL) as $h) {
        $limit = vigie_max_age($h['max_age'] !== null ? (int) $h['max_age'] : null, $h['schedule'], (bool) $h['enabled'], 1560) * 60;
        $servers[(int) $h['server_id']] = [
            'server_id' => (int) $h['server_id'], 'server' => $h['server_name'], 'service_id' => $h['service_id'] !== null ? (int) $h['service_id'] : null,
            'at' => (int) $h['at'], 'stale' => time() - (int) $h['at'] > $limit, 'docker_version' => $h['docker_version'],
            'host_ips' => $h['host_ips'] !== '' ? explode(' ', (string) $h['host_ips']) : [], 'total' => (int) $h['containers'],
            'containers' => [],
        ];
    }
    foreach ($db->query('SELECT * FROM docker_containers ORDER BY name') as $c) {
        $s = &$servers[(int) $c['server_id']];
        if (!isset($s['server'])) { unset($servers[(int) $c['server_id']]); continue; }
        $ports = [];
        foreach (json_decode((string) $c['bindings'], true) ?: [] as $b) {
            $scope = risk_scope($b['host_ip']);
            // Seen open by the scan on one of the server's addresses (null = not scanned)
            $seenOpen = null;
            if ($scope !== 'local') {
                foreach ($s['host_ips'] as $ip) {
                    if (!isset($open[$ip])) continue;
                    $seenOpen = ($seenOpen ?? false) || isset($open[$ip]["{$b['host_port']}/{$b['proto']}"]);
                }
            }
            $ports[] = $b + ['scope' => $scope, 'seen_open' => $seenOpen];
        }
        $s['containers'][] = [
            'name' => $c['name'], 'image' => $c['image'], 'state' => $c['state'], 'project' => $c['project'],
            'image_created' => $c['image_created'] !== null ? (int) $c['image_created'] : null,
            'ports' => $ports, 'host_network' => $c['network_mode'] === 'host',
            'privileged' => (bool) $c['privileged'], 'docker_sock' => (bool) $c['docker_sock'],
        ];
        unset($s);
    }
    return array_values($servers);
}

// ── Accepted risks ──────────────────────────────────────────────────────────

function risk_accept(string $key, bool $accepted, string $note, string $actor): void
{
    if ($key === '' || strlen($key) > 191) throw new VigieError('risk_not_found', [], 404);
    $db = vigie_db();
    if ($accepted) {
        if (!array_filter(risk_findings(), fn($f) => $f['key'] === $key)) throw new VigieError('risk_not_found', [], 404);
        $db->prepare('INSERT INTO risk_accepted (fkey, note, at) VALUES (?, ?, ?) ON DUPLICATE KEY UPDATE note = VALUES(note), at = VALUES(at)')
           ->execute([$key, mb_substr(trim($note), 0, 500) ?: null, time()]);
        vigie_audit($actor, 'risk.accept', $key);
    } else {
        $db->prepare('DELETE FROM risk_accepted WHERE fkey = ?')->execute([$key]);
        vigie_audit($actor, 'risk.reopen', $key);
    }
}

// ── Summary written by the local language model ─────────────────────────────

function risk_llm(): ?array
{
    $url = rtrim((string) getenv('VIGIE_LLM_URL'), '/');
    $key = (string) getenv('VIGIE_LLM_KEY');
    $model = (string) getenv('VIGIE_LLM_MODEL');
    if ($url === '' || $key === '' || $model === '' || !preg_match('~^https?://~i', $url)) return null;
    return ['url' => $url, 'key' => $key, 'model' => $model, 'host' => (string) parse_url($url, PHP_URL_HOST)];
}

/** The findings as the model receives them: one fact per line, nothing else about the network. */
function risk_llm_facts(array $findings): string
{
    $lines = [];
    foreach ($findings as $i => $f) {
        $p = array_filter($f['params'], fn($v) => $v !== null && $v !== '');
        $lines[] = sprintf('%d. [%s] %s — %s%s. Fix: %s', $i + 1, strtoupper($f['severity']), $f['target'], RISK_RULES[$f['rule']][1],
            $p ? ' (' . implode(', ', array_map(fn($k, $v) => "$k: $v", array_keys($p), $p)) . ')' : '', RISK_RULES[$f['rule']][2]);
    }
    return implode("\n", $lines);
}

function risk_hash(array $findings): string
{
    return sha1(implode("\n", array_map(fn($f) => $f['key'] . ' ' . $f['severity'], array_filter($findings, fn($f) => !$f['accepted']))));
}

function risk_summarize(string $lang, string $actor): array
{
    $llm = risk_llm() ?? throw new VigieError('llm_not_configured', [], 409);
    $findings = array_values(array_filter(risk_findings(), fn($f) => !$f['accepted']));
    if (!$findings) throw new VigieError('llm_nothing', [], 409);
    $lang = $lang === 'fr' ? 'fr' : 'en';
    $language = $lang === 'fr' ? 'French (Swiss usage, informal "tu" form)' : 'English';

    $system = <<<TXT
        You help the owner of a home network act on a security report. The report lists findings that
        a rule engine already established, with their severity (HIGH, MEDIUM, LOW).
        Rules you must follow:
        - Use only the facts given. Never add a vulnerability, CVE number, version, product, device or port that is not listed.
        - Never change a severity, never call a finding harmless.
        - Write in $language, plainly, for a technical person who is busy.
        - Format: first a short overview (two or three sentences: how many findings, what matters most).
          Then a numbered list of at most five actions, the most severe first. Each action is one sentence that
          names its target (server / container, or device) and says what to do. Group findings that share
          the same fix. Plain text only: no headings, tables, bold or code blocks.
        TXT;
    $user = "Findings (" . count($findings) . "):\n" . risk_llm_facts($findings);

    $body = json_encode(['model' => $llm['model'], 'stream' => false, 'temperature' => 0.2, 'max_tokens' => 1500, 'max_tokens' => 4096,
        'messages' => [['role' => 'system', 'content' => $system], ['role' => 'user', 'content' => $user]]], JSON_UNESCAPED_UNICODE);
    set_time_limit(320);
    $ctx = stream_context_create(['http' => [
        'method' => 'POST', 'timeout' => 300, 'ignore_errors' => true,
        'header' => "Content-Type: application/json\r\nAuthorization: Bearer {$llm['key']}\r\n",
        'content' => $body,
    ]]);
    $t0 = microtime(true);
    try {
        $raw = file_get_contents($llm['url'] . '/api/chat/completions', false, $ctx);
    } catch (ErrorException $e) {
        $raw = false;
    }
    $ms = (int) round((microtime(true) - $t0) * 1000);
    if ($raw === false) throw new VigieError('llm_unreachable', ['host' => $llm['host']], 502);
    $status = 0;
    foreach ($http_response_header ?? [] as $h) if (preg_match('~^HTTP/\S+ (\d{3})~', $h, $m)) $status = (int) $m[1];
    $r = json_decode($raw, true);
    if ($status !== 200 || !is_array($r)) {
        $detail = is_array($r) ? (string) ($r['detail'] ?? $r['error']['message'] ?? $r['error'] ?? '') : '';
        error_log("vigie: language model answered HTTP $status: " . mb_substr($detail ?: (string) $raw, 0, 300));
        throw new VigieError('llm_failed', ['status' => $status, 'detail' => mb_substr($detail, 0, 200)], 502);
    }
    $text = (string) ($r['choices'][0]['message']['content'] ?? '');
    $text = trim((string) preg_replace('~<think>.*?</think>~s', '', $text));
    if ($text === '') throw new VigieError('llm_failed', ['status' => $status, 'detail' => 'empty answer'], 502);
    $text = mb_substr($text, 0, 8000);

    $hash = risk_hash(risk_findings());
    vigie_db()->prepare('INSERT INTO risk_summaries (at, lang, model, fhash, findings, ms, text) VALUES (?, ?, ?, ?, ?, ?, ?)')
        ->execute([time(), $lang, $llm['model'], $hash, count($findings), $ms, $text]);
    vigie_db()->exec('DELETE FROM risk_summaries WHERE id NOT IN (SELECT id FROM (SELECT id FROM risk_summaries ORDER BY id DESC LIMIT 20) k)');
    vigie_audit($actor, 'risk.summary', "{$llm['model']}, " . count($findings) . " finding(s), {$ms} ms");
    return risk_summary_last($hash);
}

function risk_summary_last(string $hash): ?array
{
    $r = vigie_db()->query('SELECT * FROM risk_summaries ORDER BY id DESC LIMIT 1')->fetch();
    if (!$r) return null;
    return ['at' => (int) $r['at'], 'lang' => $r['lang'], 'model' => $r['model'], 'findings' => (int) $r['findings'],
            'ms' => (int) $r['ms'], 'text' => $r['text'], 'outdated' => $r['fhash'] !== $hash];
}

/** Everything the risk part of the Security page needs. */
function risk_report(): array
{
    $findings = risk_findings();
    $counts = ['high' => 0, 'medium' => 0, 'low' => 0, 'accepted' => 0];
    foreach ($findings as $f) $f['accepted'] ? $counts['accepted']++ : $counts[$f['severity']]++;
    $llm = risk_llm();
    return [
        'findings' => $findings, 'counts' => $counts, 'containers' => risk_containers(),
        'llm' => $llm ? ['model' => $llm['model'], 'host' => $llm['host']] : null,
        'summary' => risk_summary_last(risk_hash($findings)),
    ];
}

// POST /api/admin/risk/accept {key, accepted, note} · POST /api/admin/risk/summary {lang}
function risk_http(string $method, string $path): never
{
    $actor = 'admin';
    if ($method === 'GET' && $path === '/api/admin/risk') vigie_json(risk_report());
    if ($method === 'POST' && $path === '/api/admin/risk/accept') {
        $d = vigie_body();
        risk_accept((string) ($d['key'] ?? ''), !empty($d['accepted']), (string) ($d['note'] ?? ''), $actor);
        vigie_json(['ok' => true]);
    }
    if ($method === 'POST' && $path === '/api/admin/risk/summary') {
        $d = vigie_body();
        vigie_json(['summary' => risk_summarize((string) ($d['lang'] ?? 'en'), $actor)]);
    }
    vigie_error('unknown_route', [], 404);
}
