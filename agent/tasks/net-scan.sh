# Network scan: inventory of the devices present on the local network, and of
# the ports they expose. The inventory is sent to Vigie, which compares it with
# the devices and ports you approved, and reports the differences on its
# Security page: devices not in the allowed list, refused devices back on the
# network, ports opened or closed, important devices missing.
#
# Best run on the router: it sees the whole LAN and knows the DHCP leases.
# Discovery uses "nmap -sn" (ARP on the local network); without nmap, the
# router's ARP table is used and no port scan is possible.
#
# With PROBES, nmap also identifies the software behind each open port (name and
# version), and a few services known to be often left open are tested without
# credentials, the way an intruder on your network would: Redis, Memcached,
# MQTT, Elasticsearch and the Docker API. Each test reads a status answer only;
# nothing is written. Vigie's risk analysis uses the results.
# Requires agent 2.12 or later (v_send_data).
TASK_DESC="Network scan"
TASK_MAX_AGE=1560
TASK_MAX_RUNTIME=60
# @param NETWORKS    | networks | required | Networks to scan (CIDR, space separated)        | 192.168.1.0/24
# @param PORT_SCAN   | bool     | optional | Also scan the ports of each device              | yes
# @param TOP_PORTS   | int      | optional | Most common TCP ports scanned (0 = all 65535)   | 1000
# @param EXCLUDE     | names    | optional | Addresses not to port-scan, space separated     |
# @param LEASES_FILE | path     | optional | DHCP leases file (host names)                   | /tmp/dhcp.leases
# @param PROBES      | bool     | optional | Identify software versions, test unprotected services | yes

ns_tmp() { echo "$RUN_TMP/ns.$1"; }

# Discovery → ip <TAB> mac <TAB> vendor
ns_discover() {
    if command -v nmap >/dev/null 2>&1; then
        # shellcheck disable=SC2086
        nmap -sn -n $NETWORKS 2>"$(ns_tmp nmap.err)" | awk '
            /^Nmap scan report for / { if (ip != "") print ip "\t" mac "\t" ven; ip = $NF; mac = ""; ven = "" }
            /^MAC Address: / { mac = tolower($3); ven = $0; sub(/^MAC Address: [^ ]+ ?\(?/, "", ven); sub(/\)$/, "", ven)
                               if (ven == "Unknown") ven = "" }
            END { if (ip != "") print ip "\t" mac "\t" ven }'
    else
        awk 'NR > 1 && $3 == "0x2" { print $1 "\t" tolower($4) "\t" }' /proc/net/arp
    fi
}

# MAC addresses of this machine's own interfaces → ip <TAB> mac
ns_local() {
    ip -4 addr 2>/dev/null | awk '
        /^[0-9]+: / { ifc = $2; sub(/:$/, "", ifc); sub(/@.*/, "", ifc) }
        /inet / { split($2, a, "/"); print a[1] "\t" ifc }' |
    while IFS="$(printf '\t')" read -r _ip _if; do
        _m=$(cat "/sys/class/net/$_if/address" 2>/dev/null)
        [ -n "$_m" ] && printf '%s\t%s\n' "$_ip" "$_m"
    done
}

# Host names: DHCP leases (mac → name) and static leases from OpenWRT's UCI (mac → name)
ns_leases() {
    [ -r "$LEASES_FILE" ] && awk '$2 ~ /:/ && $4 != "*" { print tolower($2) "\t" $4 }' "$LEASES_FILE"
}
ns_static() {
    command -v uci >/dev/null 2>&1 || return 0
    uci -q show dhcp 2>/dev/null | awk -F= '
        $2 == "host" { sec = $1; next }
        index($1, sec ".") == 1 && sec != "" {
            k = substr($1, length(sec) + 2); v = $2; for (i = 3; i <= NF; i++) v = v "=" $i
            if (k == "name") { gsub(/\047/, "", v); name[sec] = v }
            if (k == "mac")  { gsub(/\047/, "", v); macs[sec] = tolower(v) }
        }
        END { for (s in macs) { n = split(macs[s], m, / +/); for (i = 1; i <= n; i++) if (m[i] != "") print m[i] "\t" name[s] } }'
}

# Ports → ip <TAB> "22/tcp ssh,80/tcp http"
ns_ports() {
    _scan=-sS; [ "$(id -u)" = 0 ] || _scan=-sT
    if [ "${TOP_PORTS:-1000}" -eq 0 ] 2>/dev/null; then _range=-p-; else _range="--top-ports ${TOP_PORTS:-1000}"; fi
    _excl=; [ -n "$EXCLUDE" ] && _excl="--exclude $(echo $EXCLUDE | tr ' ' ',')"
    _sv=; [ "$PROBES" = yes ] && _sv="-sV --version-light"
    # shellcheck disable=SC2086
    nmap -n -Pn $_scan $_sv -T4 $_range --open $_excl -oG - $(cut -f1 "$1") 2>>"$(ns_tmp nmap.err)" | awk -F'\t' -v vfile="$(ns_tmp versions)" '
        /^Host: .*Ports: / {
            split($1, h, " "); ip = h[2]; list = ""
            for (i = 2; i <= NF; i++) if ($i ~ /^Ports: /) { p = $i; sub(/^Ports: /, "", p) }
            n = split(p, e, /, /)
            for (j = 1; j <= n; j++) {
                split(e[j], f, "/"); if (f[2] != "open") continue
                svc = f[5]; sub(/^ssl\|/, "", svc); gsub(/[^A-Za-z0-9._+-]/, "-", svc)
                list = list (list == "" ? "" : ",") f[1] "/" f[3] (svc != "" ? " " svc : "")
                if (f[7] != "") print ip "\t" f[1] "/" f[3] "\t" f[7] > vfile
            }
            print ip "\t" list }'
}

# ── Probes without credentials: ip <TAB> "6379/tcp redis-noauth" ─────────────
# Each probe sends one request and reads the answer for at most 3 seconds.
ns_talk() {   # host port payload(printf format) → answer on stdout
    _o=$(ns_tmp talk); : > "$_o"
    # shellcheck disable=SC2059
    printf "$3" > "$(ns_tmp talk.in)"
    nc "$1" "$2" < "$(ns_tmp talk.in)" > "$_o" 2>/dev/null &
    _p=$!
    ( sleep 3; kill "$_p" 2>/dev/null ) >/dev/null 2>&1 &
    _k=$!
    wait "$_p" 2>/dev/null
    kill "$_k" 2>/dev/null
    cat "$_o"
}
ns_probe() {   # ip port → prints the exposure found, if any
    case $2 in
        6379)  ns_talk "$1" "$2" 'PING\r\nQUIT\r\n' | grep -q '^+PONG' && echo "$2/tcp redis-noauth" ;;
        11211) ns_talk "$1" "$2" 'stats\r\nquit\r\n' | grep -q '^STAT pid' && echo "$2/tcp memcached-open" ;;
        2375)  ns_talk "$1" "$2" 'GET /version HTTP/1.0\r\n\r\n' | grep -q '"ApiVersion"' && echo "$2/tcp docker-api-open" ;;
        9200)  ns_talk "$1" "$2" 'GET / HTTP/1.0\r\n\r\n' | grep -q '"cluster_name"' && echo "$2/tcp elasticsearch-open" ;;
        1883)  # MQTT CONNECT without user name; CONNACK 20 02 00 00 = accepted
               [ "$(ns_talk "$1" "$2" '\020\014\000\004MQTT\004\002\000\074\000\000' | od -An -tx1 | tr -d ' \n' | cut -c1-8)" = 20020000 ] &&
                   echo "$2/tcp mqtt-anonymous" ;;
    esac
}
ns_probes() {   # ports file → ip <TAB> exposures (comma separated)
    command -v nc >/dev/null 2>&1 || { v_warn "nc (netcat) not found: unprotected services are not tested"; return 0; }
    while IFS="$(printf '\t')" read -r _ip _list; do
        [ -n "$_list" ] || continue
        _found=
        for _e in $(echo "$_list" | tr ',' '\n' | grep -oE '^(6379|11211|2375|9200|1883)/tcp' | cut -d/ -f1); do
            _r=$(ns_probe "$_ip" "$_e")
            [ -n "$_r" ] && _found="${_found:+$_found,}$_r"
        done
        [ -n "$_found" ] && printf '%s\t%s\n' "$_ip" "$_found"
    done < "$1"
}

task_check() {
    if command -v nmap >/dev/null 2>&1; then
        v_ok "nmap available: $(nmap --version 2>/dev/null | head -n 1)"
    else
        v_warn "nmap not found: the ARP table will be used, without port scan (opkg install nmap / apt install nmap)"
    fi
    [ "$(id -u)" = 0 ] && v_ok "running as root (ARP discovery, SYN scan)" || v_warn "not root: discovery is less reliable, ports use a slower connect scan"
    command -v v_send_data >/dev/null 2>&1 && v_ok "agent able to send the inventory" ||
        v_fail "this agent is too old to send an inventory: update it to version 2.12 or later"
    if [ -r "$LEASES_FILE" ]; then v_ok "DHCP leases readable: $LEASES_FILE"; else v_log "no DHCP leases file at $LEASES_FILE: host names will be missing"; fi
    command -v uci >/dev/null 2>&1 && v_ok "static DHCP leases read from UCI"
    if [ "$PROBES" = yes ]; then
        command -v nc >/dev/null 2>&1 && v_ok "nc available: services without a password can be tested" ||
            v_warn "nc (netcat) not found: services without a password will not be tested"
    fi
    v_log "quick discovery of $NETWORKS…"
    ns_discover > "$(ns_tmp hosts)"
    _n=$(wc -l < "$(ns_tmp hosts)" | tr -d ' ')
    [ "$_n" -gt 0 ] && v_ok "$_n device(s) answering" || v_fail "no device found on $NETWORKS"
    v_log "no port scan during a test; the inventory is not sent"
}

task_run() {
    command -v v_send_data >/dev/null 2>&1 || { v_fail "this agent is too old to send an inventory: update it to version 2.12 or later"; return 1; }
    _ports=no
    if [ "$PORT_SCAN" = yes ]; then
        if command -v nmap >/dev/null 2>&1; then _ports=yes; else v_warn "nmap not found: port scan skipped"; fi
    fi

    v_log "discovering devices on $NETWORKS"
    ns_discover > "$(ns_tmp hosts)"
    _n=$(wc -l < "$(ns_tmp hosts)" | tr -d ' ')
    [ "$_n" -gt 0 ] || { v_fail "no device found on $NETWORKS"; sed 's/^/  /' "$(ns_tmp nmap.err)" 2>/dev/null; return 1; }
    v_log "$_n device(s) answering"
    ns_local > "$(ns_tmp local)"
    ns_leases > "$(ns_tmp leases)"
    ns_static > "$(ns_tmp static)"
    : > "$(ns_tmp ports)"; : > "$(ns_tmp versions)"; : > "$(ns_tmp exposures)"
    if [ "$_ports" = yes ]; then
        v_log "scanning ports (${TOP_PORTS:-1000} most common TCP ports$( [ "${TOP_PORTS:-1000}" -eq 0 ] 2>/dev/null && echo ': all'))"
        ns_ports "$(ns_tmp hosts)" > "$(ns_tmp ports)"
        v_log "ports scanned: $(awk -F'\t' '$2 != "" { n += split($2, a, ",") } END { print n + 0 }' "$(ns_tmp ports)") open port(s) in total"
        if [ "$PROBES" = yes ]; then
            v_log "testing services often left without a password"
            ns_probes "$(ns_tmp ports)" > "$(ns_tmp exposures)"
            _x=$(awk -F'\t' '{ n += split($2, a, ",") } END { print n + 0 }' "$(ns_tmp exposures)")
            [ "$_x" -gt 0 ] && v_warn "$_x service(s) answering without a password" || v_log "no service answering without a password"
        fi
    fi

    # One JSON object per device; ports only for hosts that were port-scanned
    _probed=no; [ "$_ports" = yes ] && [ "$PROBES" = yes ] && _probed=yes
    awk -F'\t' -v scanned="$_ports" -v probed="$_probed" '
        function esc(s) { gsub(/\\/, "\\\\", s); gsub(/"/, "\\\"", s); gsub(/[\001-\037]/, "", s); return s }
        FILENAME ~ /ns\.local$/  { lmac[$1] = $2; next }
        FILENAME ~ /ns\.leases$/ { lname[$1] = $2; next }
        FILENAME ~ /ns\.static$/ { sname[$1] = $2; stat[$1] = 1; next }
        FILENAME ~ /ns\.ports$/  { ports[$1] = $2; next }
        FILENAME ~ /ns\.versions$/ { ver[$1] = ver[$1] (ver[$1] == "" ? "" : ",") "\"" esc($2) "\":\"" esc($3) "\""; next }
        FILENAME ~ /ns\.exposures$/ { expo[$1] = $2; next }
        {
            ip = $1; mac = $2; ven = $3
            if (mac == "" && (ip in lmac)) { mac = lmac[ip]; ven = "this router" }
            host = (mac in sname && sname[mac] != "") ? sname[mac] : lname[mac]
            printf "%s{\"ip\":\"%s\",\"mac\":\"%s\",\"vendor\":\"%s\",\"hostname\":\"%s\",\"static\":%s", (n++ ? "," : ""), esc(ip), esc(mac), esc(ven), esc(host), (mac in stat) ? "true" : "false"
            if (scanned == "yes") {
                printf ",\"ports\":["; c = split(ports[ip], p, ",")
                for (i = 1; i <= c; i++) printf "%s\"%s\"", (i > 1 ? "," : ""), esc(p[i])
                printf "]"
                if (probed == "yes") {
                    printf ",\"versions\":{%s},\"exposures\":[", ver[ip]; c = split(expo[ip], x, ",")
                    for (i = 1; i <= c; i++) printf "%s\"%s\"", (i > 1 ? "," : ""), esc(x[i])
                    printf "]"
                }
            }
            printf "}"
        }
        BEGIN { printf "{\"networks\":\"" ENVIRON["NETWORKS"] "\",\"ports_scanned\":" (scanned == "yes" ? "true" : "false") ",\"probed\":" (probed == "yes" ? "true" : "false") ",\"devices\":[" }
        END { printf "]}" }' \
        "$(ns_tmp local)" "$(ns_tmp leases)" "$(ns_tmp static)" "$(ns_tmp ports)" "$(ns_tmp versions)" "$(ns_tmp exposures)" "$(ns_tmp hosts)" > "$(ns_tmp json)"

    v_send_data network "$(ns_tmp json)" || return 1
    _new=$(sed -n 's/^new //p' "$RUN_TMP/data.resp"); _chg=$(sed -n 's/^ports //p' "$RUN_TMP/data.resp")
    _abs=$(sed -n 's/^absent //p' "$RUN_TMP/data.resp"); _rej=$(sed -n 's/^rejected //p' "$RUN_TMP/data.resp")
    v_metric devices "$_n"; v_metric unapproved "${_new:-0}"; v_metric port_changes "${_chg:-0}"; v_metric missing "${_abs:-0}"; v_metric refused "${_rej:-0}"
    [ "${_new:-0}" -gt 0 ] && v_warn "${_new} device(s) not approved yet: see the Security page"
    [ "${_chg:-0}" -gt 0 ] && v_warn "${_chg} device(s) with ports different from the approved ones: see the Security page"
    [ "${_rej:-0}" -gt 0 ] && v_warn "${_rej} refused device(s) on the network: see the Security page"
    [ "${_abs:-0}" -gt 0 ] && v_warn "${_abs} important device(s) missing: see the Security page"
    v_summary "$_n device(s)$( [ "$_ports" = yes ] && echo ', ports scanned'), ${_new:-0} not approved, ${_chg:-0} port change(s), ${_abs:-0} missing, ${_rej:-0} refused"
}
