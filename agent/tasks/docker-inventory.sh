# Docker inventory: the containers of this server, their images and the ports
# they publish, with the address each port is bound to (all interfaces, or
# 127.0.0.1 only). Vigie turns it into the "Published containers" table and the
# risk analysis of its Security page: databases published on the network,
# containers with full control of Docker, privileged containers, old images…
#
# Read only: the task never changes a container. Nothing leaves your network:
# the inventory goes to Vigie only.
# Requires agent 2.12 or later (v_send_data).
TASK_DESC="Docker inventory"
TASK_MAX_AGE=1560
TASK_MAX_RUNTIME=10
# @param INCLUDE_STOPPED | bool | optional | Also list stopped containers | yes

# One JSON object per container. Docker writes the values itself ({{json}}), so
# names, labels and paths are always escaped correctly.
DI_TPL='{"name":{{json .Name}},"image":{{json .Config.Image}},"image_id":{{json .Image}},"state":{{json .State.Status}},"started":{{json .State.StartedAt}},"privileged":{{json .HostConfig.Privileged}},"network_mode":{{json .HostConfig.NetworkMode}},"user":{{json .Config.User}},"restart":{{json .HostConfig.RestartPolicy.Name}},"cap_add":{{json .HostConfig.CapAdd}},"bindings":{{json .HostConfig.PortBindings}},"mounts":{{json .Mounts}},"networks":{{json .NetworkSettings.Networks}},"project":{{json (index .Config.Labels "com.docker.compose.project")}}}'

di_tmp() { echo "$RUN_TMP/di.$1"; }

# Comma-separated JSON values read line by line from stdin
di_join() { awk 'NF { printf "%s%s", (n++ ? "," : ""), $0 }'; }

task_check() {
    v_require_cmd docker || return 1
    _v=$(docker version --format '{{.Server.Version}}' 2>"$(di_tmp err)") ||
        { v_fail "Docker is not reachable: $(head -n 1 "$(di_tmp err)")"; return 1; }
    v_ok "Docker $_v reachable"
    command -v v_send_data >/dev/null 2>&1 && v_ok "agent able to send the inventory" ||
        v_fail "this agent is too old to send an inventory: update it to version 2.12 or later"
    _all=; [ "$INCLUDE_STOPPED" = yes ] && _all=-a
    # shellcheck disable=SC2086
    _n=$(docker ps $_all -q | wc -l | tr -d ' ')
    v_ok "$_n container(s) to list"
    v_log "nothing is sent during a test"
}

task_run() {
    command -v v_send_data >/dev/null 2>&1 || { v_fail "this agent is too old to send an inventory: update it to version 2.12 or later"; return 1; }
    v_require_cmd docker || return 1
    _ver=$(docker version --format '{{.Server.Version}}' 2>"$(di_tmp err)") ||
        { v_fail "Docker is not reachable: $(head -n 1 "$(di_tmp err)")"; return 1; }

    _all=; [ "$INCLUDE_STOPPED" = yes ] && _all=-a
    # shellcheck disable=SC2086
    docker ps $_all -q --no-trunc > "$(di_tmp ids)"
    : > "$(di_tmp ctr)"; : > "$(di_tmp img)"
    if [ -s "$(di_tmp ids)" ]; then
        # shellcheck disable=SC2046
        docker inspect --format "$DI_TPL" $(cat "$(di_tmp ids)") > "$(di_tmp ctr)" 2>>"$(di_tmp err)" ||
            { v_fail "docker inspect failed: $(tail -n 1 "$(di_tmp err)")"; return 1; }
        # Creation date of each image in use (age of the software)
        sed -n 's/.*"image_id":"\(sha256:[0-9a-f]*\)".*/\1/p' "$(di_tmp ctr)" | sort -u > "$(di_tmp imgids)"
        # shellcheck disable=SC2046
        [ -s "$(di_tmp imgids)" ] && docker image inspect --format '{"id":{{json .Id}},"created":{{json .Created}},"tags":{{json .RepoTags}}}' \
            $(cat "$(di_tmp imgids)") > "$(di_tmp img)" 2>>"$(di_tmp err)"
    fi
    _n=$(grep -c . "$(di_tmp ctr)")

    # Addresses of this server, to match the published ports with the network scan
    _ips=$(ip -4 addr 2>/dev/null | awk '/inet / { split($2, a, "/"); if (a[1] !~ /^127\./) printf "%s\"%s\"", (n++ ? "," : ""), a[1] }')

    {
        printf '{"docker_version":"%s","host_ips":[%s],"containers":[' "$_ver" "$_ips"
        di_join < "$(di_tmp ctr)"
        printf '],"images":['
        di_join < "$(di_tmp img)"
        printf ']}'
    } > "$(di_tmp json)"

    v_send_data docker "$(di_tmp json)" || return 1
    _pub=$(sed -n 's/^published //p' "$RUN_TMP/data.resp")
    _risk=$(sed -n 's/^risks //p' "$RUN_TMP/data.resp")
    v_metric containers "$_n"; v_metric published "${_pub:-0}"; v_metric risks "${_risk:-0}"
    [ "${_risk:-0}" -gt 0 ] && v_warn "${_risk} risk(s) to handle on this server: see the Security page"
    v_summary "Docker $_ver: $_n container(s), ${_pub:-0} with ports published on the network, ${_risk:-0} risk(s) to handle"
}
