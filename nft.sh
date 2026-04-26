#!/usr/bin/env bash
#
# nftables 端口转发管理工具 v1.2
# 交互式管理 DNAT 端口转发规则，针对高延迟跨境链路优化
#

# ============== 常量定义 ==============
CONF_DIR="/etc/nftables.d"
CONF_FILE="${CONF_DIR}/port-forward.conf"
BACKUP_DIR="${CONF_DIR}/backups"
MAIN_CONF="/etc/nftables.conf"
SYSCTL_CONF="/etc/sysctl.d/99-nft-forward.conf"
LOG_FILE="/var/log/nft-forward.log"
LOGROTATE_CONF="/etc/logrotate.d/nft-forward"
TABLE_NAME="port_forward"

# ============== 日志与输出 ==============
log_action() {
    local msg="$1"
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] ${msg}" >> "${LOG_FILE}" 2>/dev/null || true
}

info()    { printf '\033[32m[信息]\033[0m %s\n' "$1"; }
warn()    { printf '\033[33m[警告]\033[0m %s\n' "$1"; }
err()     { printf '\033[31m[错误]\033[0m %s\n' "$1"; }

# ============== 权限与环境检查 ==============
check_root() {
    if [[ $EUID -ne 0 ]]; then
        err "此脚本需要 root 权限运行。"
        exit 1
    fi
}

# ============== 输入验证（增强：支持单端口与范围） ==============
validate_port() {
    local port="$1"
    # 支持 80 或 10000-20000
    if [[ ! "$port" =~ ^[0-9]+(-[0-9]+)?$ ]]; then return 1; fi
    
    local start="${port%-*}"
    local end="${port#*-}"
    
    if (( start < 1 || start > 65535 )) || (( end < 1 || end > 65535 )); then
        return 1
    fi
    return 0
}

validate_ip() {
    local ip="$1"
    if [[ ! "$ip" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then return 1; fi
    local IFS='.'
    read -ra octets <<< "$ip"
    for octet in "${octets[@]}"; do
        if (( octet > 255 )); then return 1; fi
    done
    return 0
}

# ============== 网络工具函数 ==============
get_local_ip() {
    local ip
    ip=$(ip route get 1.1.1.1 2>/dev/null | grep -oP 'src \K[0-9.]+' | head -1) || \
    ip=$(ip -4 addr show scope global | grep -oP 'inet \K[0-9.]+' | head -1)
    echo "$ip"
}

get_default_interface() {
    ip route get 8.8.8.8 2>/dev/null | grep -oP 'dev \K\S+' || echo "eth0"
}

detect_pkg_manager() {
    if command -v apt-get &>/dev/null; then echo "apt"
    elif command -v dnf &>/dev/null; then echo "dnf"
    elif command -v yum &>/dev/null; then echo "yum"
    else echo "unknown"; fi
}

# ============== 内核优化：BBR + FQ + Forward ==============
enable_kernel_optimizations() {
    info "正在优化内核参数..."
    modprobe tcp_bbr 2>/dev/null || true
    
    local qdisc="fq"
    # 检查内核是否支持 fq，不支持则退而求其次使用 fq_codel
    sysctl -w net.core.default_qdisc=fq >/dev/null 2>&1 || qdisc="fq_codel"

    cat > "${SYSCTL_CONF}" <<EOF
net.ipv4.ip_forward=1
net.core.default_qdisc=$qdisc
net.ipv4.tcp_congestion_control=bbr
EOF
    sysctl -p "${SYSCTL_CONF}" >/dev/null 2>&1
    info "已启用: IPv4转发, BBR算法, $qdisc 队列管理。"
}

# ============== 配置文件管理 ==============
init_conf() {
    mkdir -p "${CONF_DIR}" "${BACKUP_DIR}"
    touch "${LOG_FILE}"

    # 配置主文件 include 逻辑
    if [[ ! -f "${MAIN_CONF}" ]]; then
        cat > "${MAIN_CONF}" <<'NFTCONF'
#!/usr/sbin/nft -f
flush ruleset
include "/etc/nftables.d/*.conf"
NFTCONF
    elif ! grep -qF 'include "/etc/nftables.d/*.conf"' "${MAIN_CONF}"; then
        echo 'include "/etc/nftables.d/*.conf"' >> "${MAIN_CONF}"
    fi
}

load_rules() {
    RULES=()
    [[ ! -f "${CONF_FILE}" ]] && return
    while IFS= read -r line; do
        [[ "$line" =~ ^[[:space:]]*# ]] && continue
        if [[ "$line" =~ tcp\ dport\ ([0-9-]+)\ dnat\ to\ ([0-9.]+):([0-9-]+) ]]; then
            RULES+=("${BASH_REMATCH[1]}|${BASH_REMATCH[2]}|${BASH_REMATCH[3]}")
        fi
    done < "${CONF_FILE}"
}

write_conf_file() {
    local local_ip=$(get_local_ip)
    local nic=$(get_default_interface)
    [[ -z "$local_ip" ]] && { err "获取本地IP失败"; return 1; }

    local tmp_file="${CONF_FILE}.tmp.$$"

    cat > "${tmp_file}" <<EOF
#!/usr/sbin/nft -f
# 自动生成的转发配置 - v1.2

define LOCAL_IP = ${local_ip}

table ip ${TABLE_NAME} {
    chain prerouting {
        type nat hook prerouting priority -100; policy accept;
EOF

    local rule lport dip dport
    for rule in "${RULES[@]}"; do
        IFS='|' read -r lport dip dport <<< "$rule"
        echo "        tcp dport ${lport} dnat to ${dip}:${dport}" >> "${tmp_file}"
        echo "        udp dport ${lport} dnat to ${dip}:${dport}" >> "${tmp_file}"
    done

    cat >> "${tmp_file}" <<EOF
    }

    chain postrouting {
        type nat hook postrouting priority 100; policy accept;
EOF

    for rule in "${RULES[@]}"; do
        IFS='|' read -r lport dip dport <<< "$rule"
        echo "        ip daddr ${dip} tcp dport ${dport} snat to \$LOCAL_IP" >> "${tmp_file}"
        echo "        ip daddr ${dip} udp dport ${dport} snat to \$LOCAL_IP" >> "${tmp_file}"
    done

    cat >> "${tmp_file}" <<EOF
    }

    # 关键：MSS 锁定链，解决 200ms 跨境链路丢包
    chain forward {
        type filter hook forward priority 0; policy accept;
        tcp flags syn tcp option maxseg size set rt mtu
    }
}
EOF

    mv -f "${tmp_file}" "${CONF_FILE}"
}

reload_rules() {
    nft flush ruleset 2>/dev/null
    if nft -f "${MAIN_CONF}"; then
        info "规则重新加载成功。"
        return 0
    else
        err "规则加载失败，请检查配置。"
        return 1
    fi
}

# ============== 功能菜单函数 ==============
do_install() {
    local pkg_mgr=$(detect_pkg_manager)
    [[ "$pkg_mgr" == "apt" ]] && apt-get update && apt-get install -y nftables
    [[ "$pkg_mgr" == "yum" || "$pkg_mgr" == "dnf" ]] && $pkg_mgr install -y nftables
    
    init_conf
    enable_kernel_optimizations
    systemctl enable --now nftables
    info "nftables 环境初始化完成。"
}

do_list() {
    load_rules
    if [[ ${#RULES[@]} -eq 0 ]]; then
        info "当前无转发规则。"
        return
    fi
    printf "\n\033[1m%-6s %-10s %-15s %-22s\033[0m\n" "序号" "协议" "本地端口" "目标地址"
    echo "------------------------------------------------------------"
    local idx=1
    for rule in "${RULES[@]}"; do
        IFS='|' read -r lport dip dport <<< "$rule"
        printf "%-6s %-10s %-15s -> %-22s\n" "$idx" "tcp+udp" "$lport" "${dip}:${dport}"
        ((idx++))
    done
}

do_add() {
    load_rules
    local lport dip dport
    read -rp "请输入本地监听端口 (如 443 或 1000-2000): " lport
    if ! validate_port "$lport"; then err "端口格式错误"; return; fi
    
    read -rp "请输入目标 IP: " dip
    if ! validate_ip "$dip"; then err "IP格式错误"; return; fi
    
    read -rp "请输入目标端口 [默认同本地]: " dport
    dport="${dport:-$lport}"
    if ! validate_port "$dport"; then err "目标端口错误"; return; fi

    RULES+=("${lport}|${dip}|${dport}")
    write_conf_file && reload_rules && log_action "新增转发: $lport -> $dip:$dport"
}

do_delete() {
    do_list
    [[ ${#RULES[@]} -eq 0 ]] && return
    read -rp "请输入要删除的序号: " choice
    if [[ "$choice" =~ ^[0-9]+$ ]] && (( choice >= 1 && choice <= ${#RULES[@]} )); then
        local target="${RULES[$((choice-1))]}"
        unset 'RULES[$((choice-1))]'
        RULES=("${RULES[@]}")
        write_conf_file && reload_rules && log_action "删除转发: $target"
    else
        err "无效序号。"
    fi
}

do_diagnose() {
    echo -e "\n${BLUE}========================================${NC}"
    echo -e "           链路健康与互通性自检"
    echo -e "${BLUE}========================================${NC}"

    # 1. 基础环境检查
    [[ $(sysctl -n net.ipv4.ip_forward) -eq 1 ]] && info "内核转发: OK" || err "内核转发: 未开启 (CRITICAL)"
    [[ $(sysctl -n net.ipv4.tcp_congestion_control) == "bbr" ]] && info "拥塞算法: BBR (已开启)" || warn "拥塞算法: Cubic (建议开启 BBR)"
    systemctl is-active --quiet nftables && info "服务状态: 运行中" || err "服务状态: 已停止"

    # 2. 规则表检查
    if nft list table ip ${TABLE_NAME} &>/dev/null; then
        local count=$(nft list table ip ${TABLE_NAME} | grep -c "dnat")
        info "已加载规则: $((count / 2)) 组 (TCP+UDP 镜像)"
    else
        err "规则表: 未加载到内核"
    fi

    # 3. 核心探测：目标互通性探测 (TCP)
    echo -e "\n${YELLOW}--- 目标连通性探测 (由当前机器发起) ---${NC}"
    load_rules
    if [[ ${#RULES[@]} -eq 0 ]]; then
        info "无转发规则，跳过探测。"
    else
        local rule lport dip dport
        for rule in "${RULES[@]}"; do
            IFS='|' read -r lport dip dport <<< "$rule"
            
            # --- TCP 探测 ---
            printf "[TCP] %s:%s " "$dip" "$dport"
            if timeout 2 bash -c "</dev/tcp/${dip}/${dport}" 2>/dev/null; then
                printf "${GREEN}成功 (握手完成)${NC}\n"
            else
                printf "${RED}失败 (连接超时/被拒)${NC}\n"
            fi

            # --- UDP 探测 (系统管理员的难点) ---
            # UDP 是无连接的，nc -zvu 往往不准，只能通过发送数据包并观察 ICMP 错误判断
            printf "[UDP] %s:%s " "$dip" "$dport"
            if command -v nc &>/dev/null; then
                if nc -zvu -w 2 "$dip" "$dport" 2>&1 | grep -qi "succeeded"; then
                    printf "${GREEN}大概率通 (接收到响应)${NC}\n"
                else
                    printf "${YELLOW}不可知 (UDP无连接特性，请实测业务)${NC}\n"
                fi
            else
                printf "${YELLOW}未安装nc，跳过UDP探测${NC}\n"
            fi
        done
    fi
    echo -e "${BLUE}========================================${NC}\n"
}

# ============== 脚本入口 ==============
main_menu() {
    check_root
    while true; do
        echo -e "\n========================================"
        echo "   nftables 端口转发管理工具 v1.2"
        echo "========================================"
        echo "  1) 安装/初始化环境 (含BBR优化)"
        echo "  2) 查看现有转发"
        echo "  3) 新增端口转发 (支持范围)"
        echo "  4) 删除端口转发"
        echo "  5) 诊断/自检"
        echo "  6) 退出"
        echo "========================================"
        read -rp "请选择操作 [1-6]: " choice
        case "$choice" in
            1) do_install ;;
            2) do_list ;;
            3) do_add ;;
            4) do_delete ;;
            5) do_diagnose ;;
            6) exit 0 ;;
            *) err "无效选择" ;;
        esac
    done
}

main_menu
