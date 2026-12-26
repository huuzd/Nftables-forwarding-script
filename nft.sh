#!/usr/bin/env bash
#
# nftables 端口转发管理工具 v1.3
# 交互式管理单端口 DNAT/SNAT 转发规则，针对高延迟跨境链路优化
#

# ============== 常量定义 ==============
VERSION="v1.3"
CONF_DIR="/etc/nftables.d"
CONF_FILE="${CONF_DIR}/port-forward.conf"
BACKUP_DIR="${CONF_DIR}/backups"
MAIN_CONF="/etc/nftables.conf"
SYSCTL_CONF="/etc/sysctl.d/99-nft-forward.conf"
LOG_FILE="/var/log/nft-forward.log"
LOGROTATE_CONF="/etc/logrotate.d/nft-forward"
TABLE_NAME="port_forward"
SHORTCUT_NAME="nf"
SHORTCUT_PATH="/usr/local/bin/${SHORTCUT_NAME}"

# ============== 颜色定义 ==============
RED='\033[31m'
GREEN='\033[32m'
YELLOW='\033[33m'
BLUE='\033[34m'
BOLD='\033[1m'
NC='\033[0m'

# ============== 日志与输出 ==============
log_action() {
    local msg="$1"
    echo "[$(date '+%Y-%m-%d %H:%M:%S')] ${msg}" >> "${LOG_FILE}" 2>/dev/null || true
}

info() { printf "${GREEN}[信息]${NC} %s\n" "$1"; }
warn() { printf "${YELLOW}[警告]${NC} %s\n" "$1"; }
err()  { printf "${RED}[错误]${NC} %s\n" "$1"; }

# ============== 权限与环境检查 ==============
check_root() {
    if [[ $EUID -ne 0 ]]; then
        err "此脚本需要 root 权限运行。"
        exit 1
    fi
}

# ============== 输入验证 ==============
validate_port() {
    local port="$1"
    # 仅支持 1-65535 的单个整数，禁止前导零
    [[ "$port" =~ ^[1-9][0-9]*$ ]] && (( port >= 1 && port <= 65535 ))
}

validate_ip() {
    local ip="$1"
    if [[ ! "$ip" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
        return 1
    fi
    local IFS='.'
    read -ra octets <<< "$ip"
    for octet in "${octets[@]}"; do
        if (( 10#$octet > 255 )); then
            return 1
        fi
    done
    return 0
}

proto_conflict() {
    local p1="$1" p2="$2"
    [[ "$p1" == "both" || "$p2" == "both" || "$p1" == "$p2" ]]
}

# ============== 网络与系统工具 ==============
get_local_ip() {
    local ip
    ip=$(ip route get 1.1.1.1 2>/dev/null | grep -oP 'src \K[0-9.]+' | head -1)
    if [[ -z "$ip" ]]; then
        ip=$(ip -4 addr show scope global | grep -oP 'inet \K[0-9.]+' | head -1)
    fi
    echo "$ip"
}

detect_pkg_manager() {
    if command -v apt-get &>/dev/null; then echo "apt"
    elif command -v dnf &>/dev/null; then echo "dnf"
    elif command -v yum &>/dev/null; then echo "yum"
    else echo "unknown"; fi
}

# ============== 内核优化 ==============
enable_kernel_optimizations() {
    info "正在优化内核参数..."
    modprobe tcp_bbr 2>/dev/null || true

    local qdisc="fq"
    sysctl -w net.core.default_qdisc=fq >/dev/null 2>&1 || qdisc="fq_codel"

    cat > "${SYSCTL_CONF}" <<EOF
net.ipv4.ip_forward=1
net.core.default_qdisc=${qdisc}
net.ipv4.tcp_congestion_control=bbr
net.ipv4.tcp_mtu_probing=1
EOF
    sysctl -p "${SYSCTL_CONF}" >/dev/null 2>&1
    info "已启用: IPv4转发, BBR, ${qdisc} 队列, TCP MTU 探测。"
}

# ============== 快捷命令管理 ==============
install_shortcut() {
    local self_path
    self_path="$(readlink -f "$0")"

    if [[ "$self_path" == "$SHORTCUT_PATH" ]]; then
        info "快捷命令 ${SHORTCUT_NAME} (${SHORTCUT_PATH}) 已就绪。"
        return 0
    fi

    if cp -f "$self_path" "$SHORTCUT_PATH" && chmod 755 "$SHORTCUT_PATH"; then
        info "快捷命令安装成功！以后在任意目录直接输入 ${BOLD}${SHORTCUT_NAME}${NC} 即可启动。"
        log_action "安装/更新快捷命令: ${SHORTCUT_PATH} (来源: ${self_path})"
    else
        err "快捷命令安装失败，请检查 ${SHORTCUT_PATH} 权限。"
        return 1
    fi
}

# ============== 配置文件与备份管理 ==============
init_conf() {
    mkdir -p "${CONF_DIR}" "${BACKUP_DIR}"
    touch "${LOG_FILE}"

    if [[ ! -f "${MAIN_CONF}" ]]; then
        cat > "${MAIN_CONF}" <<'NFTCONF'
#!/usr/sbin/nft -f
flush ruleset
include "/etc/nftables.d/*.conf"
NFTCONF
    elif ! grep -qF 'include "/etc/nftables.d/*.conf"' "${MAIN_CONF}"; then
        echo 'include "/etc/nftables.d/*.conf"' >> "${MAIN_CONF}"
    fi

    # 配置日志轮转，防止日志无限增长
    cat > "${LOGROTATE_CONF}" <<EOF
${LOG_FILE} {
    weekly
    rotate 4
    compress
    missingok
    notifempty
    create 640 root root
}
EOF
}

backup_conf() {
    [[ ! -f "${CONF_FILE}" ]] && return 0
    mkdir -p "${BACKUP_DIR}"
    cp -f "${CONF_FILE}" "${BACKUP_DIR}/port-forward-$(date '+%Y%m%d-%H%M%S').conf"
    # 仅保留最近 10 份备份
    ls -1t "${BACKUP_DIR}"/port-forward-*.conf 2>/dev/null | tail -n +11 | xargs -r rm -f
}

load_rules() {
    RULES=()
    [[ ! -f "${CONF_FILE}" ]] && return

    # 优先读取结构化元数据
    if grep -q '^# RULE:' "${CONF_FILE}"; then
        while IFS= read -r line; do
            if [[ "$line" =~ ^#\ RULE:(tcp|udp|both)\|([0-9]+)\|([0-9.]+)\|([0-9]+)$ ]]; then
                RULES+=("${BASH_REMATCH[1]}|${BASH_REMATCH[2]}|${BASH_REMATCH[3]}|${BASH_REMATCH[4]}")
            fi
        done < "${CONF_FILE}"
        return
    fi

    # 向下兼容旧版配置文件（仅读取单端口规则）
    while IFS= read -r line; do
        [[ "$line" =~ ^[[:space:]]*# ]] && continue
        if [[ "$line" =~ tcp\ dport\ ([0-9]+)\ (counter\ )?dnat\ to\ ([0-9.]+):([0-9]+) ]]; then
            RULES+=("both|${BASH_REMATCH[1]}|${BASH_REMATCH[3]}|${BASH_REMATCH[4]}")
        fi
    done < "${CONF_FILE}"
}

write_and_apply_conf() {
    local local_ip
    local_ip="$(get_local_ip)"
    [[ -z "$local_ip" ]] && { err "获取本地出口 IP 失败"; return 1; }

    init_conf
    local tmp_file="${CONF_FILE}.tmp.$$"

    {
        echo "#!/usr/sbin/nft -f"
        echo "# 自动生成的转发配置 - ${VERSION}"
        local rule proto lport dip dport
        for rule in "${RULES[@]}"; do
            echo "# RULE:${rule}"
        done
        echo ""
        echo "define LOCAL_IP = ${local_ip}"
        echo ""
        # 原子重载仅当前表，不影响 Docker / UFW 等其他规则
        echo "table ip ${TABLE_NAME}"
        echo "flush table ip ${TABLE_NAME}"
        echo ""
        echo "table ip ${TABLE_NAME} {"
        echo "    chain prerouting {"
        echo "        type nat hook prerouting priority -100; policy accept;"

        for rule in "${RULES[@]}"; do
            IFS='|' read -r proto lport dip dport <<< "$rule"
            if [[ "$proto" == "tcp" || "$proto" == "both" ]]; then
                echo "        tcp dport ${lport} counter dnat to ${dip}:${dport}"
            fi
            if [[ "$proto" == "udp" || "$proto" == "both" ]]; then
                echo "        udp dport ${lport} counter dnat to ${dip}:${dport}"
            fi
        done

        echo "    }"
        echo ""
        echo "    chain postrouting {"
        echo "        type nat hook postrouting priority 100; policy accept;"

        # SNAT 规则去重
        local -A snat_seen=()
        for rule in "${RULES[@]}"; do
            IFS='|' read -r proto lport dip dport <<< "$rule"
            if [[ "$proto" == "tcp" || "$proto" == "both" ]]; then
                local key="tcp|${dip}|${dport}"
                if [[ -z "${snat_seen[$key]:-}" ]]; then
                    echo "        ip daddr ${dip} tcp dport ${dport} snat to \$LOCAL_IP"
                    snat_seen[$key]=1
                fi
            fi
            if [[ "$proto" == "udp" || "$proto" == "both" ]]; then
                local key="udp|${dip}|${dport}"
                if [[ -z "${snat_seen[$key]:-}" ]]; then
                    echo "        ip daddr ${dip} udp dport ${dport} snat to \$LOCAL_IP"
                    snat_seen[$key]=1
                fi
            fi
        done

        echo "    }"
        echo ""
        echo "    # MSS 钳制：缓解跨境链路 MTU 不匹配导致的断流与丢包"
        echo "    chain forward {"
        echo "        type filter hook forward priority 0; policy accept;"
        echo "        tcp flags & (syn | rst) == syn tcp option maxseg size set rt mtu"
        echo "    }"
        echo "}"
    } > "${tmp_file}"

    # 语法预检通过后再替换并加载
    if ! nft -c -f "${tmp_file}"; then
        err "生成的 nftables 配置语法校验失败，已中止变更（原规则不受影响）。"
        rm -f "${tmp_file}"
        return 1
    fi

    backup_conf
    mv -f "${tmp_file}" "${CONF_FILE}"

    if nft -f "${CONF_FILE}"; then
        info "规则已原子重载生效（未影响其他防火墙规则）。"
        return 0
    else
        err "规则加载到内核失败，请检查配置。"
        return 1
    fi
}

# ============== 功能菜单函数 ==============
do_install() {
    if ! command -v nft &>/dev/null; then
        local pkg_mgr
        pkg_mgr="$(detect_pkg_manager)"
        case "$pkg_mgr" in
            apt) apt-get update && apt-get install -y nftables ;;
            yum|dnf) $pkg_mgr install -y nftables ;;
            *) err "未识别的包管理器，请手动安装 nftables。"; return 1 ;;
        esac
    else
        info "检测到 nftables 已安装。"
    fi

    init_conf
    enable_kernel_optimizations
    systemctl enable --now nftables >/dev/null 2>&1
    install_shortcut
    info "nftables 转发环境初始化完成。"
}

do_list() {
    load_rules
    if [[ ${#RULES[@]} -eq 0 ]]; then
        info "当前无转发规则。"
        return
    fi
    printf "\n${BOLD}%-6s %-10s %-12s %-25s${NC}\n" "序号" "协议" "本地端口" "目标地址"
    echo "------------------------------------------------------------"
    local idx=1 rule proto lport dip dport proto_label
    for rule in "${RULES[@]}"; do
        IFS='|' read -r proto lport dip dport <<< "$rule"
        case "$proto" in
            both) proto_label="tcp+udp" ;;
            *)    proto_label="$proto" ;;
        esac
        printf "%-6s %-10s %-12s -> %-25s\n" "$idx" "$proto_label" "$lport" "${dip}:${dport}"
        ((idx++))
    done
}

do_add() {
    load_rules
    local proto lport dip dport

    read -rp "请选择协议 [1=TCP+UDP(默认), 2=仅TCP, 3=仅UDP]: " proto_choice
    case "${proto_choice:-1}" in
        1) proto="both" ;;
        2) proto="tcp" ;;
        3) proto="udp" ;;
        *) err "无效协议选项。"; return ;;
    esac

    read -rp "请输入本地监听端口 (1-65535，如 443): " lport
    if ! validate_port "$lport"; then err "端口格式错误（请输入 1-65535 的单个整数）。"; return; fi

    # 端口冲突检测
    local existing ep elp edip edp
    for existing in "${RULES[@]}"; do
        IFS='|' read -r ep elp edip edp <<< "$existing"
        if [[ "$lport" == "$elp" ]] && proto_conflict "$proto" "$ep"; then
            err "端口冲突：本地端口 ${lport} (${proto}) 与现有规则 ${elp} (${ep}) 冲突。"
            return
        fi
    done

    read -rp "请输入目标 IP: " dip
    if ! validate_ip "$dip"; then err "IP 地址格式错误。"; return; fi

    read -rp "请输入目标端口 [默认同本地 ${lport}]: " dport
    dport="${dport:-$lport}"
    if ! validate_port "$dport"; then err "目标端口格式错误（请输入 1-65535 的单个整数）。"; return; fi

    RULES+=("${proto}|${lport}|${dip}|${dport}")
    if write_and_apply_conf; then
        log_action "新增转发: [${proto}] ${lport} -> ${dip}:${dport}"
    fi
}

do_delete() {
    do_list
    [[ ${#RULES[@]} -eq 0 ]] && return
    read -rp "请输入要删除的序号 (输入 0 取消): " choice
    [[ "$choice" == "0" ]] && return

    if [[ "$choice" =~ ^[0-9]+$ ]] && (( choice >= 1 && choice <= ${#RULES[@]} )); then
        local target="${RULES[$((choice-1))]}"
        unset 'RULES[$((choice-1))]'
        RULES=("${RULES[@]}")
        if write_and_apply_conf; then
            log_action "删除转发: ${target}"
        fi
    else
        err "无效序号。"
    fi
}

do_diagnose() {
    echo -e "\n${BLUE}========================================${NC}"
    echo -e "           链路健康与互通性自检"
    echo -e "${BLUE}========================================${NC}"

    # 1. 基础环境检查
    [[ "$(sysctl -n net.ipv4.ip_forward 2>/dev/null)" == "1" ]] \
        && info "内核转发: OK" || err "内核转发: 未开启 (CRITICAL)"

    local cc
    cc="$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null)"
    [[ "$cc" == "bbr" ]] && info "拥塞算法: BBR (已开启)" || warn "拥塞算法: ${cc:-未知} (建议开启 BBR)"

    systemctl is-active --quiet nftables \
        && info "服务状态: nftables 运行中" || err "服务状态: nftables 未运行"

    # 2. 规则表与命中流量统计
    if nft list table ip "${TABLE_NAME}" &>/dev/null; then
        local count
        count=$(nft list chain ip "${TABLE_NAME}" prerouting 2>/dev/null | grep -c "dnat")
        info "内核已加载 DNAT 规则条数: ${count}"
        echo -e "\n${YELLOW}--- 规则实时流量命中统计 (prerouting) ---${NC}"
        nft list chain ip "${TABLE_NAME}" prerouting | grep "dnat" | sed 's/^[[:space:]]*/  /'
    else
        err "规则表 ip ${TABLE_NAME}: 未加载到内核"
    fi

    # 3. 目标连通性探测
    echo -e "\n${YELLOW}--- 目标连通性探测 (由本机发起) ---${NC}"
    load_rules
    if [[ ${#RULES[@]} -eq 0 ]]; then
        info "无转发规则，跳过探测。"
    else
        local rule proto lport dip dport
        for rule in "${RULES[@]}"; do
            IFS='|' read -r proto lport dip dport <<< "$rule"

            if [[ "$proto" == "tcp" || "$proto" == "both" ]]; then
                printf "[TCP] %s:%s -> " "$dip" "$dport"
                if timeout 2 bash -c "</dev/tcp/${dip}/${dport}" 2>/dev/null; then
                    printf "${GREEN}通 (握手成功)${NC}\n"
                else
                    printf "${RED}失败 (超时/被拒)${NC}\n"
                fi
            fi

            if [[ "$proto" == "udp" || "$proto" == "both" ]]; then
                printf "[UDP] %s:%s -> " "$dip" "$dport"
                if command -v nc &>/dev/null; then
                    if nc -zvu -w 2 "$dip" "$dport" 2>&1 | grep -qiE "succeeded|open"; then
                        printf "${GREEN}大概率通 (收到响应/未拒绝)${NC}\n"
                    else
                        printf "${YELLOW}无法确认 (UDP无连接特性，请实测业务)${NC}\n"
                    fi
                else
                    printf "${YELLOW}未安装 nc，跳过${NC}\n"
                fi
            fi
        done
    fi
    echo -e "${BLUE}========================================${NC}\n"
}

do_uninstall() {
    local self_path
    self_path="$(readlink -f "$0")"

    echo -e "\n${RED}========================================${NC}"
    echo -e "${RED}        警告：彻底卸载脚本与所有数据${NC}"
    echo -e "${RED}========================================${NC}"
    echo "此操作将永久删除以下内容："
    echo "  1. 内核中的转发规则表: ip ${TABLE_NAME}"
    echo "  2. 转发配置及历史备份: ${CONF_FILE}, ${BACKUP_DIR}"
    echo "  3. 内核优化配置文件:   ${SYSCTL_CONF}"
    echo "  4. 日志与轮转配置:     ${LOG_FILE}, ${LOGROTATE_CONF}"
    echo "  5. 快捷命令与脚本本体: ${SHORTCUT_PATH}, ${self_path}"
    echo -e "${YELLOW}注：不会卸载 nftables 软件包本身，也不会强制关闭 ip_forward，以免影响 Docker 等其他服务。${NC}\n"

    read -rp "确认彻底删除？请输入 YES 继续: " confirm
    if [[ "$confirm" != "YES" ]]; then
        info "已取消卸载。"
        return
    fi

    # 1. 从内核移除规则表
    if nft list table ip "${TABLE_NAME}" &>/dev/null; then
        nft delete table ip "${TABLE_NAME}" 2>/dev/null && info "已从内核移除规则表 ip ${TABLE_NAME}。"
    fi

    # 2. 删除配置与备份
    rm -f "${CONF_FILE}" "${CONF_FILE}.tmp."*
    rm -rf "${BACKUP_DIR}"
    info "已删除转发配置文件与备份。"

    # 若 /etc/nftables.d 已为空目录，则顺便移除空目录与主配置中的 include 行
    if [[ -d "${CONF_DIR}" && -z "$(ls -A "${CONF_DIR}")" ]]; then
        rmdir "${CONF_DIR}" 2>/dev/null || true
        if [[ -f "${MAIN_CONF}" ]]; then
            sed -i '\|include "/etc/nftables.d/\*\.conf"|d' "${MAIN_CONF}"
        fi
    fi

    # 3. 删除 sysctl 优化配置并重新加载系统默认项
    if [[ -f "${SYSCTL_CONF}" ]]; then
        rm -f "${SYSCTL_CONF}"
        sysctl --system >/dev/null 2>&1 || true
        info "已删除内核优化配置 ${SYSCTL_CONF}。"
    fi

    # 4. 删除日志与轮转配置
    rm -f "${LOG_FILE}" "${LOG_FILE}"* "${LOGROTATE_CONF}"
    info "已删除日志文件及 logrotate 配置。"

    # 5. 删除快捷命令与当前脚本文件
    [[ -f "${SHORTCUT_PATH}" || -L "${SHORTCUT_PATH}" ]] && rm -f "${SHORTCUT_PATH}"
    [[ -f "${self_path}" ]] && rm -f "${self_path}"
    info "已删除快捷命令与脚本文件。卸载完成！"

    exit 0
}

# ============== 主菜单与入口 ==============
main_menu() {
    while true; do
        echo -e "\n========================================"
        echo -e "   ${BOLD}nftables 端口转发管理工具 ${VERSION}${NC}"
        echo "========================================"
        echo "  1) 安装/初始化环境 (含BBR与快捷命令)"
        echo "  2) 查看现有转发"
        echo "  3) 新增端口转发"
        echo "  4) 删除端口转发"
        echo "  5) 诊断/自检 (含实时流量统计)"
        echo "  6) 安装/更新快捷命令 (${SHORTCUT_NAME})"
        echo -e "  7) ${RED}彻底卸载脚本及所有数据${NC}"
        echo "  0) 退出"
        echo "========================================"
        read -rp "请选择操作 [0-7]: " choice
        case "$choice" in
            1) do_install ;;
            2) do_list ;;
            3) do_add ;;
            4) do_delete ;;
            5) do_diagnose ;;
            6) install_shortcut ;;
            7) do_uninstall ;;
            0) exit 0 ;;
            *) err "无效选择" ;;
        esac
    done
}

check_root

# 支持直接通过命令行子参数调用，例如: nf list / nf diag
case "${1:-}" in
    list|ls)   do_list ;;
    add)       do_add ;;
    del|rm)    do_delete ;;
    diag|test) do_diagnose ;;
    install)   do_install ;;
    uninstall) do_uninstall ;;
    "")        main_menu ;;
    *)
        echo "用法: ${SHORTCUT_NAME} [list|add|del|diag|install|uninstall]"
        echo "直接运行 ${SHORTCUT_NAME} 进入交互菜单。"
        exit 1
        ;;
esac
