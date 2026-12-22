#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""vpn-sync —— 自研网关执行面 agent（不依赖 Defguard）

把管控平台的「意图」落地为网关上的真实网络策略：
  peers  -> wg0.conf 托管块 + `wg syncconf` 热加载（增/删 peer，不中断已有连接）
  grants -> nftables 执行规则集：
              allow 模式（默认）：**默认拒绝** + 仅放行 allow 清单内的 (目的IP:端口/协议)
              deny  模式（黑名单）：先 drop deny 清单目的地，再兜底 accept 该用户全部新连接
  另外写 ip2name.json，供日志采集器把源 IP 还原成用户名

安全边界（重要）：
  - forward 链只约束 `iifname "wg0"` 的**新建连接**；主机其它转发/服务零影响
  - 已建立连接交给 conntrack（规则只匹配 ct state new），不会误伤回程
  - nft 下发走单次事务 `add table -> delete table -> 重新定义`，原子且幂等
    （这是 nft 老版本也支持的原子重载写法；`add+flush` 在旧版会因"表不存在"整体回滚）
  - 所有外部命令数组传参，不经 shell，防注入

兼容性：
  - 已在 nftables v0.8（CentOS 7.9）验证：需用**数字**优先级 `priority 0`
    （命名优先级 `priority filter` 不被识别），且不支持 `nft -f -`，故写临时文件再 `-f`

用法：
  vpn-sync.py --once                     跑一轮后退出（systemd timer / 测试）
  vpn-sync.py --interval 30              常驻，每 30s 同步一次
  vpn-sync.py --once --dry-run           只拉取+渲染+打印，不下发
  vpn-sync.py --once --skip-wg           只下发 nft（内核无 WG 模块时用）
  vpn-sync.py --once --skip-nft          只同步 wg peer
"""
from __future__ import print_function

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import urllib.request

WG_MARK_BEG = '# >>> vpn-ctrl managed'
WG_MARK_END = '# <<< vpn-ctrl managed'


def _internal_nets():
    """界定「内网」的网段集合（逗号分隔 CIDR），用于全代理模式区分内/外网。

    外网（不在此集合内的目的 IP）在全代理模式下被放行并经网关 NAT 出口；
    内网目的 IP 依旧受下方 allow/deny 授权约束。可用环境变量 VPN_INTERNAL_NETS
    覆盖（如 '10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10'）。
    默认覆盖 RFC1918，适配绝大多数内网部署；若平台纳管的目的地含非 RFC1918 的内网
    段，请显式设置该变量，否则该段会被误判为「外网」而绕过权限控制。"""
    raw = (os.environ.get('VPN_INTERNAL_NETS') or '').strip()
    nets = [x.strip() for x in raw.split(',') if x.strip()] if raw else \
        ['10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16']
    return ', '.join(nets)


INTERNAL_NETS = _internal_nets()


def _mgmt_allow():
    """「管理通道」白名单：无论用户授权如何，一律放行到这些地址的 80/443。

    背景：客户端靠定时拉取 /api/client/conf 来更新配置。如果服务端把某账号从
    全代理收紧成白名单，而客户端本地还是旧的 `0.0.0.0/0` 配置，它的全部流量
    都会进隧道并被默认拒绝 —— 包括回平台拉新配置的那条连接。结果就是**锁死**：
    没网 → 拉不到新配置 → 继续全量进隧道 → 还是没网（重启也没用）。

    这里给所有 wg 用户常开一条到管控平台地址的通道，保证配置永远能拉回来。
    用 VPN_MGMT_ALLOW 配置（逗号分隔 IP/CIDR），为空则不生成该规则。
    例：VPN_MGMT_ALLOW=203.0.113.10/32"""
    raw = (os.environ.get('VPN_MGMT_ALLOW') or '').strip()
    return [x.strip() for x in raw.split(',') if x.strip()]


MGMT_ALLOW = _mgmt_allow()


def _rescue_dns():
    """救急 DNS 白名单（逗号分隔 IP）：放行这些地址的 53 端口。

    为什么需要：客户端若还持有旧配置（DNS 指向公共解析如 223.5.5.5），
    在收紧成白名单后它的 DNS 查询会连同其它流量一起被默认拒绝 —— 域名解析不了，
    连「回平台拉新配置」都做不到，形成死循环。这里给这些旧解析器开个口子，
    让存量客户端能自己恢复。客户端全部迁移到网关 DNS 后可把该变量清空。"""
    raw = (os.environ.get('VPN_RESCUE_DNS') or '').strip()
    return [x.strip() for x in raw.split(',') if x.strip()]


RESCUE_DNS = _rescue_dns()


def log(msg):
    sys.stderr.write('[vpn-sync] %s\n' % msg)
    sys.stderr.flush()


def run_cmd(argv, input_bytes=None, check=True):
    """数组传参执行外部命令，可选喂 stdin。不经过 shell。"""
    p = subprocess.Popen(
        argv,
        stdin=subprocess.PIPE if input_bytes is not None else None,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    out, err = p.communicate(input_bytes)
    out_s = out.decode('utf-8', 'replace') if out else ''
    err_s = err.decode('utf-8', 'replace') if err else ''
    if check and p.returncode != 0:
        raise RuntimeError('命令失败(%d): %s\n%s' % (p.returncode, ' '.join(argv), err_s))
    return p.returncode, out_s, err_s


def http_get(base, path, token):
    req = urllib.request.Request(
        base.rstrip('/') + path,
        headers={'x-ingest-token': token} if token else {},
    )
    with urllib.request.urlopen(req, timeout=15) as r:
        return json.loads(r.read().decode('utf-8'))


def load_json_file(path):
    with open(path, 'r', encoding='utf-8') as f:
        return json.load(f)


# ---- WireGuard peer 实时状态上报 ----
# wg show <iface> dump 每行字段：
#   pubkey \t preshared \t endpoint \t allowed-ips \t handshake(unix秒) \t rx \t tx \t keepalive
# 第一行是 interface（allowed-ips 列为 "off"），靠 allowed-ips 是否为 CIDR 过滤。
PEER_LINE = re.compile(r'^[A-Za-z0-9+/=]{43,44}\t')


def parse_wg_dump(text):
    out = []
    for line in text.splitlines():
        parts = line.split('\t')
        # 至少 7 列，且 allowed-ips（第 4 列）必须是 CIDR —— 排除 interface 行
        if len(parts) < 7 or not PEER_LINE.match(line) or '/' not in parts[3]:
            continue
        try:
            hs = int(parts[4])
        except (ValueError, IndexError):
            hs = 0
        ep = parts[2] if parts[2] and parts[2] != '(none)' else ''
        out.append({
            'pubkey': parts[0],
            'endpoint': ep[:128],
            'last_handshake': time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(hs)) if hs else None,
            'rx_bytes': int(parts[5]) if parts[5].isdigit() else 0,
            'tx_bytes': int(parts[6]) if parts[6].isdigit() else 0,
        })
    return out


def report_wg_status(args):
    """读 wg dump 并上报平台；失败不抛（状态展示不影响主同步流程）。"""
    try:
        _, out_s, _ = run_cmd(['wg', 'show', args.iface, 'dump'])
        rows = parse_wg_dump(out_s)
        if not rows:
            return 0
        req = urllib.request.Request(
            args.base.rstrip('/') + '/api/gateway/wg-status',
            data=json.dumps(rows).encode('utf-8'),
            headers={'Content-Type': 'application/json', 'x-ingest-token': args.token},
            method='POST',
        )
        with urllib.request.urlopen(req, timeout=10) as r:
            return len(rows)
    except Exception as e:
        log('上报 WG 状态失败：%s' % e)
        return 0


def fetch_peers(args):
    d = load_json_file(args.peers_file) if args.peers_file else http_get(args.base, '/api/gateway/peers', args.token)
    return d.get('peers', []) if isinstance(d, dict) else d


def fetch_grants(args):
    d = load_json_file(args.grants_file) if args.grants_file else http_get(args.base, '/api/gateway/grants', args.token)
    return d.get('users', []) if isinstance(d, dict) else d


def render_wg_block(peers):
    parts = []
    for v in peers:
        parts.append('# %s %s\n[Peer]\nPublicKey = %s\nAllowedIPs = %s/32'
                     % (v.get('name', ''), v.get('vpn_ip', ''),
                        v.get('pubkey', ''), v.get('vpn_ip', '')))
    body = '\n\n'.join(parts) if parts else '# (no active peer)'
    return '%s\n%s\n%s' % (WG_MARK_BEG, body, WG_MARK_END)


PORT_SPEC_RE = re.compile(r'^[0-9,\-]+$')


def _protos(raw):
    """协议可多选：'TCP' / 'UDP' / 'TCP,UDP' -> ['tcp'] / ['udp'] / ['tcp','udp']（非法值丢弃，兜底 tcp）"""
    ps = [p.strip().lower() for p in str(raw or 'TCP').split(',') if p.strip()]
    ps = [p for p in ps if p in ('tcp', 'udp')]
    return ps or ['tcp']


def _port_match(spec):
    """把端口规格转成 nft 匹配片段（返回前缀，含前导空格）。

    '' 或 None  -> ' dport { 1-65535 }'  表示全部端口（显式全端口；避免光秃秃的 `tcp` 紧挨 `ct` 被旧版 nft 报 syntax error）
    '9,100-200' -> ' dport { 9, 100-200 }'
    非法字符     -> None          调用方跳过该条
    """
    spec = ('' if spec is None else str(spec)).strip()
    if not spec:
        return ' dport { 1-65535 }'
    if not PORT_SPEC_RE.match(spec):
        return None
    segs = [s.strip() for s in spec.split(',') if s.strip()]
    if not segs:
        return ''
    return ' dport { %s }' % ', '.join(segs)


def _daddr(a):
    """目的地 -> nft「ip daddr」匹配值。

    优先用服务端展开好的 cidrs（单机 / 末位0整段 / 掩码 / 区间 / 逗号组合 → CIDR 列表），
    多目标时生成 nft 集合 { a, b, c }；无 cidrs 时退回旧字段 ip（单值），兼容旧版 grants。
    返回 None 表示该条目无有效地址，调用方应跳过。
    """
    cs = a.get('cidrs')
    if not cs:
        cs = [a.get('ip')] if a.get('ip') else []
    cs = [str(c).strip() for c in cs if str(c or '').strip()]
    if not cs:
        return None
    return cs[0] if len(cs) == 1 else '{ %s }' % ', '.join(cs)


def render_nft(iface, users, log_limit=None):
    """生成完整 nftables 执行规则集（单事务原子重载）。返回 (文本, 放行规则数)。

    两种模式（来自 grants 的 mode 字段）：
      allow（白名单，默认）：仅放行 allow 清单内的 (目的IP:端口/协议)；其余默认拒绝。
      deny （黑名单）      ：先 drop deny 清单内的目的地，再对该用户来源 IP 兜底 accept 全部，
                             即「默认放行全部网段，仅禁止清单内目的地」。

    注释一律 ASCII：避免网关 locale 非 UTF-8 时 nft 解析异常。
    """
    lim = (' limit rate %s' % log_limit) if log_limit else ''
    L = []
    L.append('add table inet vpnflow')
    L.append('delete table inet vpnflow')
    L.append('table inet vpnflow {')
    L.append('    chain forward {')
    L.append('        type filter hook forward priority 0; policy accept;')
    L.append('')
    L.append('        # non-wg0 traffic: pass through untouched (host unaffected)')
    L.append('        iifname != "%s" return' % iface)
    L.append('')
    L.append('        # ==== generated by vpn-sync from /api/gateway/grants ====')
    n = 0
    for u in users:
        ip = u.get('vpn_ip')
        if not ip:
            continue
        # 管理通道：任何模式都放行到管控平台的 80/443。
        # 这是「收紧权限后客户端把自己锁死」的唯一解药（详见 _mgmt_allow 注释）。
        for m in MGMT_ALLOW:
            L.append('        iifname "%s" ip saddr %s ip daddr %s tcp dport { 80, 443 } '
                     'ct state new log prefix "vpn-flow ALLOW "%s accept'
                     % (iface, ip, m, lim))
            n += 1
        # 救急 DNS：让仍持有旧配置的客户端能解析域名（详见 _rescue_dns 注释）
        for d in RESCUE_DNS:
            for pr in ('udp', 'tcp'):
                L.append('        iifname "%s" ip saddr %s ip daddr %s %s dport 53 '
                         'ct state new log prefix "vpn-flow ALLOW "%s accept'
                         % (iface, ip, d, pr, lim))
                n += 1
        mode = u.get('mode', 'allow')
        if mode == 'deny':
            # 黑名单：先显式禁止 deny 清单目的地，再兜底放行该用户全部新连接
            deny = u.get('deny') or []
            L.append('        # %s (%s) BLACKLIST: deny %d dest, then accept all'
                     % (u.get('name', ''), ip, len(deny)))
            for a in deny:
                pm = _port_match(a.get('ports', a.get('port', '')))
                if pm is None:
                    log('skip bad port spec: %r' % (a.get('ports', a.get('port', '')),))
                    continue
                da = _daddr(a)
                if da is None:
                    log('skip empty dest: %r' % (a,))
                    continue
                for proto in _protos(a.get('proto')):
                    L.append('        iifname "%s" ip saddr %s ip daddr %s %s%s '
                             'ct state new log prefix "vpn-flow DENY "%s drop'
                             % (iface, ip, da, proto, pm, lim))
                    n += 1
                # ICMP 同理：黑名单里被禁的目的地不能靠 ping 绕过（deny 分支后面是兜底 accept）
                L.append('        iifname "%s" ip saddr %s ip daddr %s ip protocol icmp '
                         'icmp type echo-request ct state new log prefix "vpn-flow DENY "%s drop'
                         % (iface, ip, da, lim))
                n += 1
            # 黑名单模式的兜底放行：同上，不记日志（被禁目的地已在上面逐条 DENY 记录）。
            L.append('        iifname "%s" ip saddr %s ct state new accept' % (iface, ip))
            n += 1
        else:
            allow = u.get('allow') or []
            # 无授权且非全代理 -> 该用户整体上无任何放行，交由文末默认拒绝处理
            if not allow and not u.get('full_proxy'):
                continue
            L.append('        # %s (%s) allow %d%s'
                     % (u.get('name', ''), ip, len(allow),
                        ' + FULL-PROXY' if u.get('full_proxy') else ''))
            for a in allow:
                pm = _port_match(a.get('ports', a.get('port', '')))
                if pm is None:
                    log('skip bad port spec: %r' % (a.get('ports', a.get('port', '')),))
                    continue
                da = _daddr(a)
                if da is None:
                    log('skip empty dest: %r' % (a,))
                    continue
                for proto in _protos(a.get('proto')):
                    L.append('        iifname "%s" ip saddr %s ip daddr %s %s%s '
                             'ct state new log prefix "vpn-flow ALLOW "%s accept'
                             % (iface, ip, da, proto, pm, lim))
                    n += 1
                # ICMP（ping）：授权目的地范围内放行 echo-request。
                # 不放行则 ICMP 无端口、匹配不到上面 tcp/udp 规则，会被文末默认拒绝丢弃
                # （表现为「隧道是通的但 ping 不通」）。仅限 echo-request，不放开其它 ICMP 类型。
                L.append('        iifname "%s" ip saddr %s ip daddr %s ip protocol icmp '
                         'icmp type echo-request ct state new log prefix "vpn-flow ALLOW "%s accept'
                         % (iface, ip, da, lim))
                n += 1
            if u.get('full_proxy'):
                # 全代理：内网目的地（INTERNAL_NETS 之内）仍受上方 allow 清单约束；
                # 其余（外网）一律放行，并由网关既有 wg0->WAN masquerade 做 NAT 出口。
                #
                # 这里**故意不记日志**：外网放行会为每个新建连接写一条记录，而浏览器/视频/IM
                # 的 UDP 流极多（实测单账号一小时可产生 6 万+ 条，占全表 68%），
                # 审计价值却很低（外网访问不需要逐流审计）。真正要看的是「访问授权内网」
                # 与「被拒绝」两类，那两类仍然完整记录。
                L.append('        # %s (%s) FULL-PROXY: external (non-internal) accepted+NAT (no log)'
                         % (u.get('name', ''), ip))
                L.append('        iifname "%s" ip saddr %s ip daddr != { %s } ct state new accept'
                         % (iface, ip, INTERNAL_NETS))
                n += 1
                L.append('        iifname "%s" ip saddr %s ip daddr != { %s } ip protocol icmp '
                         'icmp type echo-request ct state new accept'
                         % (iface, ip, INTERNAL_NETS))
                n += 1
    L.append('')
    L.append('        # ==== default deny: unauthorized new conn, log + drop ====')
    L.append('        iifname "%s" ct state new log prefix "vpn-flow DENY "%s drop' % (iface, lim))
    L.append('    }')
    L.append('}')

    # 限速兜底：nft 的 limit 是**匹配表达式**，写在 verdict 前会把超限的连接
    # 一起拦掉（实测 5 个连接只过 2 个）。这里给每条带日志的规则补一条
    # 「去掉 log 与 limit、判词相同」的孪生规则：超限时日志停了，但该放行的
    # 照样放行、该拒绝的照样拒绝。
    if lim:
        expanded = []
        for ln in L:
            expanded.append(ln)
            if 'log prefix' in ln:
                bare = re.sub(r'\s*log prefix "[^"]*"', '', ln)
                bare = re.sub(r'\s*limit rate \S+(?:\s+burst \d+ packets)?', '', bare)
                expanded.append(bare)
        L = expanded

    return '\n'.join(L) + '\n', n


def replace_managed_block(cur, block):
    rex = re.compile(re.escape(WG_MARK_BEG) + r'[\s\S]*?' + re.escape(WG_MARK_END))
    if rex.search(cur):
        return rex.sub(lambda m: block, cur)
    return cur.rstrip('\n') + ('\n\n' if cur.strip() else '') + block + '\n'


def apply_wg(args, block):
    conf = args.wg_conf
    cur = ''
    if os.path.exists(conf):
        with open(conf, 'r', encoding='utf-8') as f:
            cur = f.read()
    new = replace_managed_block(cur, block)
    if new == cur:
        log('wg 配置无变化，跳过热加载')
        return
    tmp = conf + '.tmp'
    with open(tmp, 'w', encoding='utf-8') as f:
        f.write(new)
    os.chmod(tmp, 0o600)
    os.replace(tmp, conf)
    _, stripped, _ = run_cmd(['wg-quick', 'strip', args.iface])
    run_cmd(['wg', 'syncconf', args.iface, '/dev/stdin'], input_bytes=stripped.encode())
    log('已热加载 %d 个 peer 到 %s' % (block.count('[Peer]'), args.iface))


def apply_nft(text):
    """老版 nft 不支持 `nft -f -`，写临时文件再 -f。"""
    fd, path = tempfile.mkstemp(prefix='vpnflow-', suffix='.nft')
    try:
        with os.fdopen(fd, 'w', encoding='utf-8') as f:
            f.write(text)
        run_cmd(['nft', '-f', path])
    finally:
        try:
            os.remove(path)
        except OSError:
            pass


def write_ip2name(args, users):
    m = {}
    for u in users:
        if u.get('vpn_ip') and u.get('name'):
            m[u['vpn_ip']] = u['name']
    try:
        if not os.path.isdir(args.state_dir):
            os.makedirs(args.state_dir)
    except Exception:
        pass
    path = os.path.join(args.state_dir, 'ip2name.json')
    with open(path, 'w', encoding='utf-8') as f:
        json.dump(m, f, ensure_ascii=False, indent=2)


def sync_once(args):
    peers = fetch_peers(args)
    users = fetch_grants(args)
    log('拉取到 peers=%d users=%d' % (len(peers), len(users)))
    block = None if args.skip_wg else render_wg_block(peers)
    nft_text, rule_n = render_nft(args.iface, users, args.log_limit)

    if args.emit_wg and block is not None:
        with open(args.emit_wg, 'w', encoding='utf-8') as f:
            f.write(block + '\n')
    if args.emit_nft:
        with open(args.emit_nft, 'w', encoding='utf-8') as f:
            f.write(nft_text)

    if args.dry_run:
        log('dry-run：不下发（将生成 %d 条放行规则 + 1 条默认拒绝）' % rule_n)
        sys.stdout.write(nft_text)
        if block is not None:
            sys.stdout.write('\n' + block + '\n')
        return

    if block is not None:
        apply_wg(args, block)
    if not args.skip_nft:
        apply_nft(nft_text)
        log('已下发 nftables 执行面（%d 条放行 + 1 条默认拒绝）' % rule_n)
    try:
        write_ip2name(args, users)
    except Exception as e:
        log('写 ip2name.json 失败：%s' % e)
    try:
        n = report_wg_status(args)
        if n: log('已上报 %d 个 WireGuard peer 状态' % n)
    except Exception as e:
        log('上报 WG 状态失败：%s' % e)


def main():
    ap = argparse.ArgumentParser(description='vpn-sync 网关执行面 agent')
    ap.add_argument('--base', default=os.environ.get('VPN_BASE', 'http://127.0.0.1:8787'))
    ap.add_argument('--token', default=os.environ.get('INGEST_TOKEN', ''))
    ap.add_argument('--iface', default=os.environ.get('WG_IFACE', 'wg0'))
    ap.add_argument('--wg-conf', dest='wg_conf', default=os.environ.get('WG_CONF', '/etc/wireguard/wg0.conf'))
    ap.add_argument('--state-dir', dest='state_dir', default=os.environ.get('VPN_SYNC_STATE', '/var/lib/vpn-sync'))
    ap.add_argument('--interval', type=int, default=int(os.environ.get('VPN_SYNC_INTERVAL', '30')))
    ap.add_argument('--once', action='store_true', help='跑一轮后退出')
    ap.add_argument('--dry-run', dest='dry_run', action='store_true')
    ap.add_argument('--skip-wg', dest='skip_wg', action='store_true', help='不下发 wg（内核无 WG 模块时）')
    ap.add_argument('--skip-nft', dest='skip_nft', action='store_true')
    ap.add_argument('--peers-file', dest='peers_file', default=None, help='离线夹具：peers JSON')
    ap.add_argument('--grants-file', dest='grants_file', default=None, help='离线夹具：grants JSON')
    ap.add_argument('--emit-wg', dest='emit_wg', default=None, help='把渲染的 wg 托管块写到该文件（审查用）')
    ap.add_argument('--emit-nft', dest='emit_nft', default=None, help='把生成的 nft 规则集写到该文件（审查用）')
    ap.add_argument('--log-limit', dest='log_limit', default=os.environ.get('VPN_LOG_LIMIT', ''),
                    help='log 限速，如 "50/second"；留空不限速')
    args = ap.parse_args()

    if args.once:
        sync_once(args)
        return
    while True:
        try:
            sync_once(args)
        except Exception as e:
            log('同步失败：%s' % e)
        time.sleep(max(5, args.interval))


if __name__ == '__main__':
    main()
