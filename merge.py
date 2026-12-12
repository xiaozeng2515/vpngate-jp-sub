#!/usr/bin/env python3
"""Merge: free-node subscription (front / dialer) + VPN Gate JP pool (exit)
-> one Mihomo config sub.yaml.

Chain: client -> front node (free-node-sub top 20) -> JP home-broadband
OpenVPN node -> internet. Exit IP is the JP residential one.

Zero dependencies. Any failure exits non-zero and leaves sub.yaml untouched.
"""
import base64, json, re, sys, urllib.parse, urllib.request

FRONT_SUB_URL = "https://raw.githubusercontent.com/xiaozeng2515/free-node-sub/main/sub.txt"
FRONT_TOP_N = 20
JP_YAML = "vpngate-jp.yaml"
OUT = "sub.yaml"


def q(s):
    """YAML double-quoted scalar (JSON string syntax is valid YAML here)."""
    return json.dumps(str(s), ensure_ascii=False)


def b64d(s):
    s = s.strip().replace("-", "+").replace("_", "/")
    s += "=" * (-len(s) % 4)
    return base64.b64decode(s)


def parse_ss(uri):
    body = uri[5:].split("#")[0]
    plugin = None
    if "?" in body:
        body, qs = body.split("?", 1)
        plugin = urllib.parse.parse_qs(qs).get("plugin", [None])[0]
    if plugin:
        return None  # plugin variants: skip, plenty of plain nodes
    if "@" in body:
        userinfo, hostport = body.rsplit("@", 1)
        try:
            method, password = b64d(urllib.parse.unquote(userinfo)).decode().split(":", 1)
        except Exception:
            method, password = urllib.parse.unquote(userinfo).split(":", 1)
    else:
        decoded = b64d(body).decode()
        cred, hostport = decoded.rsplit("@", 1)
        method, password = cred.split(":", 1)
    host, port = hostport.rsplit(":", 1)
    return {"type": "ss", "server": host.strip("[]"), "port": int(port),
            "cipher": method, "password": password, "udp": True}


def parse_vmess(uri):
    d = json.loads(b64d(uri[8:].split("#")[0]))
    net = (d.get("net") or "tcp").lower()
    if net not in ("tcp", "ws", "grpc", "h2", "http"):
        return None
    p = {"type": "vmess", "server": d["add"], "port": int(d["port"]),
         "uuid": d["id"], "alterId": int(d.get("aid") or 0),
         "cipher": d.get("scy") or "auto", "udp": True}
    if (d.get("tls") or "").lower() == "tls":
        p["tls"] = True
        if d.get("sni"):
            p["servername"] = d["sni"]
    if net == "ws":
        p["network"] = "ws"
        p["ws-opts"] = {"path": d.get("path") or "/"}
        if d.get("host"):
            p["ws-opts"]["headers"] = {"Host": d["host"]}
    elif net == "grpc":
        p["network"] = "grpc"
        p["grpc-opts"] = {"grpc-service-name": d.get("path") or ""}
    elif net in ("h2", "http"):
        p["network"] = "h2"
        p["h2-opts"] = {"path": d.get("path") or "/",
                        "host": [d["host"]] if d.get("host") else []}
    return p


def parse_vless(uri):
    u = urllib.parse.urlsplit(uri)
    qs = {k: v[0] for k, v in urllib.parse.parse_qs(u.query).items()}
    net = (qs.get("type") or "tcp").lower()
    if net not in ("tcp", "ws", "grpc"):
        return None
    p = {"type": "vless", "server": u.hostname, "port": u.port,
         "uuid": urllib.parse.unquote(u.username or ""), "udp": True}
    sec = (qs.get("security") or "none").lower()
    if sec in ("tls", "reality"):
        p["tls"] = True
        if qs.get("sni"):
            p["servername"] = qs["sni"]
        if qs.get("fp"):
            p["client-fingerprint"] = qs["fp"]
    if sec == "reality":
        if not qs.get("pbk"):
            return None
        p["reality-opts"] = {"public-key": qs["pbk"]}
        if qs.get("sid"):
            p["reality-opts"]["short-id"] = qs["sid"]
    if qs.get("flow"):
        p["flow"] = qs["flow"]
    if net == "ws":
        p["network"] = "ws"
        p["ws-opts"] = {"path": qs.get("path") or "/"}
        if qs.get("host"):
            p["ws-opts"]["headers"] = {"Host": qs["host"]}
    elif net == "grpc":
        p["network"] = "grpc"
        p["grpc-opts"] = {"grpc-service-name": qs.get("serviceName") or ""}
    return p


def parse_trojan(uri):
    u = urllib.parse.urlsplit(uri)
    qs = {k: v[0] for k, v in urllib.parse.parse_qs(u.query).items()}
    net = (qs.get("type") or "tcp").lower()
    if net not in ("tcp", "ws", "grpc"):
        return None
    p = {"type": "trojan", "server": u.hostname, "port": u.port,
         "password": urllib.parse.unquote(u.username or ""), "udp": True}
    if qs.get("sni"):
        p["sni"] = qs["sni"]
    if qs.get("allowInsecure") in ("1", "true"):
        p["skip-cert-verify"] = True
    if net == "ws":
        p["network"] = "ws"
        p["ws-opts"] = {"path": qs.get("path") or "/"}
        if qs.get("host"):
            p["ws-opts"]["headers"] = {"Host": qs["host"]}
    elif net == "grpc":
        p["network"] = "grpc"
        p["grpc-opts"] = {"grpc-service-name": qs.get("serviceName") or ""}
    return p


def parse_hy2(uri):
    u = urllib.parse.urlsplit(uri)
    qs = {k: v[0] for k, v in urllib.parse.parse_qs(u.query).items()}
    p = {"type": "hysteria2", "server": u.hostname, "port": u.port,
         "password": urllib.parse.unquote(u.username or "")}
    if qs.get("sni"):
        p["sni"] = qs["sni"]
    if qs.get("insecure") in ("1", "true"):
        p["skip-cert-verify"] = True
    if qs.get("obfs"):
        p["obfs"] = qs["obfs"]
        if qs.get("obfs-password"):
            p["obfs-password"] = qs["obfs-password"]
    return p


PARSERS = {"ss://": parse_ss, "vmess://": parse_vmess, "vless://": parse_vless,
           "trojan://": parse_trojan, "hy2://": parse_hy2,
           "hysteria2://": parse_hy2}


def fetch_front():
    req = urllib.request.Request(FRONT_SUB_URL, headers={"User-Agent": "Mozilla/5.0"})
    raw = urllib.request.urlopen(req, timeout=30).read().decode().strip()
    try:
        text = b64d(raw).decode("utf-8", errors="replace")
    except Exception:
        text = raw
    nodes, seen = [], set()
    for line in text.splitlines():
        line = line.strip()
        for prefix, fn in PARSERS.items():
            if line.startswith(prefix):
                try:
                    p = fn(line)
                except Exception:
                    p = None
                if p and p.get("server") and p.get("port"):
                    key = (p["type"], p["server"], p["port"])
                    if key not in seen:
                        seen.add(key)
                        nodes.append(p)
                break
        if len(nodes) >= FRONT_TOP_N:
            break
    return nodes


def emit_proxy(name, p, indent=2):
    lines = [" " * indent + "- name: " + q(name)]
    pad = " " * (indent + 2)
    for k, v in p.items():
        if isinstance(v, dict):
            lines.append(pad + k + ":")
            for k2, v2 in v.items():
                if isinstance(v2, dict):
                    lines.append(pad + "  " + k2 + ":")
                    for k3, v3 in v2.items():
                        lines.append(pad + "    " + k3 + ": " + q(v3))
                elif isinstance(v2, list):
                    lines.append(pad + "  " + k2 + ": [" +
                                 ", ".join(q(x) for x in v2) + "]")
                else:
                    lines.append(pad + "  " + k2 + ": " +
                                 (q(v2) if isinstance(v2, str) else
                                  str(v2).lower() if isinstance(v2, bool) else str(v2)))
        elif isinstance(v, bool):
            lines.append(pad + k + ": " + str(v).lower())
        elif isinstance(v, int):
            lines.append(pad + k + ": " + str(v))
        else:
            lines.append(pad + k + ": " + q(v))
    return "\n".join(lines)


def jp_blocks():
    """Extract proxy blocks + names from build_clash.py output, add dialer."""
    text = open(JP_YAML, encoding="utf-8").read()
    m = re.search(r"^proxies:\n(.*?)\nproxy-groups:", text, re.S | re.M)
    if not m:
        raise ValueError("no proxies section in " + JP_YAML)
    section = m.group(1)
    blocks = re.split(r"(?m)^(?=  - name: )", section)
    out, names = [], []
    for b in blocks:
        b = b.rstrip("\n")
        if not b.strip():
            continue
        nm = re.search(r'^- name: "([^"]+)"', b, re.M) or \
            re.search(r'  - name: "([^"]+)"', b)
        if not nm:
            continue
        names.append(nm.group(1))
        out.append(b + '\n    dialer-proxy: "前置"')
    return out, names


def main():
    front = fetch_front()
    if len(front) < 3:
        print("ERROR: only %d front nodes parsed; keeping old %s" % (len(front), OUT),
              file=sys.stderr)
        return 1
    jp, jp_names = jp_blocks()
    if not jp_names:
        print("ERROR: no JP nodes; keeping old %s" % OUT, file=sys.stderr)
        return 1

    front_names, front_blocks = [], []
    for i, p in enumerate(front, 1):
        name = "前置-%02d-%s" % (i, p["type"])
        front_names.append(name)
        front_blocks.append(emit_proxy(name, p))

    def group_members(names):
        return "\n".join("      - " + q(n) for n in names)

    yaml = """# 日本家宽 Mihomo 订阅：免费节点前置出境 -> VPN Gate 日本家宽出口
# 自动生成，每小时刷新。客户端需 Mihomo 内核 >= 1.19.34（ClashMi 等）。
mixed-port: 7890
allow-lan: false
mode: rule
log-level: info
ipv6: false
dns:
  enable: true
  ipv6: false
  enhanced-mode: fake-ip
  fake-ip-range: 198.18.0.1/16
  nameserver:
    - https://8.8.8.8/dns-query#家宽出口
    - https://1.1.1.1/dns-query#家宽出口
  default-nameserver:
    - 223.5.5.5

proxies:
%s
%s

proxy-groups:
  - name: "前置"
    type: url-test
    url: "https://1.1.1.1/cdn-cgi/trace"
    expected-status: 200
    interval: 180
    tolerance: 80
    lazy: false
    proxies:
%s
  - name: "家宽出口"
    type: url-test
    url: "https://1.1.1.1/cdn-cgi/trace"
    expected-status: 200
    interval: 180
    tolerance: 80
    lazy: false
    proxies:
%s
  - name: "总出口"
    type: fallback
    url: "https://1.1.1.1/cdn-cgi/trace"
    expected-status: 200
    interval: 180
    lazy: false
    proxies:
      - "家宽出口"
      - "前置"
      - REJECT
  - name: "节点选择"
    type: select
    proxies:
      - "总出口"
      - "家宽出口"
      - "前置"

rules:
  - MATCH,节点选择
""" % ("\n".join(front_blocks), "\n".join(jp),
       group_members(front_names), group_members(jp_names))

    tmp = OUT + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        f.write(yaml)
    import os
    os.replace(tmp, OUT)
    print("front=%d jp=%d -> %s" % (len(front_names), len(jp_names), OUT))
    return 0


if __name__ == "__main__":
    sys.exit(main())
