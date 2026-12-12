# vpngate-jp-sub — 日本家宽 Mihomo 订阅

链路：客户端 → 免费节点前置（[free-node-sub](https://github.com/xiaozeng2515/free-node-sub) 前 20）→ VPN Gate 日本家宽 OpenVPN 节点 → 网站。出口 IP 是日本居民家宽。

- 订阅链接：https://raw.githubusercontent.com/xiaozeng2515/vpngate-jp-sub/main/sub.yaml
- 每小时自动刷新（GitHub Actions）；任一步失败保留旧订阅不清空。
- 客户端需 Mihomo 内核 ≥ 1.19.34（ClashMi / FlClash 等）；Shadowrocket 不支持 OpenVPN 节点。
- 日本池薄（约 8 个）、志愿者节点说关机就关机，靠自动换班；重要账号/支付不要走这条线。

`build_clash.py` vendored 自 [erick-hj010/vpngate-auto-sub](https://github.com/erick-hj010/vpngate-auto-sub)（MIT，见 LICENSE-vpngate-auto-sub）；节点来源 VPN Gate（筑波大学公开学术项目）。
