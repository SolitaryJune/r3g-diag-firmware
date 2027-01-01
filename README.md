# 小米 R3G 无线诊断固件 · V5.1 Final

构建目录（新加坡 ARM64 服务器）：`~/r3g-diag-v51/`

## 产物清单（`out/`）
- `r3g-diag-v5.1-squashfs-kernel1.bin` — **2,812,322 字节（2.68 MiB < 4MB 硬门禁，余量 1.32 MiB，+0B 内核增量）**
- `r3g-diag-v5.1-squashfs-rootfs0.bin` — **4,849,664 字节（4.62 MiB UBI，含极简 LuCI + `r3g-capd` + `/diag/` SPA）**
- `r3g-diag-v5.1-squashfs-sysupgrade.bin` — **6,605,946 字节（6.30 MiB，网页/命令行升级包）**
- `r3g-diag-v5.1-rescue-initramfs-kernel.bin` — **5.5 MiB 极简救砖 initramfs（无 GUI）**
- `r3g-capd_5.1.0-1_mipsel_24kc.ipk` — **28 KB**（Strip 后 ELF **65,576 字节 / 64.0 KB**，仅依赖 `libnl-tiny.so.1` + `libgcc_s.so.1` + `libc.so`）

## 默认配置
- 管理 IP：`192.168.77.1/24`（支持千兆 LAN 直连 + 管理热点）
- 管理热点：`R3G-Diag` / 密码：`R3GDiag2026`（默认 2.4G 管理 + 5G `mon0` 监听）
- 登录账号：`root` / `admin`
- 诊断控制台：`http://192.168.77.1/diag/` ｜ 极简 LuCI：`http://192.168.77.1/cgi-bin/luci`
- Mac Wireshark 实时流：`curl -sN http://192.168.77.1:8088/live.pcap | wireshark -k -i -`
- Reset 键：短按 1–4s 触发 `safe.reset` 恢复默认热点；长按 ≥10s 才恢复出厂。

## 复现构建与测试
```bash
./build.sh
./tests/test_core
```
