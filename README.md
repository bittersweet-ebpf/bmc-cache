# BMC

单核 Vanilla Memcached-SR、BMC、eBPF+kfunc 与 Aegean 对比。本机是 server，client 由 `bench.py` 通过 SSH 拉起。

## 运行方法

在仓库根目录安装依赖并编译：

```bash
sudo ./scripts/setup.sh
./scripts/client.sh
cd project/bmc-cache
./compile.sh
```

`./compile.sh` 会编译 BMC、kfunc 基线（`kfunc/build/kmod/bmc_kfunc.ko`、`kfunc/build/bpf/bmc_kfunc_user`）、Aegean 插件（`aegean-udp/build/ext_bmc.ko`、`aegean-tcp/build/ext_bmc_tcp.ko`）和 Memcached-SR。kfunc 使用 dnf 安装的 libbpf，以及已经编译好的当前内核。Aegean 插件依赖 `../../aegean/build/core/Module.symvers`。

压测（普通用户运行，不要加 `sudo`）：

```bash
cd project/bmc-cache
python3 bench.py
python3 bench.py --exp scale --workers 8 --conns 4 --pipeline 4 --duration 10
python3 bench.py --exp rw --workers 8 --conns 4 --pipeline 4 --duration 10
python3 bench.py --exp tcp --workers 8 --conns 4 --pipeline 16 --duration 10
```

不带参数时，按本目录 `config.yaml` 的 `bench` 字段执行。当前配置会依次跑 `rw` 和 `scale`，`duration=60`、`workers=8`、`conns=4`、`pipeline=4`。命令行参数可覆盖同名配置。最新结果覆盖写入 `results/results.json`。

只测某一类实现：

```bash
python3 bench.py --exp scale --systems kfunc --workers 8 --conns 4 --pipeline 4 --duration 10
python3 bench.py --exp rw --systems aegean --workers 8 --conns 4 --pipeline 4 --duration 10
python3 bench.py --exp tcp --systems vanilla,aegean-tcp --workers 8 --conns 4 --pipeline 16 --duration 10
```

- `--exp scale`：单核纯 UDP GET
- `--exp rw`：单核读写比 100:0 / 90:10 / 50:50 / 10:90
- `--exp tcp`：单核 Pipelined TCP GET
- `--systems`：`vanilla,bmc,kfunc,aegean,aegean-tcp`；`scale`/`rw` 默认前四项，`tcp` 默认 `vanilla,aegean-tcp`
- 网站数据：`python3 ../../website/compile.py` 读取各项目的 `config.yaml` 与 `results/results.json`

Server / client IP 与 SSH 端口来自 `config.yaml`。网卡在 `bench.py` 中固定为 server `eth1`、client `eth1`。Memcached 监听 `11211`，单核运行。

## 结果

测试条件：server `21.130.209.150:11211`（`eth1`，1 core），client `21.130.209.230`（`eth1`），UDP，Zipf，1000 keys，32B value，workers=8，conns=4，pipeline=4，warmup=1s，duration=10s。

### scale：单核纯 GET

| System | Throughput (MOPS) | P50 (us) | P99 (us) |
| :--- | :---: | :---: | :---: |
| Vanilla (Memcached-SR) | 0.173 | 840.5 | 1215.5 |
| BMC | 0.586 | 214.6 | 293.2 |
| eBPF+kfunc BMC | 0.582 | 215.8 | 289.0 |

BMC / Vanilla = **3.39x**  
kfunc / Vanilla = **3.36x**

### rw：单核读写比

| GET:SET | Vanilla (MOPS) | BMC (MOPS) | kfunc (MOPS) | BMC / Vanilla | kfunc / Vanilla |
| :---: | :---: | :---: | :---: | :---: | :---: |
| 100:0 | 0.173 | 0.570 | 0.572 | 3.30x | 3.31x |
| 90:10 | 0.174 | 0.547 | 0.559 | 3.14x | 3.21x |
| 50:50 | 0.180 | 0.336 | 0.569 | 1.87x | 3.16x |
| 10:90 | 0.172 | 0.188 | 0.581 | 1.09x | 3.38x |

### rw 明细

| System | SET Ratio | Throughput (MOPS) | Gets | Sets | P50 (us) | P99 (us) | Timeouts |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| Vanilla (Memcached-SR) | 0.00 | 0.173 | 1725810 | 0 | 855.5 | 1245.5 | 0 |
| Vanilla (Memcached-SR) | 0.10 | 0.174 | 1567874 | 174604 | 721.4 | 1138.8 | 0 |
| Vanilla (Memcached-SR) | 0.50 | 0.180 | 901860 | 901676 | 697.0 | 1102.0 | 0 |
| Vanilla (Memcached-SR) | 0.90 | 0.172 | 172394 | 1545819 | 731.6 | 1134.6 | 0 |
| BMC | 0.00 | 0.570 | 5700485 | 0 | 222.0 | 300.2 | 0 |
| BMC | 0.10 | 0.547 | 4920867 | 545418 | 222.8 | 567.6 | 0 |
| BMC | 0.50 | 0.336 | 1684662 | 1679764 | 340.0 | 814.7 | 1063 |
| BMC | 0.90 | 0.188 | 189123 | 1689980 | 473.3 | 903.3 | 6731 |
| eBPF+kfunc BMC | 0.00 | 0.572 | 5723437 | 0 | 220.6 | 291.2 | 0 |
| eBPF+kfunc BMC | 0.10 | 0.559 | 5033386 | 557853 | 224.8 | 302.2 | 0 |
| eBPF+kfunc BMC | 0.50 | 0.569 | 2842531 | 2842614 | 221.9 | 293.6 | 0 |
| eBPF+kfunc BMC | 0.90 | 0.581 | 581971 | 5231381 | 215.5 | 293.4 | 0 |
