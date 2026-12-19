# BMC

单核 Vanilla Memcached-SR 与 BMC 对比。本机是 server，client 由 `bench.py` 通过 SSH 拉起。

## 运行方法

在仓库根目录安装依赖并编译：

```bash
sudo ./scripts/setup.sh
./scripts/client.sh
cd project/bmc-cache
./compile.sh
```

压测（普通用户运行，不要加 `sudo`）：

```bash
cd project/bmc-cache
python3 bench.py --exp scale --workers 8 --conns 4 --pipeline 4 --duration 10
python3 bench.py --exp rw --workers 8 --conns 4 --pipeline 4 --duration 10
```

- `--exp scale`：单核纯 UDP GET
- `--exp rw`：单核读写比 100:0 / 90:10 / 50:50 / 10:90

Server / client IP 与 SSH 端口来自 `config.yaml`。网卡在 `bench.py` 中固定为 server `eth1`、client `eth1`。Memcached 监听 `11211`，单核运行。

## 结果

测试条件：server `21.130.209.150:11211`（`eth1`，1 core），client `21.130.209.230`（`eth1`），UDP，Zipf，1000 keys，32B value，workers=8，conns=4，pipeline=4，warmup=1s，duration=10s。

### scale：单核纯 GET

| System | Throughput (MOPS) | P50 (us) | P99 (us) |
| :--- | :---: | :---: | :---: |
| Vanilla (Memcached-SR) | 0.173 | 840.5 | 1215.5 |
| BMC | 0.586 | 214.6 | 293.2 |

BMC / Vanilla = **3.39x**

### rw：单核读写比

| GET:SET | Vanilla (MOPS) | BMC (MOPS) | BMC / Vanilla |
| :---: | :---: | :---: | :---: |
| 100:0 | 0.173 | 0.570 | 3.30x |
| 90:10 | 0.174 | 0.547 | 3.14x |
| 50:50 | 0.180 | 0.336 | 1.87x |
| 10:90 | 0.172 | 0.188 | 1.09x |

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
