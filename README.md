# netflow-monitor

NAS 流量监控：实时曲线（滚轮缩放 1 秒 ~ 24 小时）、总量、每日历史、按容器 / 系统服务 / 应用细分上下行，可切换物理网口。

访问：`http://<NAS_IP>:9877`

## 为什么不是普通的 docker stats 方案

这台机器上 5 个主力容器都是 `host` 网络（MP、Emby、qb、TR、v2raya），
`docker stats` 的 NetIO 对它们全部失效——共享宿主机网络栈，容器看到的网卡就是 `enp1s0` 本身。

飞牛自带应用更麻烦：`trim.media`、`openclaw`、`NodeBabyLink` 全挤在
`system.slice/trim_app_center.service` 这一个 cgroup 里，按 cgroup 只能算出总和。

所以用了两套采集，各管一段：

| 数据源 | 覆盖对象 | 精度 |
|---|---|---|
| `nftables socket cgroupv2` | 容器、systemd 服务 | 内核字节计数，精确 |
| `nethogs -t` 进程采样 | 飞牛应用、三方应用（挤在同一 cgroup 的进程） | 速率×间隔积分，近似 |
| `/proc/net/dev`（每秒） | 每个物理网口 | 精确，用于总量与首页曲线 |

## 架构

```
netflow-monitor (network_mode: host, pid: host, cgroup: host, privileged)
├── app/main.py      采集 + Flask API
├── app/static/      前端单页（无 CDN 依赖）
└── /data/netflow.db SQLite（samples 3天 / iface_samples 3天 / hourly / daily 永久）
```

采集节奏：网口 1 秒（写 `iface_samples`），nft 每 5 秒差分一次，nethogs 每 5 秒一轮，
实体列表每 60 秒 reconcile。

## 自动发现（新装应用 / 新容器要不要手动加）

**不需要手动加，全自动**，但分三条路径：

| 对象 | 发现方式 | 生效时间 |
|---|---|---|
| 新建的 Docker 容器 | 每 60 秒调 `/containers/json` 扫一遍，按 `system.slice/docker-<id>.scope` 存在与否确认 | ≤ 60 秒 |
| 新装的飞牛应用 / 三方服务 | 每 60 秒扫 `/sys/fs/cgroup/system.slice/*.service` | ≤ 60 秒 |
| 任何产生流量的进程 | nethogs 按进程名自动归集，无需注册 | ≤ 5 秒 |

容器按网络模式分两条采集路径，这点很关键：

| 网络模式 | 采集方式 |
|---|---|
| `host` | 宿主机 nft `socket cgroupv2`，精确到内核字节计数 |
| `bridge` / 自定义网络 | `nsenter -t <pid> -n` 进容器自己的 netns，在 `inet acctc` 表里全量计数 |

**为什么 bridge 容器不能共用宿主机那套**：它的包在宿主机上走 `forward` 链（veth → bridge → 物理网卡），
既不过 `output` 也不过 `input`，而且转发包没有本地 socket，`socket cgroupv2` 匹配不到——规则建得出来，
`packets` 恒为 0。实测：`bitmatrix-web` 用宿主机规则统计了 0，用 netns 方案统计出 21MB。

容器重建后 netns 会换新的，旧规则随之消失。程序用 `cgroup.procs` 里的 pid 变化来识别，
重新执行 `ensure_ns()` 建表和计数规则，所以**重建容器不用管，下一轮自动接上**。

不会自动纳入的情况：

- 跑在 `user.slice` / `machine.slice` 而不是 `system.slice` 的进程，不会被识别成「服务」实体，
  但 nethogs 仍会按进程名统计它的流量。
- 内核态转发（iptables 规则转发、`docker-proxy` 端口转发）没有对应的用户态进程，不归属任何实体。

## 三个页面

| 页面 | 内容 |
|---|---|
| **仪表盘** | 10 个指标块（今日/昨日/本周/本月/总计 + 实时速率）→ 实时流量曲线（可缩放/平移 + 24h 总览条 + 区间统计）→ 双圆环速率表 + 实时占用排行 |
| **应用明细** | 全部实体表格：实时速率、今日、近 7 天、累计、最后活跃；按容器/服务/应用筛选 + 名称搜索 |
| **历史记录** | 按天列表、当日总量、24 小时分布、当日各实体明细 |

点任意一行打开右侧抽屉，看单个实体的完整画像：

- 8 个指标：实时 ↓↑、今日 ↓↑、昨日合计、近 7 天、近 30 天、累计
- 单日峰值
- **今日逐时**（24 根柱）、**近 30 天**（30 根柱）、**最近 30 分钟**（按分钟）

**配色语义：上传=橙（`--up #f59e0b`）、下载=绿（`--dn #22c55e`）。**
指标块、曲线、圆环、排行条、表格数字、抽屉图表统一用这一套，蓝色只留作界面点缀，不参与数据表达。

**材质**：所有面板是玻璃（`backdrop-filter: blur(18px) saturate(160%)` + 半透明渐变 + 顶部内高光 +
外投影），背景是一层 canvas 粒子（~64 个漂浮光点 + 近邻连线 + 6 团缓慢漂移的柔光）。
粒子层 `#fx` 固定在最底层、`pointer-events:none`，透过玻璃形成模糊光晕；30fps、页面隐藏时暂停。

支持用 hash 直接打开：`#detail`、`#hist`、`#key=docker:qbittorrent`、`#span=60`（指定曲线窗口秒数）。

## 实时曲线与网口选择

数据源：`/api/series`，按秒表 `iface_samples` 聚合。

- **滚轮缩放**：以鼠标位置的时间点为锚，倍率 `e^(±0.22)` 每格；范围硬限制 **1 秒 ~ 86400 秒（24h）**
- **拖动平移**：拖到右端自动回到「实时跟随」；点「重置」恢复 5 分钟窗口
- **24h 总览条**：底部细条画全天曲线 + 当前窗口高亮，点击跳转、拖动平移
- **区间统计**：总上传/平均/峰值 + 总下载/平均/峰值，按当前可见范围实时算
- **聚合**：`bucket = max(1, span/700)`，1 秒窗口=1 秒粒度，24 小时窗口≈123 秒/点，最多约 700 点
- **网口选择**：右上角下拉，来自 `/api/interfaces`（只暴露有 `device` 链接的物理网口）。
  切换后曲线与该网口的实时速率一起切换；顶部卡片仍是整机总量。

## 显示器适配

横向按视口宽度分档，重点是"宽屏下内容不要被拉散"：

| 视口宽度 | 布局 |
|---|---|
| < 760px | 指标块 2 列；曲线、仪表、排行依次堆叠 |
| 760–1240px | 指标块 3 列 |
| ≥ 1240px | 指标块 **5 列 × 2 行**（上排上传系列、下排下载系列） |
| ≤ 1180px | 明细表隐藏「昨日」列，避免过挤 |

首页是三段栅格：`auto`（指标块）/ `minmax(220px,1.6fr)`（曲线卡）/ `minmax(170px,.95fr)`（圆环 + 排行）。

### 纵向：一屏显示，不出现页面滚动

`min-width:1000px` 且 `min-height:640px` 时启用「锁定视口」模式：

- `body{height:100vh;overflow:hidden}`，整页固定一屏；`header` + 指标卡按内容高度，主区 `flex:1` 吃掉剩余空间
- 圆环 SVG 高度用 `clamp(92px, 15vh, 190px)` 跟随视口，曲线区 `flex:1` 吃掉剩余空间
- **排行列表、明细表、历史页各自内部滚动**，不会把页面撑长
- 排行行数按可视高度取整（`fitLiveRows()` 在 `requestAnimationFrame` 里算），底部不会出现半行
- 窄屏（1000–1400）用 `grid-template-rows:auto minmax(0,1fr)`，保证排行面板不会被仪表挤到视口外

实测：1920×1010、1896×918、1256×668 三种视口下 `document.scrollHeight == clientHeight`，即首页无需下拉。

`≥1400px` 档的关键点：

- 实时排行不再拉成满屏长条，条宽约 720px
- 明细表数字列定宽 168px，名称列吸收剩余宽度

改这块 CSS 时注意两个坑：

1. 给 `#dash` 设 `display` 会**覆盖 `hidden` 的 `display:none`**，导致切页时两页叠在一起。
   文件顶部有一条 `[hidden]{display:none!important}` 兜底，别删。
2. hash 与元素 id 同名（`#hist`）会被浏览器当锚点滚动，把 header 顶出视口。
   `applyHash()` 末尾有 `scrollTo(0,0)` 处理。

## API

| 接口 | 说明 |
|---|---|
| `GET /api/overview?iface=` | 今日 / 昨日 / 本周 / 本月 / 累计 的上下行总量、实时速率（按网口）、实时排行 |
| `GET /api/interfaces` | 物理网口列表：名称、是否 up、速率、当前上下行 |
| `GET /api/series?iface=&span=&end=` | 网口时序：`span` 秒窗口（1~86400）、`bucket` 秒聚合，返回 `[ts, rx/s, tx/s]` |
| `GET /api/entities` | 全部实体一览（实时 + 今日/昨日/近7天/累计 + 在线状态） |
| `GET /api/entity?key=` | 单实体详情（各时间跨度合计 + 逐时 + 30 天 + 最近 30 分钟） |
| `GET /api/days?n=90` | 每日总量列表 |
| `GET /api/day/<YYYY-MM-DD>` | 某天的 24 小时分布 + 实体明细 |
| `GET /api/version` | 版本号、构建时间、运行时长（页面角标的数据源） |
| `GET /api/health` | 版本号、实体数、最后采样时间、运行时长 |

`key` 的格式：`docker:<容器名>`、`svc:<systemd unit 名>`、`app:<进程名>`。
容器用**名字**而不是 ID，这样容器重建后历史数据能连上。

## 版本号

页头标题下面那行小字（`v1.0.0 · 11-25 22:38`）就是版本，用来回答「我现在看的是哪一版」。

- **版本号**：`app/main.py` 里的 `APP_VERSION`，**唯一来源**。前端不写死，靠 `/api/version` 取，
  避免出现「页面显示 v1.0 而代码已是 v1.2」。
- **构建时间**：取 `main.py` 与 `static/index.html` 两者较新的 `mtime`，每次请求现算。
  覆盖文件即自动前移，不需要人工维护；所以角标时间 = 这份代码的部署时刻。
- **改动规则**：加接口 / 加功能 → minor +1；只修 bug → patch +1；重写或不兼容 → major +1。

`/` 返回 `Cache-Control: no-cache`，浏览器每次回源校验，改完刷新就能看到，不会吃到旧页。

## 部署

```bash
cd /vol2/1000/Docker/netflow
sudo docker compose up -d --no-build
```

镜像构建（注意用传统 builder，buildkit 走 fnOS 的镜像加速器会 401）：

```bash
sudo DOCKER_BUILDKIT=0 docker build -t netflow-monitor:latest .
```

## 五个踩过的坑（改代码时别踩回去）

**1. `cgroup: host` 必须开**

Docker 默认 private cgroup namespace。容器里写
`socket cgroupv2 level 2 "system.slice/docker-xxx.scope"`，路径会按容器自己的
cgroup 根解析，规则建得出来但**永远 packets 0**。实测同一张表里：

```
容器内建的规则 → counter packets 0 bytes 0
宿主机建的规则 → counter packets 1438 bytes 2212712
```

**2. 不要用 `nft -j list table` 采样**

164 条 socket 规则导出成 JSON 要 **2.8 秒**，5 秒采一次会让 nft 进程堆积、CPU 打满
（实测 106%）。用 `nft -j list counters` 只要 **34ms**。

**3. 建 counter 和建规则要分两次提交**

同一事务里"`add counter` + `add rule ... counter name X`"，规则会绑到空对象上，
counter 恒为 0。必须先提交 counter，再提交规则。

**4. bridge 网络容器在宿主机上统计不到**

容器流量走 `forward` 链，`output`/`input` hook 收不到；转发包也没有本地 socket，
`socket cgroupv2` 匹配不上。表现为：容器出现在实体列表里，但流量永远是 0。
必须进容器 netns 单独计数（见「自动发现」）。这个坑很容易误判成「容器没接入」，
其实是「接入了但采不到数」。

**5. 速率的分母必须是浮点时长**

用 `int(time.time())` 做差分分母，会把 1.9 秒的流量算成 1 秒，出现**超过千兆线速的尖峰**
（实测 Y 轴被顶到 150MB/s、区间总量虚高 8 倍）。改成 `time.time()` 浮点差，
并按固定 1 秒节拍推进；跨秒抖动时把增量均摊回缺失的秒，保证曲线不断档、不虚高。

## 已知限制

- **总量 ≠ 各实体之和**：容器明细是"设备视角"（入/出各记一次，容器间通信会各算一遍），
  网卡总量是"线路视角"。看排行看相对值，看总量看今日/累计卡片。
- **nethogs 是采样积分**，不是内核计数，长时间累计有 5~10% 偏差；容器和服务走 nft，
  不受影响。
- **bridge 容器是「网卡视角」**：统计的是容器 eth0 的收发，同一 bridge 上两个容器互传数据时，
  双方各记一次。host 容器走 socket 归因，口径略有差异，跨类型比较只看数量级。
- **v2raya 代理会改变归因**：被 TPROXY 接管的连接，流量记在 v2raya 名下而不是原应用。
- `pid:xxxxx` 表示进程已退出或 exe 不可读，只能拿到 pid。
- nethogs 在满速下载时约占 2~5% CPU；每个 bridge 容器每次采样多一次 `nsenter`（约 15ms），
  4 个 bridge 容器实测增加 2~3% CPU。
- **24 小时窗口刚上线时是稀疏的**：`iface_samples` 从部署那一刻开始记，曲线最长看 24h、
  保留 3 天；刚部署时 24h 视图只有右侧一小段，属正常，跑满一天后才会铺满。
- **数据不足时"今日 = 近 7 天 = 累计"是正常的**：`daily` 只有几天记录时三个数自然相同，
  跑满一周后才会分开。同理"最近 30 分钟"依赖 `samples`（只保留 3 天），更早的时段看逐时/按天。

## 运维

```bash
cd /vol2/1000/Docker/netflow
sudo docker logs netflow-monitor | tail -20    # 看 nft 规则同步情况
curl -s http://127.0.0.1:9877/api/health       # 实体数 / 最后采样时间
sudo nft list table inet acct | head -20       # 宿主机侧规则（host 实体）

# bridge 容器的计数规则在它自己的 netns 里
PID=$(docker inspect <容器名> -f '{{.State.Pid}}')
sudo nsenter -t $PID -n nft list table inet acctc
sudo nsenter -t $PID -n nft list counters      # c_in / c_out
```

查曲线数据（按秒表）：

```bash
# 最近 5 分钟原始点（rx/tx 为字节/秒）
curl -s 'http://127.0.0.1:9877/api/series?iface=enp1s0&span=300' | head -c 300
# 表内行数 / 时间跨度
sudo docker exec netflow-monitor python3 -c "import sqlite3;c=sqlite3.connect('/data/netflow.db');print(c.execute('select count(*),min(ts),max(ts) from iface_samples').fetchone())"
```

宿主机重启后 nft 规则会丢，容器启动时会自动重建（counter 从 0 重新累计，
第一次采样只记基线，不会把历史值当成新增量）。
