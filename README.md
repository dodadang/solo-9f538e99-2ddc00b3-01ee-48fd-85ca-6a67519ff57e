# 虚拟网关换机断时长 · 单 VLAN 演练台

旧路由器退役前，用一个 **FastAPI + 本机 UDP 以太网帧隧道**的单 VLAN 演练，
测量虚拟网关从旧机切换到新机时业务中断多久。两台路由器共用同一个虚拟 MAC/IP；
交换机按**实收帧的源 MAC** 学习端口，未知单播泛洪；可在 `/docs` 设置探测/切换时刻、
MAC 表项老化时间与无偿 ARP（GARP）发包上限，并可模拟首份通告丢失（丢帧仍占额度）。
针对**长时间高频换机探测**，还可设置**探测记录上限**与**每包应答时限**：
待回包记录与留作查询的明细共用上限，满额先回收最早发出的已应答/超时记录，
全部在等应答时可跳过采样点或等待空位（仍按原定时间停发）。
恢复时长只以**换机后实发探测**为准，按主机**经 UDP 实收的首个时限内匹配应答**计算；
ICMP 首部序号回绕也按载荷完整序号认准对应探测；全程无有效应答则明确报“尚未恢复”。

---

## 1. 实现概览

### 1.1 拓扑与身份

一次演练在 `127.0.0.1` 上建立 6 个临时 UDP 端点（端口由操作系统分配，演练结束即关闭），
UDP 数据报的载荷就是**完整的 Ethernet II 帧字节**（不是 JSON 包装的“帧描述”）：

```
探测主机 H   MAC 02:10:00:00:00:0a   IP 192.168.10.10
   │  UDP（原始 Ethernet 帧）
   ▼
交换机 S    三个端口各一个 UDP 端点
   ├─ P0 (p0_host)  ↔ 主机 H
   ├─ P1 (p1_old)   ↔ 旧路由器 R_old   （初始 active）
   └─ P2 (p2_new)   ↔ 新路由器 R_new   （切换后 active）

R_old / R_new 共用：虚拟 MAC 02:00:00:00:00:01，虚拟 IP 192.168.10.1
```

代码模块：

| 文件 | 职责 |
| --- | --- |
| `app/frames.py` | 标准库手工编解码 Ethernet II / IPv4 / ICMP Echo / ARP（含 RFC1071 校验和）、构造探测帧与无偿 ARP |
| `app/models.py` | `DrillConfig` 参数模型（带中文说明、范围与调度校验）与结果模型 |
| `app/engine.py` | UDP 端点、交换机 MAC 学习/老化/泛洪/精确转发、主机应答匹配、路由器应答、探测与 GARP 时间线、恢复度量与计数 |
| `app/main.py` | FastAPI 路由：`/docs`（本地托管 Swagger UI）、`/` 控制台、`/health`、`/api/drills*` |
| `app/dashboard.py` | 无外部依赖的内置控制台页面（参数表单 + 四个场景预设 + 实时事件/探测/MAC 表） |
| `app/static/swagger/` | 本地化的 Swagger UI 资源（离线 `/docs` 可用） |
| `scripts/selftest.py` | 验收自测：4 个场景、52 条断言，支持 HTTP 与 `--inprocess` 两种模式 |
| `scripts/run_selftest.sh` | Docker Compose 一键起服务并在容器内跑自测；无 Docker 时回退到 HTTP 自测 |
| `Dockerfile` / `docker-compose.yml` | 容器化启动（`python:3.12-slim` + 固定依赖版本） |

### 1.2 交换机行为（严格按题意）

1. **初始学习真实发生**：演练 t≈0 时旧机先发一份基线无偿 ARP，帧经 UDP 到达交换机 P1，
   交换机按其源 MAC 学到 `02:00:00:00:00:01 → P1`（事件 `mac_learned`），不是直接写死表项。
   该基线 GARP 同时被泛洪到主机，主机据此建立虚拟网关 ARP 缓存。
2. **源 MAC 学习**：交换机对每个实收帧都用 Ethernet 源 MAC 更新学习表；
   同端口重复帧刷新老化计时；MAC 出现在新端口时记录 `mac_moved`（含旧/新端口与迁移前年龄）。
3. **转发**：
   - 广播/组播（含 GARP、ARP 请求）→ 除入端口外所有端口泛洪（`switch_flood_broadcast`）；
   - 已知单播且未老化 → 只从学习端口精确转发（`switch_forward`，路径记为 `forward:p1_old` 等）；
   - 表项缺失或超过 `aging_s` → 删除表项并按**未知单播泛洪**（`switch_flood_unknown`，
     路径记为 `flood_unknown_unicast`），同时发送到 P1 与 P2。
4. **老化**：后台 reaper 每 `clamp(aging_s/20, 0.02, 0.2)s` 扫描一次；查表时也做懒老化；
   老化事件为 `mac_aged` / `mac_aged_on_lookup`。
5. **切换语义（关键建模选择）**：到达 `switch_at_s` 时旧机停止应答（UDP 端点仍在但处理函数直接返回），
   新机以同一 VMAC/VIP 接管。演练**不**模拟“端口 down 后交换机立即清 MAC 表/拓扑变更通知”，
   因此 `VMAC→P1` 这个陈旧表项会保留到被新机 GARP 迁移或自然老化——这正是题目第三个自测
   “额度用尽后的老化”成立的前提，也与“交换机按实收帧源 MAC 学习”的描述一致。

### 1.3 探测、GARP 时间线与度量口径

- 探测网格：`t_k = probe_start_s + k·probe_interval_s`，`t_k ≤ probe_stop_s`；
  每帧是标准 Ethernet/IPv4/ICMP Echo Request（ICMP 首部序号=探测完整序号低 16 位，会自然回绕；
  载荷 `GVPN+完整32位序号+mono` 供回绕时认准对应探测），目的为 VMAC/VIP；
  路由器收到后回 Echo Reply（源 MAC 恒为 VMAC）。
- GARP 调度：切换实际时刻后，按 `garp_start_offset_s` 与 `garp_interval_s` 发送最多 `garp_max` 份。
  `garp_sent` 在“新机调用发送”时立即 +1；若 `lose_first_garp=true` 且是第 1 份，
  则在链路层直接丢弃（不发往交换机），`garp_lost += 1` 并记录 `garp_lost_before_switch`，
  **丢帧照样占用额度**；到达交换机 P2 的 GARP 才计 `garp_delivered` 并触发学习/迁移。
- **恢复判定**：只有 `sent_mono ≥ 实际切换时刻` 的探测标记为 `post_switch`；
  主机收到与某条切换后探测序号匹配的首个 Echo Reply 时触发 `recovery_detected`：
  - `recovery_seconds_from_switch = 首个应答到达时刻 − 切换实际执行时刻`（主指标）；
  - 另给 `recovery_seconds_from_first_probe` 作参考；
  - `lost_probes_before_recovery` 在恢复瞬间快照：此前已发但仍无应答的切换后探测数；
  - 演练结束（`probe_stop_s + 1s` 收包宽限）时再统计 `probes_unanswered_after_switch`；
  - 始终无匹配应答：`recovered=false`、三个时间/序号字段为 `null`，`message="尚未恢复……"`。
- 所有时间戳都是相对演练启动 `t0` 的真实 monotonic 秒；调度用绝对目标时刻唤醒，避免漂移累积。
  本机 UDP 往返为亚毫秒级（事件中 RTT 约 0.3–0.7 ms），因此实测恢复时长主要由
  “GARP 间隔 / 探测网格 / 老化时间”这些配置节奏决定。

### 1.4 高频/长时间探测：记录上限、每包时限与回收口径

网管跑长时间高频探测时，单轮探测数可能很大，不能无限保留明细。本轮新增两个 `/docs` 参数：

- **`probe_record_cap`（探测记录上限，默认 0=不限）**：**待回包**（在途/未超时）记录与
  **留作查询**的明细记录**共用这一个上限**。到达网格点且记录满额时：
  1. **先回收**“最早发出且**已应答或已超时**”的一条（事件 `probe_record_evicted`，累计
     `probes_evicted`），再发新探测；
  2. 若**全部记录都在等应答**（没有可回收记录），则按 `record_full_policy` 处理：
     - `skip_sample`（默认）：**跳过该采样点**（事件 `probe_sample_skipped`，累计
       `probes_skipped`），后续网格点照常尝试；
     - `wait_for_slot`：在该网格时刻**等待空位**（超时/应答产生可回收记录后立即回收补发），
       但**仍按 `probe_stop_s` 原定时间停发**，等不到空位的网格点同样计入 `probes_skipped`。
- **`reply_timeout_s`（每包应答时限，默认 0=不限）**：探测发出后超过该时限仍未实收有效应答，
  即标记**超时**（事件 `probe_timeout`，累计 `probes_timed_out`），该记录变为可回收；
  此后才到达的匹配应答属于**迟到回包**（事件 `probe_reply_late`，累计 `probes_late_replies`），
  只记事件、**不再记账**。

主机侧应答记账的严格口径（`_on_host_datagram`）：

- 只给**时限内经 UDP 实收**、且能匹配到本演练探测的 Echo Reply **记一次账**；
  重复应答计 `probes_duplicate_replies`，明细已被回收的匹配应答计 `probes_orphan_replies`，
  三者互斥、都不会改变已记账状态；
- **ICMP 序号回绕认准对应探测**：线上 ICMP 首部序号只有 16 位（序号变大自然回绕），
  探测载荷 `GVPN` 中另带**完整 32 位序号**与发送 monotonic，主机与交换机都以载荷完整序号匹配，
  白盒测试构造了完整序号 `65536`（首部回绕为 `0`）的应答验证不串号；
- **恢复仍按换机后实发探测的首个有效应答计时**：被跳过的采样点根本没有实发探测，
  不参与恢复判定；迟到/孤儿/重复应答也不触发 `recovery_detected`。

**明细回收后照样可查整轮累计计数**：所有计数都用独立累计器维护，不依赖当前保留的明细。
`DrillResult` 在原字段外新增：

| 字段 | 含义 |
| --- | --- |
| `probes_total` | 整轮**实际发出**的探测数（不含跳过点；回收不影响） |
| `probes_sampling_points` | 原网格上**计划过的采样点总数**（含未发） |
| `probes_skipped` | **未发出的采样点数**（满额且全在等应答） |
| `probes_evicted` | 因上限被回收的明细条数（累计） |
| `probes_retained` | **实际保留、可在 `probes` 中查到的明细条数** |
| `probes_timed_out` / `probes_late_replies` | 超时数 / 迟到回包数（累计） |
| `probes_duplicate_replies` / `probes_orphan_replies` | 重复应答 / 回收后孤儿应答数（累计） |

`probes[]` 中每条保留明细另带 `timed_out`、`late`、`rtt_ms`、`evicted` 标记；
原 `probes_total`、`probes_after_switch` 等字段名保持不变（语义改为累计口径），
**原请求体不带新参数时行为与旧版完全一致**（cap=0、timeout=0、无延迟）。

### 1.5 从 `/docs` 设置参数

启动后打开 <http://localhost:8000/docs>（Swagger UI 资源已本地化，离线可用），
对 `POST /api/drills` 点 **Try it out**，请求体即 `DrillConfig`：

| 参数 | 默认 | 含义 |
| --- | --- | --- |
| `probe_start_s` | `0.3` | 探测开始时刻（相对演练启动，秒） |
| `probe_interval_s` | `0.4` | 探测帧间隔（秒） |
| `probe_stop_s` | `12.0` | 停止发送探测的时刻（含该网格点） |
| `switch_at_s` | `4.0` | **换机切换时刻（秒）** |
| `aging_s` | `5.0` | **交换机 MAC 表项老化时间（秒）** |
| `garp_max` | `3` | **新机无偿 ARP 发包上限（份，含丢失）**，0=不发 |
| `garp_interval_s` | `0.5` | 相邻 GARP 间隔（秒） |
| `garp_start_offset_s` | `0.0` | 切换后首份 GARP 的额外延迟（秒） |
| `lose_first_garp` | `false` | **模拟首份 GARP 在到达交换机前丢失（仍占额度）** |
| `probe_record_cap` | `0` | **探测记录上限（条）**，待回包与查询明细共用；0=不限（默认，兼容旧行为） |
| `reply_timeout_s` | `0.0` | **每包应答时限（秒）**，超时未实收有效应答即判超时；0=不限 |
| `record_full_policy` | `skip_sample` | 满额且全在等应答时：`skip_sample`=跳过采样点；`wait_for_slot`=等空位再发（仍按 `probe_stop_s` 停发） |
| `reply_delay_s` | `0.0` | （测试用）路由器应答延迟秒数，用于制造超过时限的迟到回包；0=立即 |

校验：时间/间隔范围、`probe_stop_s ≥ probe_start_s`，且切换时刻之后必须至少有一个探测网格点，
否则返回 `422` 与中文原因。也可用根页面 <http://localhost:8000/> 的表单和四个场景预设操作。

curl 示例（场景③：额度 1 + 首份丢失 + 老化 2s）：

```bash
curl -s -X POST http://localhost:8000/api/drills \
  -H 'Content-Type: application/json' \
  -d '{"probe_start_s":0.2,"probe_interval_s":0.3,"probe_stop_s":7.4,
       "switch_at_s":1.5,"aging_s":2.0,"garp_max":1,
       "garp_interval_s":0.5,"lose_first_garp":true}'
# -> {"drill_id":"11413d143cf3","status":"running","result_url":"/api/drills/11413d143cf3",...}

curl -s http://localhost:8000/api/drills/11413d143cf3 | python3 -m json.tool
```

---

## 2. 启动方式

### 2.1 Docker Compose（题目要求的首选方式）

```bash
cd /workspace
docker compose up --build        # 构建并后台启动；端口 8000，带 healthcheck
# 浏览器打开
#   http://localhost:8000/docs   （设参、发起演练）
#   http://localhost:8000/       （控制台）
docker compose logs -f app
docker compose down              # 停止
```

一键自测（构建/启动 → 等 `/health` → 容器内跑 52 条断言）：

```bash
./scripts/run_selftest.sh
# 或手动：
docker compose exec -T app python scripts/selftest.py
```

### 2.2 无 Docker 时本地运行（本仓库实测采用的方式）

```bash
python3 -m venv .venv && . .venv/bin/activate   # 或 pip install --user 配合 --break-system-packages
pip install -r requirements.txt
python3 -m uvicorn app.main:app --host 0.0.0.0 --port 8000
# 另一个终端：
python3 scripts/selftest.py                      # HTTP 全链路自测
python3 scripts/selftest.py --inprocess          # 不启服务，直接跑引擎（开发期快速核对）
python3 scripts/selftest.py --scenario aging     # 只跑场景③
```

> 说明：本交付环境的沙箱内**没有 Docker 守护进程/CLI、没有 root/sudo，且禁止 user namespace**
> （`unshare -Urn` → Operation not permitted，无 `newuidmap`），因此无法在该沙箱内真正执行
> `docker compose up`。第 3 节的实测是用与 `Dockerfile` 的 `CMD` **完全相同**的 uvicorn 命令、
> 以 `requirements.txt` 中固定的同一组依赖版本（宿主 Python 3.11.2）实跑取得的；
> Compose/YAML/Dockerfile 已做语法与配置核对。在任一装有 Docker Compose 的机器上按 2.1 即可复现。

---

## 3. 实测结果

验收脚本 `scripts/selftest.py` 对运行中的 FastAPI 服务做 HTTP 自测：先核对 `/health`、
`/docs`（200 且含 Swagger UI）、`/openapi.json` 路径，再顺序执行 7 个场景并逐条断言；
`--inprocess` 模式额外跑 1 个 ICMP 序号回绕白盒测试。
完整原始输出见 [`docs/selftest-http-output.txt`](docs/selftest-http-output.txt)
与 [`docs/selftest-inprocess-output.txt`](docs/selftest-inprocess-output.txt)；
场景③结构化样本见 [`docs/sample-aging-result.json`](docs/sample-aging-result.json)，
本轮新增的满额/迟到/回收样本见 [`docs/sample-cap-result.json`](docs/sample-cap-result.json)。

**最终一次结果：HTTP 7 场景 / 99 条断言全部通过；进程内 8 场景（含回绕白盒）/ 104 条断言全部通过，退出码 0。**
原 4 场景的 52 条断言在新代码下**一条未改、全部通过**（默认参数 cap=0 / timeout=0 完全兼容旧行为）。

| 场景 | 关键配置 | 实测恢复时长 | 恢复探测 | GARP 实发/到达/丢失 | 恢复前丢失探测 | 结论 |
| --- | --- | --- | --- | --- | --- | --- |
| ① 正常换机 | switch=2.0s，aging=6s，cap=3，间隔0.5s，不丢首份 | **0.301 s** | `#6`（2.30s，切换后首个探测点） | 3 / 3 / 0 | 0 | ✅ 首份 GARP@2.0s 即把 VMAC 迁到 P2，`#6` 经 `forward:p2_new` 应答 |
| ② 首份通告丢失 | 同上网格，cap=2，`lose_first_garp=true` | **0.7003 s** | `#7`（2.70s） | 2 / 1 / **1** | **1**（`#6`@2.3s 仍走 `forward:p1_old`） | ✅ 首份@2.0s 链路丢失且占额；第二份@2.5s 到达触发 `mac_moved P1→P2`；`#7` 恢复 |
| ③ 额度用尽后老化 | switch=1.5s，aging=2.0s，cap=1，`lose_first_garp=true` | **1.9999 s** | `#12`（3.50s，路径 `flood_unknown_unicast`） | 1 / 0 / **1** | **6**（`#6`–`#11`，1.7–3.2s 均 `forward:p1_old` 无应答） | ✅ 唯一 GARP 丢失、额度耗尽；VMAC 表项@3.427s 老化；`#12`@3.5008s 泛洪到 P1+P2，新机应答并在 P2 重新学到 VMAC，@3.5009s 恢复 |
| ④ 始终无应答 | switch=1.0s，aging=60s，cap=0 | **null（尚未恢复）** | `null` | 0 / 0 / 0 | 8（切换后 8 个探测全部走 `forward:p1_old`） | ✅ `recovered=false`，报文“尚未恢复……”，无 `recovery_detected` 事件 |
| ⑤ 满额回收+迟到回包 | cap=3，时限0.3s，回包延迟0.7s，aging=1s，15 个采样点 | **null（未恢复）** | `null` | 0 / 0 / 0 | — | ✅ 实发15/计划15/跳过0；超时15；**回收12、保留3**；迟到3+孤儿4；累计计数回收后仍自洽 |
| ⑥ 满额跳过（skip_sample） | cap=3，时限2s（期间不超时），回包延迟0.5s | **null（未恢复）** | `null` | 0 / 0 / 0 | — | ✅ 满额且全在等应答时跳过采样点；`计划点=实发+跳过` 守恒；跳过时保留数恒等于上限 |
| ⑦ 满额等待（wait_for_slot） | cap=2，时限0.9s，回包延迟0.5s，停发1.0s | **null（未恢复）** | `null` | 0 / 0 / 0 | — | ✅ 等空位回收后补发（实发数>上限）；到停发时刻仍满额则跳过，事件带 `waited_s`，仍按原时间停发 |
| ⑧ 序号回绕白盒 | 完整序号 65536（ICMP 首部回绕为 0） | — | — | — | — | ✅ 按载荷完整 32 位序号认准探测、仅记账一次；重复/孤儿/迟到各计 1 |

场景③的真实事件时间线（摘自 `docs/sample-aging-result.json`，drill `11413d143cf3`）：

```
 0.023  mac_learned                 VMAC -> P1-旧机侧   （旧机基线 GARP 实收学习）
 1.501  switchover                 旧机静默 / 新机接管（实际切换时刻 1.501s）
 1.501  garp_emitted               第 1 份，sent_total=1 / quota=1
 1.501  garp_lost_before_switch    首份在到达交换机前丢失（仍占额度）
 3.427  mac_aged                    VMAC->P1 表项年龄超过 aging_s=2.0s，reaper 删除
 3.5008 switch_flood_unknown        dst=VMAC，egress=[p1_old, p2_new]
 3.5009 mac_learned                 VMAC -> P2-新机侧   （泛洪探测的新机应答源 MAC 重新学习）
 3.5009 recovery_detected           seq=#12，recovery_seconds_from_switch=1.9999
 8.3994 drill_completed             演练窗口结束
```

场景⑤（满额回收 + 迟到回包，摘自 `docs/sample-cap-result.json`，drill `cap00000001`）的关键时间线：

```
 0.201  probe_sent               #1 实发（保留 1/3）
 0.507  probe_timeout            #1 超过 reply_timeout_s=0.3s 判超时 → 变为可回收
 0.801  probe_record_evicted     满额发送 #4 前回收“最早发出且已超时”的 #1（保留 2→3）
 0.903  probe_reply_orphan       #1 的延迟(0.7s)回包此时才到：明细已回收 → 孤儿，不记账
 …      （每个网格点重复“超时→回收最早→发新”，回收总数 12）
 2.505  mac_aged                 aging_s=1.0s 到期，VMAC 表项删除
 2.601  switch_flood_unknown     #13 泛洪到新机
 3.301  probe_reply_late         #13 的回包在其超时(2.9s)之后到达 → 迟到，只记事件不记账
 3.308  probe_timeout            #15（最后一条）超时
 结束   probes_total=15, retained=3(#13/#14/#15), evicted=12, timed_out=15,
        late=3, orphan=4, skipped=0；probes_after_switch=11、unanswered=11（累计口径，回收后仍可查）
```

其他核对（均为本次实际执行）：

- `python3 -m py_compile app/*.py scripts/selftest.py` → OK；
- 内置控制台 JS 与 vendored Swagger bundle 经 `node --check` 语法通过；
- `docker-compose.yml` 经 PyYAML 解析，服务/端口/构建段正确；`scripts/run_selftest.sh` 经 `bash -n`；
- `GET /docs` → 200，页面引用 `/static/swagger/swagger-ui-bundle.js`（本地资源 `200`，1,806,268 字节）
  与 `swagger-ui.css`（200，205,828 字节）；`GET /` 控制台 → 200；
- 参数非法（切换后无探测点、`probe_record_cap=-1`、非法 `record_full_policy`）→ `422`；未知 drill → `404`；
  `POST /api/drills/{id}/cancel` → 状态转为 `cancelled` 并写 `drill_cancelled`；
- 服务日志（`/tmp/uvicorn.log`）无 traceback；
- 自测过程中服务端顺序承载了多轮演练（HTTP 7 场景 + 进程内 8 场景 + 取消/边界演练），
  每个演练的 6 个 UDP 端点在结束/取消后均关闭，端口为临时分配，无固定端口冲突；
- 边界核对：`probe_record_cap=1` 时保留恒为 1、回收持续发生；默认参数（cap=0/timeout=0）
  下计数与旧版完全一致；带 cap=2 的正常换机恢复探测仍为 `#6`、恢复时长 0.3015s。

---

## 4. 目录与接口一览

```
/workspace
├── Dockerfile                 # python:3.12-slim，pip 装 requirements，CMD uvicorn
├── docker-compose.yml         # app 服务，8000:8000，healthcheck
├── requirements.txt           # fastapi==0.115.6 / uvicorn[standard]==0.34.0 / pydantic==2.10.4
├── .dockerignore / .gitignore
├── app/
│   ├── main.py                # FastAPI 路由 + 本地 /docs + 静态挂载
│   ├── models.py              # DrillConfig / DrillResult 等
│   ├── engine.py              # 仿真引擎（UDP 隧道、交换机、时间线、度量）
│   ├── frames.py              # Ethernet/IPv4/ICMP/ARP 编解码
│   ├── dashboard.py           # 根路径控制台 HTML/JS
│   └── static/swagger/        # 本地化 Swagger UI 资源
├── scripts/
│   ├── selftest.py            # 7 场景 99 断言（HTTP）/ 8 项 104 断言（--inprocess，含序号回绕白盒）
│   └── run_selftest.sh        # Compose 一键自测
└── docs/
    ├── selftest-http-output.txt        # 最终一次 HTTP 自测完整原始输出（99/99）
    ├── selftest-inprocess-output.txt   # 进程内自测完整原始输出（104/104，含回绕白盒）
    ├── sample-aging-result.json        # 场景③完整结构化结果样本
    └── sample-cap-result.json          # 场景⑤满额/超时/迟到/回收结构化结果样本
```

主要接口：

- `GET /health` — 健康检查；
- `GET /docs` — Swagger UI（设参入口）；`GET /openapi.json` — OpenAPI 3.1 描述；
- `GET /` — 可视化控制台；
- `GET /api/config/defaults` — 默认参数；
- `POST /api/drills` — 创建并后台运行演练（201，返回 `drill_id`）；
- `GET /api/drills` — 实例列表；
- `GET /api/drills/{id}` — 完整 `DrillResult`：恢复指标、计数、`mac_table`、`events`、`probes`；
- `POST /api/drills/{id}/cancel` — 取消运行中的演练。

`DrillResult` 关键字段：`recovered`、`message`、`recovery_seconds_from_switch`、
`recovery_seconds_from_first_probe`、`recovery_probe_seq`、`first_reply_at_s`、
`switch_actual_at_s`、`lost_probes_before_recovery`、`probes_unanswered_after_switch`、
`probes_after_switch`、`garp_sent`/`garp_delivered`/`garp_lost`/`garp_quota`，
以及本轮新增的整轮累计/保留口径 `probes_total`（实发）、`probes_sampling_points`（计划点）、
`probes_skipped`（未发采样点）、`probes_evicted`（回收数）、`probes_retained`（实际保留条数）、
`probes_timed_out`/`probes_late_replies`/`probes_duplicate_replies`/`probes_orphan_replies`；
每条保留探测带 `switch_path`、`timed_out`、`late`、`rtt_ms`，每条事件带时间戳/级别/详情，可逐条审计。

---

## 5. 待补项与已知边界

1. **Docker Compose 未在本沙箱实跑**：环境无 Docker、无 root、user namespace 被禁。
   已用相同 uvicorn 命令与相同依赖版本完成等价实跑验证；待有 Docker 的环境执行
   `docker compose up --build` 与 `./scripts/run_selftest.sh` 做最终容器内验收
   （脚本已会在容器内调用 `scripts/selftest.py`）。
2. **模型是逻辑仿真而非真实网络**：帧经本机 UDP 隧道传递，无真实网卡/线缆、无链路时延抖动、
   无随机丢包/乱序；目前确定性模拟“首份 GARP 丢失”与“路由器统一应答延迟 `reply_delay_s`”
   （后者仅用于制造超过 `reply_timeout_s` 的迟到回包）。RTT 亚毫秒不代表现网。
   可扩展逐帧随机延迟/丢包/乱序与多链路拓扑。
3. **切换不触发端口 down 清表/TCN**：本演练刻意让旧表项保留至 GARP 迁移或老化，以观测老化恢复；
   真实交换机在端口 down 或收到拓扑变更通知时可能立即刷除 MAC 表，实测现网时需把这一行为纳入假设。
4. **协议为合成帧**：探测使用手工构造的标准 Ethernet/IPv4/ICMP 字节与自定义 `GVPN` 载荷，
   不是系统 `ping`；ARP 仅实现 GARP 与网关 ARP 应答，未实现完整 ARP 队列/重试。
5. **运维面较简**：结果存于单进程内存（重启丢失）、无鉴权/多用户、无 WebSocket 实时推送
   （控制台用 0.4s 轮询）、未提供 pcap 导出；多演练并发因临时 UDP 端口互不冲突，
   但注册表与任务仍在同一事件循环内。
6. **浏览器渲染未人工点击验证**：Swagger UI 资源已本地化且 JS 通过语法解析、资源路由返回 200，
   但未在真实浏览器中执行渲染；建议首次在目标环境打开 `/docs` 与 `/` 做一次人工确认。
7. **测试资产**：当前验收以 `scripts/selftest.py` 的端到端断言为准（已是可重复的回归脚本，
   HTTP 99 条 / 进程内 104 条），尚未补充 `pytest` 单元测试与 CI 工作流；后续可把 `--inprocess`
   接入 CI 并增加帧校验和、老化/超时边界、回收选择策略等纯单元用例。
8. **记录上限的内存边界**：`probe_record_cap=0`（默认）不限制保留明细，超长演练仍可能积累较多
   `events`（已有 3000 条事件环保护）与累计计数；生产化建议显式设置 cap，并可再给事件流加总量上限。
   回收只删探测明细，MAC 表与整轮累计计数器不受影响。
9. **满额策略二选一已都实现**：题目允许“跳过采样点”或“等空位再发”，本实现通过
   `record_full_policy` 同时提供两种（默认 `skip_sample`）；`wait_for_slot` 的等待粒度为 5ms，
   亚毫秒级补发时刻可能有调度抖动，断言因此采用守恒/不变量而非逐时刻精确比对。

---

## 6. 复现实验的最短路径

```bash
# 有 Docker：
docker compose up --build -d
./scripts/run_selftest.sh          # 期望末尾：HTTP 7 场景 99 条断言全部通过，自测结果 ✅

# 无 Docker（本仓库已验证）：
pip install -r requirements.txt
python3 -m uvicorn app.main:app --host 127.0.0.1 --port 8000 &
python3 scripts/selftest.py                 # 期望：7 场景 99/99 PASS
python3 scripts/selftest.py --inprocess     # 期望：8 项 104/104 PASS（含 ICMP 回绕白盒）
python3 scripts/selftest.py --scenario cap  # 只跑满额/迟到/回收场景
```

人工演示建议顺序：根页面预设 ① → 观察 `mac_moved` 与 0.3s 恢复；预设 ② → 观察
`garp_lost_before_switch`、#6 丢失与 0.7s 恢复；预设 ③ → 观察 `mac_aged → flood_unknown →
mac_learned(p2) → recovery` 的约 2s 老化恢复；预设 ④ → 观察“尚未恢复”；
预设 ⑤ → 观察 `probe_timeout → probe_record_evicted → probe_reply_late/orphan`
与“保留 3 条、累计 15 条”的对比；预设 ⑥/⑦ → 观察满额时跳过采样点与等待空位两种策略。
