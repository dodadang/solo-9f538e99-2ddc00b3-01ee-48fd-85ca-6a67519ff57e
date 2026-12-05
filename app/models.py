"""FastAPI 请求/响应数据模型。

``DrillConfig`` 的字段就是 Swagger（/docs）中 "Try it out" 可设置的演练参数。
题目点名的参数为：

* ``probe_start_s`` / ``probe_interval_s`` / ``probe_stop_s`` —— 探测时刻；
* ``switch_at_s`` —— 虚拟网关换机（旧机→新机）时刻；
* ``aging_s`` —— 交换机 MAC 表项老化时间；
* ``garp_max`` —— 新机无偿 ARP 通告发包上限（丢失也占额度）。

高频/长时间探测本轮新增：

* ``probe_record_cap`` —— 探测记录上限（待回包与查询明细共用，0=不限）；
* ``reply_timeout_s`` —— 每包应答时限（0=不限），超时后的回包按迟到处理；
* ``record_full_policy`` —— 满额且全在等应答时跳过采样点或等待空位；
* ``reply_delay_s`` —— 测试用路由器应答延迟，用于制造迟到回包。
"""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal, Optional

from pydantic import BaseModel, Field, model_validator


class DrillConfig(BaseModel):
    # ---- 探测节奏（相对演练启动 t=0 的秒数，真实墙钟驱动） ----
    probe_start_s: float = Field(
        default=0.3, gt=0, le=300,
        title="探测开始时刻(秒)",
        description="探测客户端开始发送 ICMP 样例帧的时刻，相对演练启动 t=0。",
        json_schema_extra={"example": 0.3},
    )
    probe_interval_s: float = Field(
        default=0.4, gt=0, le=60,
        title="探测间隔(秒)",
        description="相邻两次探测帧的发送间隔。",
        json_schema_extra={"example": 0.4},
    )
    probe_stop_s: float = Field(
        default=12.0, gt=0, le=600,
        title="探测停止时刻(秒)",
        description="在该时刻（含）之前按固定网格发送探测；演练在其后再留 1 秒收包宽限。",
        json_schema_extra={"example": 12.0},
    )

    # ---- 换机时刻 ----
    switch_at_s: float = Field(
        default=4.0, ge=0, le=600,
        title="切换时刻(秒)",
        description="旧路由器停止转发、新路由器接管虚拟 MAC/IP 的时刻。"
                    "恢复时长以该时刻（实际执行时刻）为起点计量；"
                    "只有该时刻之后发出的探测计入恢复判定。",
        json_schema_extra={"example": 4.0},
    )

    # ---- 交换机老化 ----
    aging_s: float = Field(
        default=5.0, gt=0, le=300,
        title="MAC表项老化时间(秒)",
        description="交换机 MAC 学习表项在多少秒内未被源 MAC 帧刷新即老化删除。"
                    "表项存在但指向已静默旧机端口时，单播仍只会送往旧端口；"
                    "老化后未知单播才会泛洪到新机。",
        json_schema_extra={"example": 5.0},
    )

    # ---- 无偿 ARP 额度与丢失模拟 ----
    garp_max: int = Field(
        default=3, ge=0, le=20,
        title="无偿ARP发包上限(份)",
        description="新机在切换后最多实际发出的无偿 ARP 通告份数（额度）。"
                    "被模拟链路丢弃的通告同样计入实发数并占用额度。0 表示不发通告。",
        json_schema_extra={"example": 3},
    )
    garp_interval_s: float = Field(
        default=0.5, gt=0, le=30,
        title="无偿ARP间隔(秒)",
        description="相邻两份无偿 ARP 通告之间的间隔。",
        json_schema_extra={"example": 0.5},
    )
    garp_start_offset_s: float = Field(
        default=0.0, ge=0, le=30,
        title="首份通告延迟(秒)",
        description="切换时刻之后延迟多久发出第一份无偿 ARP，默认 0（切换即发）。",
        json_schema_extra={"example": 0.0},
    )
    lose_first_garp: bool = Field(
        default=False,
        title="模拟首份通告丢失",
        description="为 true 时，新机发出的第一份无偿 ARP 在到达交换机之前被丢弃；"
                    "该份仍计入 garp_sent 实发数与 garp_lost 丢失数，并消耗一个额度。",
        json_schema_extra={"example": False},
    )

    # ---- 高频/长时间探测：记录上限与每包应答时限（本轮新增） ----
    probe_record_cap: int = Field(
        default=0, ge=0, le=100000,
        title="探测记录上限(条，0=不限)",
        description="待回包（在途/未超时）的探测记录与留作查询的明细记录共用此上限。"
                    "满额时优先回收“最早发出且已应答或已超时”的记录；"
                    "若全部记录都在等应答，则按 record_full_policy 处理（跳过该采样点或等待空位）。"
                    "0 表示不限制（默认，兼容原行为）。",
        json_schema_extra={"example": 0},
    )
    reply_timeout_s: float = Field(
        default=0.0, ge=0, le=300,
        title="每包应答时限(秒，0=不限)",
        description="单个探测发出后等待匹配应答的时限。超过时限仍未实收有效应答即判超时，"
                    "该记录转为可被上限回收；之后到达的匹配应答属于迟到应答，只记事件、不再记账。"
                    "0 表示不限制（默认，兼容原行为）。",
        json_schema_extra={"example": 0.0},
    )
    record_full_policy: Literal["skip_sample", "wait_for_slot"] = Field(
        default="skip_sample",
        title="记录满额且全在等应答时的策略",
        description="skip_sample=跳过当前采样点（累计 probes_skipped，后续网格点照常尝试）；"
                    "wait_for_slot=在原网格时刻等待，直到有记录超时/应答回收出空位再补发，"
                    "但仍按 probe_stop_s 原定时间停发（等不到空位的网格点同样计入跳过数）。",
        json_schema_extra={"example": "skip_sample"},
    )
    reply_delay_s: float = Field(
        default=0.0, ge=0, le=60,
        title="(测试用)路由器应答延迟秒数",
        description="仅用于演练/自测：让 active 路由器把 ICMP Echo Reply 延迟该秒数再发，"
                    "以制造超过应答时限的“迟到回包”。0=立即应答（默认，不影响正常行为）。",
        json_schema_extra={"example": 0.0},
    )

    @model_validator(mode="after")
    def _validate_schedule(self) -> "DrillConfig":
        if self.probe_stop_s < self.probe_start_s:
            raise ValueError("probe_stop_s 必须不早于 probe_start_s")
        # 计算探测网格，保证切换之后至少有一个探测点（否则无法按题意测量）
        t = self.probe_start_s
        has_post_switch_probe = False
        while t <= self.probe_stop_s + 1e-9:
            if t >= self.switch_at_s - 1e-9:
                has_post_switch_probe = True
            t += self.probe_interval_s
        if not has_post_switch_probe:
            raise ValueError(
                "切换时刻之后必须至少安排一个探测点：请增大 probe_stop_s、"
                "减小 switch_at_s 或减小 probe_interval_s"
            )
        return self


class DrillAccepted(BaseModel):
    drill_id: str = Field(description="演练实例 ID，用于轮询结果")
    status: str = Field(description="初始状态，通常为 running")
    result_url: str = Field(description="结果与事件日志的查询路径")
    docs_url: str = "/docs"


class ProbeRecordOut(BaseModel):
    seq: int
    sent_at_s: float = Field(description="发送时刻（相对演练启动，秒）")
    post_switch: bool = Field(description="是否为切换后发出的探测（恢复判定口径）")
    switch_path: Optional[str] = Field(
        default=None,
        description="交换机转发决策，如 forward:p1_old / flood_unknown_unicast / flood_broadcast",
    )
    reply_at_s: Optional[float] = Field(default=None, description="主机收到匹配应答的时刻（秒）")
    answered: bool = Field(description="是否在应答时限内实收过匹配应答（每探测仅记一次）")
    timed_out: bool = Field(default=False, description="是否已超过 reply_timeout_s 仍无有效应答")
    late: bool = Field(default=False, description="时限之后才收到匹配应答（迟到，不记账）")
    rtt_ms: Optional[float] = Field(default=None, description="有效应答往返时延（毫秒）；迟到应答不计入")
    evicted: bool = Field(
        default=False,
        description="该明细是否因记录上限被回收（true 的记录只会出现在运行期，最终结果中已删除）",
    )


class EventOut(BaseModel):
    t_s: float
    level: str
    event: str
    detail: dict[str, Any] = Field(default_factory=dict)


class MacEntryOut(BaseModel):
    mac: str
    port_id: str
    port_label: str
    age_s: float
    learn_count: int


class DrillResult(BaseModel):
    drill_id: str
    status: str = Field(description="running / completed / failed / cancelled")
    config: DrillConfig
    created_at: str
    finished_at: Optional[str] = None
    elapsed_s: Optional[float] = None

    # ---- 恢复度量（核心结论） ----
    recovered: bool = Field(description="切换后是否收到首个实收应答")
    message: str
    switch_actual_at_s: Optional[float] = Field(default=None, description="切换实际执行时刻")
    first_post_switch_probe_at_s: Optional[float]
    first_reply_at_s: Optional[float] = Field(description="首个实收应答到达主机的时刻")
    recovery_probe_seq: Optional[int]
    recovery_seconds_from_switch: Optional[float] = Field(
        default=None,
        description="恢复时长 = 首个实收应答时刻 - 切换实际时刻；始终无应答为 null（尚未恢复）",
    )
    recovery_seconds_from_first_probe: Optional[float] = Field(
        default=None, description="参考口径：首个应答时刻 - 切换后首条探测发送时刻"
    )

    # ---- 丢失/实发计数（均为整轮累计值：明细被回收后照样可查） ----
    probes_total: int = Field(description="整轮累计实际发出的探测数（不含跳过的采样点；明细回收不影响该计数）")
    probes_sampling_points: int = Field(
        description="原探测网格上计划过的采样点总数（含实际未发出的点）",
    )
    probes_skipped: int = Field(
        description="因记录满额且全部在等应答而未发出的采样点数（两种满额策略下都统计）",
    )
    probes_evicted: int = Field(description="因达到记录上限被回收的明细条数（累计）")
    probes_retained: int = Field(description="演练结束时实际保留、可在 probes 中查到的明细条数")
    probes_timed_out: int = Field(description="超过每包应答时限仍无有效应答的探测数（累计）")
    probes_late_replies: int = Field(
        description="时限之后才到达匹配应答的探测数（迟到只记事件，不重复记账；累计）",
    )
    probes_duplicate_replies: int = Field(description="对已记账探测重复到达的匹配应答数（累计）")
    probes_orphan_replies: int = Field(
        description="到达时明细已被回收而无法匹配的 UDP 应答数（ICMP 序号回绕时也按载荷全序号识别）",
    )
    probes_after_switch: int
    probes_answered_after_switch: int
    lost_probes_before_recovery: int = Field(
        description="恢复瞬间之前，切换后已发但未收到有效应答的探测数；未恢复时等于全部未应答探测数"
    )
    probes_unanswered_after_switch: int = Field(
        description="演练结束时切换后仍无有效应答（未答或超时）的探测总数（累计，含已回收明细）"
    )
    garp_quota: int
    garp_sent: int = Field(description="新机无偿 ARP 实际发出份数（含在链路中丢失的）")
    garp_delivered: int = Field(description="实际到达交换机并被学习处理的份数")
    garp_lost: int = Field(description="模拟在到达交换机前丢失的份数")

    # ---- 可核对明细 ----
    mac_table: list[MacEntryOut] = Field(default_factory=list)
    events: list[EventOut] = Field(default_factory=list)
    probes: list[ProbeRecordOut] = Field(default_factory=list)
