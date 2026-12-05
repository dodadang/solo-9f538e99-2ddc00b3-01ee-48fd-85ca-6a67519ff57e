#!/usr/bin/env python3
"""虚拟网关换机演练 —— 自测脚本（仅用 Python 标准库）。

覆盖题目要求的三类必测场景 + 一个“始终无应答”兜底场景：

1. normal  正常换机：首份无偿 ARP 即到达交换机，VMAC 立即迁到新机端口；
2. loss    首份通告丢失：首份 GARP 在到达交换机前被丢（占额度），第二份到达后恢复；
3. aging   额度用尽后的老化：garp_max=1 且首份丢失，额度耗尽；旧表项老化后
           未知单播泛洪到新机，由新机应答完成恢复；
4. never   始终无应答：garp_max=0 且老化时间很长，演练窗口内不恢复，
           结果必须明确报“尚未恢复”。

用法：
    python scripts/selftest.py                      # 对 http://127.0.0.1:8000 跑 HTTP 自测
    BASE_URL=http://host:8000 python scripts/selftest.py
    python scripts/selftest.py --inprocess         # 不依赖 HTTP，直接在进程内跑引擎
    python scripts/selftest.py --scenario aging     # 只跑某个场景
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import struct
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Callable

REPO_ROOT = Path(__file__).resolve().parent.parent
VIRTUAL_MAC = "02:00:00:00:00:01"

PASS = "PASS"
FAIL = "FAIL"


# --------------------------------------------------------------------------- #
# 场景定义：参数与断言
# --------------------------------------------------------------------------- #
def check_common(name: str, cfg: dict[str, Any], r: dict[str, Any]) -> list[tuple[bool, str, str]]:
    out: list[tuple[bool, str, str]] = []
    out.append((r.get("status") == "completed", "演练正常结束", f"status={r.get('status')}"))
    errs = [e for e in r.get("events", []) if e.get("event") == "engine_error"]
    out.append((not errs, "无引擎异常事件", json.dumps(errs[:1], ensure_ascii=False)))
    out.append((r.get("config", {}).get("switch_at_s") == cfg["switch_at_s"],
                "结果回显配置一致", f"switch_at_s={r.get('config', {}).get('switch_at_s')}"))
    return out


def find_events(r: dict[str, Any], event_name: str) -> list[dict[str, Any]]:
    return [e for e in r.get("events", []) if e.get("event") == event_name]


def vmac_events(r: dict[str, Any], event_name: str) -> list[dict[str, Any]]:
    return [
        e for e in find_events(r, event_name)
        if e.get("detail", {}).get("mac") == VIRTUAL_MAC
    ]


def probe(r: dict[str, Any], seq: int) -> dict[str, Any] | None:
    for p in r.get("probes", []):
        if p["seq"] == seq:
            return p
    return None


def checks_normal(cfg, r):
    c = check_common("normal", cfg, r)
    c += [
        (r["recovered"] is True, "正常换机后应恢复", f"recovered={r['recovered']}"),
        (r["recovery_probe_seq"] == 6, "恢复探测应为切换后首条探测 #6(t=2.3s)",
         f"seq={r['recovery_probe_seq']}"),
        (r["recovery_seconds_from_switch"] is not None
         and 0.15 <= r["recovery_seconds_from_switch"] <= 0.8,
         "恢复时长约 0.3s（首份 GARP 立即学习，下一个探测点到达）",
         f"recovery={r['recovery_seconds_from_switch']}s"),
        (abs((r["first_post_switch_probe_at_s"] or 0) - 2.3) < 0.15,
         "切换后首条探测时刻 ≈2.3s", f"t={r['first_post_switch_probe_at_s']}"),
        (r["garp_sent"] == 3 and r["garp_delivered"] == 3 and r["garp_lost"] == 0,
         "GARP 实发3/到达3/丢失0",
         f"sent={r['garp_sent']} delivered={r['garp_delivered']} lost={r['garp_lost']}"),
        (r["lost_probes_before_recovery"] == 0, "恢复前无丢失探测（#6 即首条切换后探测）",
         f"lost_before={r['lost_probes_before_recovery']}"),
        (r["probes_after_switch"] == 9, "切换后共 9 个探测点(2.3~5.5)",
         f"after={r['probes_after_switch']}"),
        (r["probes_unanswered_after_switch"] == 0, "演练结束时切换后探测全部有应答",
         f"unanswered={r['probes_unanswered_after_switch']}"),
    ]
    p6 = probe(r, 6)
    c.append((p6 is not None and p6["answered"] and p6["switch_path"] == "forward:p2_new",
              "#6 经交换机精确转发到新机 P2 并应答",
              f"path={p6['switch_path'] if p6 else None} answered={p6['answered'] if p6 else None}"))
    moved = [e for e in vmac_events(r, "mac_moved")
             if e["detail"].get("new_port_id") == "p2_new"]
    c.append((bool(moved), "事件流含 VMAC 从 P1 迁移到 P2 的 mac_moved",
              json.dumps(moved[-1]["detail"] if moved else {}, ensure_ascii=False)))
    c.append((bool(find_events(r, "recovery_detected")), "存在 recovery_detected 事件", ""))
    return c


def checks_loss(cfg, r):
    c = check_common("loss", cfg, r)
    c += [
        (r["recovered"] is True, "首份丢失、第二份到达后应恢复", f"recovered={r['recovered']}"),
        (r["recovery_probe_seq"] == 7, "恢复探测应为 #7(t=2.7s，第二份 GARP 于2.5s 到达)",
         f"seq={r['recovery_probe_seq']}"),
        (r["recovery_seconds_from_switch"] is not None
         and 0.5 <= r["recovery_seconds_from_switch"] <= 1.2,
         "恢复时长约 0.7s（等待第二份 GARP + 下一个探测点）",
         f"recovery={r['recovery_seconds_from_switch']}s"),
        (r["garp_sent"] == 2 and r["garp_lost"] == 1 and r["garp_delivered"] == 1,
         "GARP 实发2（含丢失1）/到达1，丢失占额度",
         f"sent={r['garp_sent']} lost={r['garp_lost']} delivered={r['garp_delivered']}"),
        (r["lost_probes_before_recovery"] == 1, "恢复前恰有 1 个丢失探测 #6(2.3s 仍走旧 P1)",
         f"lost_before={r['lost_probes_before_recovery']}"),
        (r["probes_unanswered_after_switch"] == 1, "结束时仅 #6 无应答",
         f"unanswered={r['probes_unanswered_after_switch']}"),
        (bool(find_events(r, "garp_lost_before_switch")),
         "事件流含首份 GARP 链路丢失事件",
         json.dumps(find_events(r, "garp_lost_before_switch")[:1], ensure_ascii=False)),
    ]
    p6, p7 = probe(r, 6), probe(r, 7)
    c.append((p6 is not None and not p6["answered"] and p6["switch_path"] == "forward:p1_old",
              "#6 仍按旧表项转发到已静默的 P1，无应答（丢失）",
              f"path={p6['switch_path'] if p6 else None} answered={p6['answered'] if p6 else None}"))
    c.append((p7 is not None and p7["answered"] and p7["switch_path"] == "forward:p2_new",
              "#7 经更新后的表项转发到 P2 新机并应答",
              f"path={p7['switch_path'] if p7 else None} answered={p7['answered'] if p7 else None}"))
    moved = [e for e in vmac_events(r, "mac_moved")
             if e["detail"].get("new_port_id") == "p2_new"]
    c.append((bool(moved), "第二份 GARP 触发 VMAC P1→P2 迁移",
              json.dumps(moved[-1]["detail"] if moved else {}, ensure_ascii=False)))
    return c


def checks_aging(cfg, r):
    c = check_common("aging", cfg, r)
    aged = vmac_events(r, "mac_aged") + vmac_events(r, "mac_aged_on_lookup")
    relearn_p2 = [e for e in vmac_events(r, "mac_learned")
                  if e["detail"].get("port_id") == "p2_new"]
    flood = [
        e for e in find_events(r, "switch_flood_unknown")
        if e.get("detail", {}).get("dst_mac") == VIRTUAL_MAC
    ]
    c += [
        (r["recovered"] is True, "额度用尽且无 GARP 成功时，老化+泛洪后仍应恢复",
         f"recovered={r['recovered']}"),
        (r["recovery_probe_seq"] == 12, "恢复探测应为 #12(t=3.5s，老化后首个网格探测)",
         f"seq={r['recovery_probe_seq']}"),
        (r["recovery_seconds_from_switch"] is not None
         and 1.7 <= r["recovery_seconds_from_switch"] <= 2.8,
         "恢复时长≈老化时间(2s)量级：切换1.5s + 旧表项约3.4s老化 + 探测网格",
         f"recovery={r['recovery_seconds_from_switch']}s"),
        (r["garp_sent"] == 1 and r["garp_lost"] == 1 and r["garp_delivered"] == 0,
         "唯一一份 GARP 丢失、额度(1)用尽、零到达",
         f"sent={r['garp_sent']} lost={r['garp_lost']} delivered={r['garp_delivered']} quota={r['garp_quota']}"),
        (r["lost_probes_before_recovery"] == 6,
         "恢复前 #6~#11 共 6 个探测被送往旧 P1 而丢失",
         f"lost_before={r['lost_probes_before_recovery']}"),
        (r["probes_unanswered_after_switch"] == 6, "结束时恰有这 6 个探测无应答",
         f"unanswered={r['probes_unanswered_after_switch']}"),
        (bool(aged), "事件流含 VMAC 表项老化事件（reaper 或查表老化）",
         json.dumps(aged[-1]["detail"] if aged else {}, ensure_ascii=False)),
        (bool(flood), "事件流含 VMAC 未知单播泛洪事件",
         json.dumps(flood[-1]["detail"] if flood else {}, ensure_ascii=False)),
        (bool(relearn_p2), "泛洪探测得到新机应答后，交换机在 P2 重新学到 VMAC",
         json.dumps(relearn_p2[-1]["detail"] if relearn_p2 else {}, ensure_ascii=False)),
    ]
    p11, p12 = probe(r, 11), probe(r, 12)
    c.append((p11 is not None and not p11["answered"] and p11["switch_path"] == "forward:p1_old",
              "#11(t=3.2s) 老化前仍转发旧 P1，丢失",
              f"path={p11['switch_path'] if p11 else None} answered={p11['answered'] if p11 else None}"))
    c.append((p12 is not None and p12["answered"]
              and p12["switch_path"] == "flood_unknown_unicast",
              "#12(t=3.5s) 表项已老化，走未知单播泛洪到达新机并拿到应答",
              f"path={p12['switch_path'] if p12 else None} answered={p12['answered'] if p12 else None}"))
    return c


def checks_never(cfg, r):
    c = check_common("never", cfg, r)
    post = [p for p in r.get("probes", []) if p["post_switch"]]
    c += [
        (r["recovered"] is False, "无通告且老化未到：必须判定未恢复", f"recovered={r['recovered']}"),
        (r["recovery_seconds_from_switch"] is None and r["recovery_probe_seq"] is None
         and r["first_reply_at_s"] is None,
         "恢复时长/序号/首个应答时刻均为 null",
         f"recovery={r['recovery_seconds_from_switch']} seq={r['recovery_probe_seq']}"),
        ("尚未恢复" in r.get("message", ""), "结论报文明确包含“尚未恢复”", r.get("message", "")),
        (r["garp_sent"] == 0, "garp_max=0 时不发任何通告", f"sent={r['garp_sent']}"),
        (r["probes_after_switch"] == 8 and len(post) == 8, "切换后共 8 个探测",
         f"after={r['probes_after_switch']} probes_len={len(post)}"),
        (r["probes_unanswered_after_switch"] == 8
         and r["lost_probes_before_recovery"] == 8,
         "8 个切换后探测全部丢失并计入丢失数",
         f"unanswered={r['probes_unanswered_after_switch']} lost={r['lost_probes_before_recovery']}"),
        (all((not p["answered"]) and p["switch_path"] == "forward:p1_old" for p in post),
         "所有切换后探测均被送往旧 P1 且无应答",
         "; ".join(f"#{p['seq']}:{p['switch_path']}" for p in post)),
        (not find_events(r, "recovery_detected"), "不应出现 recovery_detected 事件", ""),
    ]
    return c


def checks_cap(cfg, r):
    """场景⑤ 满额回收 + 迟到回包 + 明细回收后累计计数仍可查。"""
    c = check_common("cap", cfg, r)
    cap = cfg["probe_record_cap"]
    n_sent = r["probes_total"]
    c += [
        (r["recovered"] is False, "所有应答都晚于时限：不能触发恢复", f"recovered={r['recovered']}"),
        (r["probes_sampling_points"] == n_sent and r["probes_skipped"] == 0,
         "本场景总有可回收记录，采样点全部实发、无跳过",
         f"points={r['probes_sampling_points']} sent={n_sent} skipped={r['probes_skipped']}"),
        (n_sent == 15, "网格 0.2~3.0 间隔 0.2 共 15 个采样点全部实发", f"sent={n_sent}"),
        (r["probes_retained"] == cap, f"结束时实际保留条数恰为上限 {cap}",
         f"retained={r['probes_retained']} cap={cap}"),
        (len(r["probes"]) == cap, "probes 明细数组长度等于实际保留条数",
         f"len(probes)={len(r['probes'])}"),
        (r["probes_evicted"] == n_sent - cap,
         "回收条数 = 实发数 − 保留数（最早发出的已超时记录先回收）",
         f"evicted={r['probes_evicted']} expect={n_sent - cap}"),
        (bool(find_events(r, "probe_record_evicted")), "事件流含明细回收事件",
         json.dumps(find_events(r, "probe_record_evicted")[:1], ensure_ascii=False)),
        (r["probes_timed_out"] == n_sent, "全部实发探测均超过每包应答时限判超时",
         f"timeout={r['probes_timed_out']} sent={n_sent}"),
        (r["probes_late_replies"] + r["probes_orphan_replies"] >= 1,
         "至少有一个延迟回包被实测到（泛洪恢复后的探测拿到迟到回包：明细还在=迟到，已回收=孤儿）",
         f"late={r['probes_late_replies']} orphan={r['probes_orphan_replies']}"),
        (r["probes_late_replies"] + r["probes_orphan_replies"] <= n_sent,
         "迟到+孤儿回包总数不超过实发探测数（每探测至多一个回包）",
         f"late={r['probes_late_replies']} orphan={r['probes_orphan_replies']} sent={n_sent}"),
        (r["probes_duplicate_replies"] == 0, "每探测仅一个回包，无重复应答",
         f"dup={r['probes_duplicate_replies']}"),
        (r["probes_answered_after_switch"] == 0, "时限内有效应答为 0，主机只给时限内回包记账",
         f"answered={r['probes_answered_after_switch']}"),
        # 明细回收后整轮累计计数仍自洽
        (r["probes_unanswered_after_switch"] == r["probes_after_switch"],
         "累计口径：切换后探测全部未有效应答（不受明细回收影响）",
         f"unanswered={r['probes_unanswered_after_switch']} after={r['probes_after_switch']}"),
        (all(p["timed_out"] and not p["answered"] for p in r["probes"]),
         "保留明细全部带 timed_out 标记且未记账",
         json.dumps([(p["seq"], p["timed_out"], p["answered"]) for p in r["probes"]], ensure_ascii=False)),
    ]
    # 保留的应是最后发出的 cap 条（回收的总是最早发出的可回收记录）
    seqs = sorted(p["seq"] for p in r["probes"])
    c.append((seqs == list(range(n_sent - cap + 1, n_sent + 1)),
              "保留明细为最后发出的若干条（最早发出的先被回收）", f"seqs={seqs}"))
    c.append((bool(find_events(r, "probe_timeout")), "事件流含超时事件", ""))
    late_ev = find_events(r, "probe_reply_late")
    orphan_ev = find_events(r, "probe_reply_orphan")
    c.append((bool(late_ev), "事件流含迟到回包事件（不记账）",
              json.dumps(late_ev[:1], ensure_ascii=False)))
    c.append((bool(orphan_ev), "事件流含孤儿回包事件（明细已回收）",
              json.dumps(orphan_ev[:1], ensure_ascii=False)))
    return c


def checks_full_skip(cfg, r):
    """场景⑥ 满额且全在等应答 → 跳过采样点（skip_sample）；之后超时回收再补发。"""
    c = check_common("full_skip", cfg, r)
    n_points = r["probes_sampling_points"]
    c += [
        (r["recovered"] is False, "切换后探测走旧端口无应答：不恢复",
         f"recovered={r['recovered']}"),
        (r["probes_skipped"] >= 1, "满额且全在等应答期间至少跳过 1 个采样点",
         f"skipped={r['probes_skipped']}"),
        (r["probes_total"] + r["probes_skipped"] == n_points,
         "计划采样点 = 实发数 + 跳过数（守恒）",
         f"sent={r['probes_total']} skipped={r['probes_skipped']} points={n_points}"),
        (r["probes_retained"] == cfg["probe_record_cap"], "结束时保留条数恰为上限",
         f"retained={r['probes_retained']} cap={cfg['probe_record_cap']}"),
        (r["probes_evicted"] >= 1, "存在明细回收（超时记录回收后才能继续发）",
         f"evicted={r['probes_evicted']}"),
        (len(r["probes"]) == cfg["probe_record_cap"],
         "probes 明细数组长度等于实际保留条数", f"len={len(r['probes'])}"),
        (bool(find_events(r, "probe_sample_skipped")), "事件流含采样点跳过事件",
         json.dumps(find_events(r, "probe_sample_skipped")[:1], ensure_ascii=False)),
        (bool(find_events(r, "probe_record_evicted")), "事件流含明细回收事件", ""),
        # 跳过只可能发生在“满额且无一条可回收（全在等应答）”时
        (all(e["detail"].get("retained_records") == cfg["probe_record_cap"]
             for e in find_events(r, "probe_sample_skipped")),
         "每次跳过发生时保留条数都等于上限（证明当时确实满额）",
         json.dumps([e["detail"] for e in find_events(r, "probe_sample_skipped")], ensure_ascii=False)),
        (r["probes_answered_after_switch"] == 0, "切换后无时限内有效应答",
         f"answered_post={r['probes_answered_after_switch']}"),
    ]
    return c


def checks_full_wait(cfg, r):
    """场景⑦ wait_for_slot：等待空位再补发，仍按 probe_stop_s 停发。"""
    c = check_common("full_wait", cfg, r)
    n_points = r["probes_sampling_points"]
    c += [
        (r["recovered"] is False, "切换后探测无有效应答：不恢复", f"recovered={r['recovered']}"),
        (r["probes_sampling_points"] == 5, "网格 0.2~1.0 共 5 个计划采样点",
         f"points={n_points}"),
        (r["probes_total"] + r["probes_skipped"] == n_points,
         "计划采样点 = 实发数 + 跳过数（守恒）",
         f"sent={r['probes_total']} skipped={r['probes_skipped']} points={n_points}"),
        (r["probes_total"] > cfg["probe_record_cap"],
         "等待策略生效：应答回收出空位后补发，实发数超过记录上限",
         f"sent={r['probes_total']} cap={cfg['probe_record_cap']}"),
        (r["probes_skipped"] >= 1, "到停发时刻仍满额：至少 1 个采样点等不到空位被跳过",
         f"skipped={r['probes_skipped']}"),
        (r["probes_retained"] == cfg["probe_record_cap"], "保留条数等于上限 2",
         f"retained={r['probes_retained']}"),
        (r["probes_evicted"] >= 1, "等待期间有记录应答后被回收，腾出补发空位",
         f"evicted={r['probes_evicted']}"),
        (bool(find_events(r, "probe_sample_skipped")), "事件流含等待至停发后的跳过事件", ""),
    ]
    skip_events = find_events(r, "probe_sample_skipped")
    c.append((all("waited_s" in e["detail"] for e in skip_events),
              "跳过事件带实际等待秒数 waited_s（证明走的是等待而非直接跳过）",
              json.dumps([e["detail"] for e in skip_events], ensure_ascii=False)))
    # 等待策略下，补发时刻不早于对应网格时刻（没有破坏“按原定时间停发”）
    last_sent = max(p["sent_at_s"] for p in r["probes"])
    c.append((last_sent <= cfg["probe_stop_s"] + 0.15,
              "最后一条实发探测不晚于 probe_stop_s 之后一个网格抖动，仍按原定时间停发",
              f"last_sent={last_sent} stop={cfg['probe_stop_s']}"))
    return c


SCENARIOS: list[dict[str, Any]] = [
    {
        "key": "normal",
        "title": "场景① 正常换机（首份 GARP 正常到达）",
        "cfg": {
            "probe_start_s": 0.3, "probe_interval_s": 0.4, "probe_stop_s": 5.6,
            "switch_at_s": 2.0, "aging_s": 6.0,
            "garp_max": 3, "garp_interval_s": 0.5, "garp_start_offset_s": 0.0,
            "lose_first_garp": False,
        },
        "check": checks_normal,
        "duration_hint_s": 6.6,
    },
    {
        "key": "loss",
        "title": "场景② 首份通告丢失（丢帧占额度，第二份成功）",
        "cfg": {
            "probe_start_s": 0.3, "probe_interval_s": 0.4, "probe_stop_s": 5.6,
            "switch_at_s": 2.0, "aging_s": 6.0,
            "garp_max": 2, "garp_interval_s": 0.5, "garp_start_offset_s": 0.0,
            "lose_first_garp": True,
        },
        "check": checks_loss,
        "duration_hint_s": 6.6,
    },
    {
        "key": "aging",
        "title": "场景③ 额度用尽后的老化（唯一 GARP 丢失，老化后泛洪恢复）",
        "cfg": {
            "probe_start_s": 0.2, "probe_interval_s": 0.3, "probe_stop_s": 7.4,
            "switch_at_s": 1.5, "aging_s": 2.0,
            "garp_max": 1, "garp_interval_s": 0.5, "garp_start_offset_s": 0.0,
            "lose_first_garp": True,
        },
        "check": checks_aging,
        "duration_hint_s": 8.4,
    },
    {
        "key": "never",
        "title": "场景④ 始终无应答（无 GARP、老化未到，报尚未恢复）",
        "cfg": {
            "probe_start_s": 0.2, "probe_interval_s": 0.25, "probe_stop_s": 3.0,
            "switch_at_s": 1.0, "aging_s": 60.0,
            "garp_max": 0, "garp_interval_s": 0.5, "garp_start_offset_s": 0.0,
            "lose_first_garp": False,
        },
        "check": checks_never,
        "duration_hint_s": 4.0,
    },
    {
        "key": "cap",
        "title": "场景⑤ 满额回收+迟到回包（cap=3，时限0.3s，回包延迟0.7s，老化1s 保证全程有回包）",
        "cfg": {
            "probe_start_s": 0.2, "probe_interval_s": 0.2, "probe_stop_s": 3.0,
            "switch_at_s": 1.0, "aging_s": 1.0,
            "garp_max": 0, "garp_interval_s": 0.5, "garp_start_offset_s": 0.0,
            "lose_first_garp": False,
            "probe_record_cap": 3, "reply_timeout_s": 0.3,
            "record_full_policy": "skip_sample", "reply_delay_s": 0.7,
        },
        "check": checks_cap,
        "duration_hint_s": 4.5,
    },
    {
        "key": "full_skip",
        "title": "场景⑥ 满额且全在等应答→跳过采样点（skip_sample，时限2s 内不超时）",
        "cfg": {
            "probe_start_s": 0.2, "probe_interval_s": 0.2, "probe_stop_s": 2.0,
            "switch_at_s": 1.0, "aging_s": 60.0,
            "garp_max": 0, "garp_interval_s": 0.5, "garp_start_offset_s": 0.0,
            "lose_first_garp": False,
            "probe_record_cap": 3, "reply_timeout_s": 2.0,
            "record_full_policy": "skip_sample", "reply_delay_s": 0.5,
        },
        "check": checks_full_skip,
        "duration_hint_s": 3.2,
    },
    {
        "key": "full_wait",
        "title": "场景⑦ 满额等待空位（wait_for_slot，回包延迟0.5s，按原停发时刻停发）",
        "cfg": {
            "probe_start_s": 0.2, "probe_interval_s": 0.2, "probe_stop_s": 1.0,
            "switch_at_s": 0.8, "aging_s": 60.0,
            "garp_max": 0, "garp_interval_s": 0.5, "garp_start_offset_s": 0.0,
            "lose_first_garp": False,
            "probe_record_cap": 2, "reply_timeout_s": 0.9,
            "record_full_policy": "wait_for_slot", "reply_delay_s": 0.5,
        },
        "check": checks_full_wait,
        "duration_hint_s": 2.2,
    },
]


# --------------------------------------------------------------------------- #
# 白盒：ICMP 序号回绕、迟到/重复/孤儿应答的记账口径（直接驱动引擎与 UDP 端点）
# --------------------------------------------------------------------------- #
def _build_reply_frame(seq: int, sent_mono: float) -> bytes:
    """按引擎帧格式构造一个主机视角的匹配 Echo Reply（载荷含完整 32 位序号）。"""
    sys.path.insert(0, str(REPO_ROOT))
    from app import frames as F  # noqa: E402

    data = struct.pack(F.PROBE_PAYLOAD_FMT, F.PROBE_MAGIC, seq, sent_mono)
    icmp = F.build_icmp_echo(F.ICMP_ECHO_REPLY, F.PROBE_IDENT, seq & 0xFFFF, data)
    ip = F.build_ipv4(F.str_ip("192.168.10.1"), F.str_ip("192.168.10.10"), 1, icmp,
                      ident=F.PROBE_IDENT)
    return F.build_ethernet(F.str_mac("02:10:00:00:00:0a"),
                            F.str_mac(VIRTUAL_MAC), F.ETH_P_IP, ip)


async def _wrap_async() -> dict[str, Any]:
    sys.path.insert(0, str(REPO_ROOT))
    from app.engine import DrillEngine  # noqa: E402
    from app.models import DrillConfig  # noqa: E402

    cfg = DrillConfig(
        probe_start_s=0.3, probe_interval_s=0.4, probe_stop_s=5.6,
        switch_at_s=2.0, aging_s=60.0, garp_max=0,
        probe_record_cap=2, reply_timeout_s=0.3,
    )
    engine = DrillEngine(cfg)
    await engine._setup_network()
    try:
        # 1) 回绕序号：完整序号 65536 与 65537，ICMP 首部 16 位分别为 0 与 1
        engine.switch_mono = time.monotonic()
        engine.switch_t = engine.rel_t(engine.switch_mono)
        engine._send_probe()   # seq=1（先占一个名额，便于制造回收）
        engine._next_seq = 65535
        engine._send_probe()   # seq=65536，icmp_seq16=0
        wrap_seq = 65536
        assert engine.probes[wrap_seq].seq == wrap_seq
        assert (wrap_seq & 0xFFFF) == 0

        # 2) 用“回绕后的首部序号 0 + 载荷完整序号 65536”构造应答，必须匹配到同一条
        frame = _build_reply_frame(wrap_seq, engine.probes[wrap_seq].sent_mono)
        engine._on_host_datagram(frame, ("127.0.0.1", 0))
        assert engine.probes[wrap_seq].answered, "回绕序号应答未被认准"
        assert engine._post_answered_total >= 1

        # 3) 再注入一次同一应答：重复，不二次记账
        engine._on_host_datagram(frame, ("127.0.0.1", 0))
        assert engine.probes_duplicate_replies == 1
        assert engine._all_answered_total == 1

        # 4) 回收一条已应答明细后，迟到的同序号应答变成孤儿（不回退累计计数）
        evicted = engine._reclaim_oldest()
        assert evicted is not None and engine.probes_evicted == 1
        engine._on_host_datagram(frame, ("127.0.0.1", 0))
        assert engine.probes_orphan_replies == 1
        assert engine._all_answered_total == 1

        # 5) 新探测超时后注入应答：迟到，只记事件不记账
        engine._send_probe()   # seq=65537，icmp_seq16=1
        late_seq = 65537
        engine._timeout_sweep(engine.probes[late_seq].sent_mono + cfg.reply_timeout_s + 0.01)
        assert engine.probes[late_seq].timed_out
        late_frame = _build_reply_frame(late_seq, engine.probes[late_seq].sent_mono)
        engine._on_host_datagram(late_frame, ("127.0.0.1", 0))
        assert engine.probes_late_replies == 1
        assert not engine.probes[late_seq].answered
        assert engine.probes[late_seq].late
        assert engine._all_answered_total == 1
        return {
            "duplicate": engine.probes_duplicate_replies,
            "orphan": engine.probes_orphan_replies,
            "late": engine.probes_late_replies,
            "evicted": engine.probes_evicted,
            "answered_total": engine._all_answered_total,
            "wrap_seq_recognized": True,
        }
    finally:
        await engine._cleanup()


def run_wrap_whitebox() -> list[tuple[bool, str, str]]:
    print("\n== 白盒：ICMP 序号回绕认准 + 重复/孤儿/迟到记账 ==")
    stats = asyncio.run(_wrap_async())
    checks = [
        (stats["answered_total"] == 1, "回绕探测(65536→首部0)的应答按载荷完整序号认准且仅记账一次",
         json.dumps(stats, ensure_ascii=False)),
        (stats["duplicate"] == 1, "重复应答计入 probes_duplicate_replies 且不二次记账", ""),
        (stats["orphan"] == 1 and stats["evicted"] >= 1,
         "明细回收后同序号应答计为孤儿，整轮有效记账不回退", ""),
        (stats["late"] == 1, "超时后的应答计为迟到、不恢复 answered 状态", ""),
        (stats["wrap_seq_recognized"] is True, "ICMP 首部序号回绕（65536→0）仍认准对应探测", ""),
    ]
    for ok, desc, detail in checks:
        print(f"  [{PASS if ok else FAIL}] {desc}" + (f"  | {detail}" if (detail and not ok) else ""))
    return checks


# --------------------------------------------------------------------------- #
# HTTP 执行器
# --------------------------------------------------------------------------- #
def http_json(method: str, url: str, payload: dict | None = None, timeout: float = 10.0):
    data = None if payload is None else json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url, data=data, method=method,
        headers={"Content-Type": "application/json"} if data else {},
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        body = resp.read().decode("utf-8")
        return resp.status, (json.loads(body) if body else None)


def wait_http(base: str, drill_id: str, deadline_s: float = 120.0) -> dict[str, Any]:
    deadline = time.monotonic() + deadline_s
    last: dict[str, Any] = {}
    while time.monotonic() < deadline:
        try:
            _, r = http_json("GET", f"{base}/api/drills/{drill_id}", timeout=5)
            last = r
            if r.get("status") in ("completed", "failed", "cancelled"):
                return r
        except (urllib.error.URLError, TimeoutError) as exc:
            print(f"    ...轮询异常重试: {exc}")
        time.sleep(0.25)
    raise TimeoutError(f"演练 {drill_id} 在 {deadline_s}s 内未结束，最后状态={last.get('status')}")


def run_http(base: str, only: str | None) -> list[tuple[str, bool, list[tuple[bool, str, str]]]]:
    # 先核对 /docs 与健康检查
    print("== 服务可达性 ==")
    try:
        with urllib.request.urlopen(f"{base}/health", timeout=5) as resp:
            health = json.loads(resp.read().decode())
            print(f"  GET /health -> {resp.status} {health}")
            assert health.get("status") == "ok"
        with urllib.request.urlopen(f"{base}/docs", timeout=5) as resp:
            docs_html = resp.read().decode("utf-8", errors="replace")
            print(f"  GET /docs  -> {resp.status} bytes={len(docs_html)} "
                  f"swagger_ui={'swagger-ui' in docs_html.lower()}")
            assert resp.status == 200 and "swagger" in docs_html.lower()
        _, spec = http_json("GET", f"{base}/openapi.json")
        paths = spec.get("paths", {})
        assert "/api/drills" in paths and "/api/drills/{drill_id}" in paths
        print("  GET /openapi.json 包含 /api/drills 与 /api/drills/{drill_id} ✓")
    except Exception as exc:
        print(f"[FATAL] 无法访问 {base}：{type(exc).__name__}: {exc}")
        print("        请先启动服务：docker compose up --build  或  "
              "uvicorn app.main:app --host 0.0.0.0 --port 8000")
        raise SystemExit(2)

    results = []
    for sc in SCENARIOS:
        if only and sc["key"] != only:
            continue
        print(f"\n== {sc['title']} ==")
        print(f"  配置: {json.dumps(sc['cfg'], ensure_ascii=False)}")
        t0 = time.monotonic()
        status, accepted = http_json("POST", f"{base}/api/drills", sc["cfg"], timeout=15)
        assert status == 201, f"POST 失败 status={status} body={accepted}"
        drill_id = accepted["drill_id"]
        print(f"  已创建 drill_id={drill_id}，等待演练结束（约 {sc['duration_hint_s']}s）...")
        r = wait_http(base, drill_id)
        wall = time.monotonic() - t0
        print(f"  结束 status={r['status']} 墙钟={wall:.1f}s "
              f"恢复={r['recovered']} 恢复耗时={r['recovery_seconds_from_switch']}s")
        checks = sc["check"](sc["cfg"], r)
        results.append((sc["key"], True, checks))
        for ok, desc, detail in checks:
            print(f"  [{PASS if ok else FAIL}] {desc}" + (f"  | {detail}" if (detail and not ok) else ""))
    return results


# --------------------------------------------------------------------------- #
# 进程内执行器（无需 HTTP/容器，便于开发期快速核对）
# --------------------------------------------------------------------------- #
def run_inprocess(only: str | None) -> list[tuple[str, bool, list[tuple[bool, str, str]]]]:
    sys.path.insert(0, str(REPO_ROOT))
    # 以 -I 风格隔离? 这里是用户主动运行的自测脚本，需要正常导入 app
    from app.engine import DrillEngine  # noqa: E402
    from app.models import DrillConfig  # noqa: E402

    results = []
    for sc in SCENARIOS:
        if only and sc["key"] != only:
            continue
        print(f"\n== {sc['title']} ==")
        print(f"  配置: {json.dumps(sc['cfg'], ensure_ascii=False)}")

        async def _one() -> dict[str, Any]:
            engine = DrillEngine(DrillConfig(**sc["cfg"]))
            await engine.run()
            return engine.to_result().model_dump()

        t0 = time.monotonic()
        r = asyncio.run(_one())
        print(f"  结束 status={r['status']} 墙钟={time.monotonic() - t0:.1f}s "
              f"恢复={r['recovered']} 恢复耗时={r['recovery_seconds_from_switch']}s")
        checks = sc["check"](sc["cfg"], r)
        results.append((sc["key"], True, checks))
        for ok, desc, detail in checks:
            print(f"  [{PASS if ok else FAIL}] {desc}" + (f"  | {detail}" if (detail and not ok) else ""))
    return results


# --------------------------------------------------------------------------- #
def main() -> int:
    parser = argparse.ArgumentParser(description="虚拟网关换机演练自测")
    parser.add_argument("--base-url", default=os.environ.get("BASE_URL", "http://127.0.0.1:8000"))
    parser.add_argument("--inprocess", action="store_true", help="直接在进程内运行引擎，不走 HTTP")
    parser.add_argument("--scenario", choices=[s["key"] for s in SCENARIOS], help="只运行指定场景")
    parser.add_argument("--wrap-only", action="store_true",
                        help="只运行 ICMP 序号回绕白盒测试（自动包含 --inprocess 语义）")
    args = parser.parse_args()

    print("=" * 78)
    print("虚拟网关换机断时长演练 · 自测")
    print(f"模式: {'inprocess' if (args.inprocess or args.wrap_only) else 'HTTP ' + args.base_url}")
    print("=" * 78)

    extra: list[tuple[bool, str, str]] = []
    if args.wrap_only:
        extra = run_wrap_whitebox()
        results: list[tuple[str, bool, list[tuple[bool, str, str]]]] = [("wrap", True, extra)]
    elif args.inprocess:
        results = run_inprocess(args.scenario)
        if not args.scenario:
            extra = run_wrap_whitebox()
            results.append(("wrap", True, extra))
    else:
        results = run_http(args.base_url.rstrip("/"), args.scenario)

    total = sum(len(chks) for _, _, chks in results)
    failed = [(key, desc, detail) for key, _, chks in results for ok, desc, detail in chks if not ok]
    print("\n" + "=" * 78)
    print(f"汇总: 场景 {len(results)} 个，断言 {total} 条，通过 {total - len(failed)} 条，失败 {len(failed)} 条")
    if failed:
        for key, desc, detail in failed:
            print(f"  [FAIL][{key}] {desc} | {detail}")
        print("自测结果: ❌ 未通过")
        return 1
    print("自测结果: ✅ 全部通过")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
