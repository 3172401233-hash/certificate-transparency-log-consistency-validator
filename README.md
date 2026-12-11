# Certificate Transparency Log Consistency Validator

面向多 CT Log 签发流水线的确定性离线一致性验证器。它在进程内建模四个 CT
日志、证书、SCT、RFC 6962 Merkle 树、签名密钥轮换、树头缓存、跨区域缓存、
日志重启、网络分区和有界重试，并用同一个权威裁决器保证每个证书只有一个最终
结论。

项目只使用 Python 标准库，目标运行栈是题目指定的 Python 3.8.2 + `unittest`；
当前环境的 Python 3.14.4 也可直接运行。所有时间都是确定性逻辑毫秒，不连接真实
CT Log、网络服务或外部数据库。

## 最近一次完整结果

执行 `./run_checks.sh` 的确定性结果为：

- `28/28` 个 `unittest` 用例通过；Python 3.8.2 下同一套测试也全部通过。
- 验收闸门 `11/11` 通过，`artifacts/result.json` 中 `passed=true`。
- `1200` 张合法证书全部通过，成功率 `1.000000`，高于 `99.9%` 门槛。
- 未入树 SCT、树头回退、跨日志证据混用、重复日志计数和旧密钥证据的安全接受数为 `0`。
- `8` 类负面事故全部被安全裁决拒绝，并被故意保留的朴素审计器错误接受或产生区域分歧。
- 战役中 `35` 次一次性网络/重启故障经有界重试后恢复；`20` 张使用未受影响日志的证书全部通过。
- 6 项内存容量探针全部通过；所有 `BoundedMap`、`BoundedRing` 和 LRU 树头缓存均未超过条目数或估算字节上限。

报告写入：

- `artifacts/ct-log-consistency-report.json`：完整闸门、事故证据、战役指标和资源统计。
- `artifacts/result.json`：CI 友好的摘要。
- `artifacts/ct-log-memory-pressure.json`：内存上限探针结果。

## 一分钟运行

```bash
# 编译、28 个单元测试、内存压力、1200 证书验收和 200 证书 demo
./run_checks.sh

# 只运行测试
python3 -m unittest discover -s tests -p 'test_*.py' -v

# 运行完整验收并生成报告
python3 run_validator.py acceptance \
  --seed 82301 \
  --load 1200 \
  --output artifacts/ct-log-consistency-report.json \
  --result artifacts/result.json

# 查看单个事故的完整 JSON 裁决
python3 -m ct_log_consistency_validator scenario \
  --name duplicate_log_counted_twice

# 只运行内存上限探针
python3 -m ct_log_consistency_validator pressure
```

`acceptance` 在全部闸门通过时退出码为 `0`，否则为 `1`。`scenario` 中的负面剧本
被安全验证器拒绝是预期行为，命令本身仍返回 `0`，因为它成功展示了裁决结果。

## 判定规则

一张证书只有同时满足以下条件才会被标记为 `ACCEPTED`：

1. 证据中的 `log_id`、SCT、InclusionProof 和 TreeHead 全部绑定同一个日志。
2. SCT 绑定的证书指纹与待验证证书一致，证明叶哈希等于该证书的 CT 叶输入哈希。
3. SCT 与 TreeHead 的签名可由对应日志信任密钥环中的密钥验证；未知密钥、坏签名拒绝。
4. SCT 时间不早于证书生成时间，也不超过逻辑当前时间加时钟偏差；密钥必须在 SCT/STH 时间处于有效期。
5. InclusionProof 的索引、树大小、路径和根满足真实 SHA-256 RFC 6962 包含证明校验。
6. TreeHead 不低于已观察到的单调水位；回退或同大小不同根会产生 `TREE_HEAD_ROLLBACK_OR_FORK`。
7. 在带权威历史的模拟世界中，TreeHead 根还会与该日志仅追加历史重算出的根和已签名头一致。
8. 至少在策略要求的 `3` 个不同 `log_id` 上各有一个完整有效证明；同一日志的多个 SCT 或多条证据只计一次。

任何一项无法完成，裁决都是终态 `REJECTED`，并带稳定原因码，例如
`INSUFFICIENT_DISTINCT_VALID_LOGS`、`SCT_TIMESTAMP_BEFORE_CERTIFICATE`、
`RETIRED_SIGNING_KEY_FOR_NEW_EVIDENCE`、`TREE_HEAD_ROLLBACK_OR_FORK`、
`INCLUSION_PROOF_INVALID` 或 `CROSS_LOG_EVIDENCE_MIXING`。系统没有“先接受、
事后撤回”的写路径：裁决在所有检查完成后一次性生成并按证据摘要缓存。

## 故障与防护映射

| 题面故障 | 参考实现的处理 | 对应测试/剧本 |
| --- | --- | --- |
| 审计把同一 CT log 计算两次 | 以 `log_id` 建立有效结果集合，重复条目只增加 `duplicate_log_entries`，不增加不同日志数 | `duplicate_log_counted_twice`、`test_duplicate_log_is_not_counted_as_three_distinct_logs` |
| 一个区域通过、另一个区域拒绝 | 区域网关只提交证据并读取同一个 `Adjudicator` 终态；朴素审计器保留区域行数计数分歧作为负面对照 | `run_naive_regional_divergence`、所有事故的 `region_converged` 闸门 |
| SCT 时间早于证书生成 | 比较 `sct.timestamp_ms` 与 `certificate.created_at_ms`，直接拒绝 | `timestamp_before_certificate_scenario` |
| 日志重启后旧证明失效 | 真实 Merkle 校验失败；采集器按有界退避重试，恢复后重新从仅追加历史取证明 | `broken_inclusion_proof_scenario`、分区恢复剧本、重试测试 |
| 签名密钥轮换 | 每个密钥有 `activated_at_ms`/`retired_at_ms`；轮换后旧密钥签名的新时间证据拒绝，当前密钥正常证据通过 | `old_signing_key_scenario`、`key_rotation_recovery_scenario` |
| 跨区域缓存延迟和分裂视图 | `RegionNode` 有独立有界 TreeHead 缓存；安全裁决器维护单调水位，并用权威日志历史核对回退/分叉头 | `rolled_back_tree_head_scenario`、`network.py` |
| 网络分区和等待响应 | `FaultWindow` 与一次性脚本失败模拟重启/分区；`EvidenceCollector` 最多 5 次尝试和指数退避；`inflight` 注册表有硬上限 | `run_unaffected_and_recovery`、`test_transient_network_failure_is_retried_and_state_cleared` |
| 用 A 日志证明补 B 日志 SCT | 强制四类对象 `log_id` 一致，并逐日志验证签名、树头和证明；不同日志密钥环不能互相验证 | `cross_log_mixing_scenario` |
| 未入树 SCT | 没有有效 InclusionProof 或 Merkle 根不匹配即拒绝；战役审计器复查所有 accepted 裁决 | `broken_inclusion_proof_scenario`、`auditor.py` |
| 内存持续增长 | 待验证证明、树头缓存、等待响应、失败记录、重试状态、裁决和事件全部使用带条目数/字节预算的容器 | `test_bounded.py`、`test_pipeline_bounds.py`、`pressure` |
| 故障影响其他日志 | Alpha 分区/重启期间，Beta/Gamma/Delta 上的 20 张证书仍完成三日志验证 | `run_unaffected_and_recovery` |

## 目录结构

```text
ct_log_consistency_validator/
  config.py       # ResourceLimits 和默认三日志策略
  bounded.py      # BoundedMap、BoundedLRUCache、BoundedRing 和字节估算
  merkle.py       # SHA-256 叶/节点哈希、RFC 6962 根、证明生成与校验
  signing.py      # 规范化 JSON 与 HMAC-SHA256 签名/常量时间校验
  models.py       # Certificate、SCT、TreeHead、InclusionProof、Verdict 等
  logs.py         # 仅追加 CTLog、KeyRing、密钥轮换、STH 和证据构造
  cache.py        # 有界 TreeHead LRU 与单调水位
  network.py      # 虚拟时钟、区域缓存、故障窗口、等待请求和确定性传输
  verifier.py     # 单日志 SCT/密钥/时间/树头/包含证明校验
  adjudicator.py  # 重试采集器、原子终态裁决器和 Pipeline 门面
  auditor.py      # 独立复查 accepted 裁决的日志去重和证明链
  naive.py        # 故意保留缺陷的朴素审计负面对照
  world.py        # 四日志确定性世界和证书工厂
  scenarios.py    # 9 个事故、1200 证书战役、分区恢复和内存压力
  acceptance.py   # 11 个验收闸门、JSON 报告和摘要
  cli.py          # acceptance/demo/scenario/pressure 命令
  __main__.py     # python -m 入口
tests/            # 28 个 unittest，覆盖原语、边界、协议、恢复和 CLI
run_validator.py  # 根目录脚本入口
run_checks.sh     # 一键检查
pyproject.toml    # 无第三方依赖的包配置
```

## 库调用示例

```python
from ct_log_consistency_validator.world import build_world
from ct_log_consistency_validator.adjudicator import CTValidationPipeline

world = build_world(seed=82301)
pipeline = CTValidationPipeline(world, required_distinct_logs=3)

certificate = world.make_certificate(
    0, cert_id="example-cert", created_at_ms=world.clock.now()
)
log_ids = ["ct-alpha", "ct-beta", "ct-gamma"]

for log_id in log_ids:
    world.log(log_id).issue_sct(
        certificate, at_ms=certificate.created_at_ms
    )

verdict = pipeline.collect_and_verify_safe(
    certificate, log_ids, region="region-a",
    now_ms=certificate.created_at_ms,
)
print(verdict.status, verdict.accepted, verdict.valid_log_ids)
```

直接调用 `Adjudicator.adjudicate(certificate, bundles, now_ms=...)` 时，可以传入
外部审计包构造的 `LogEvidence` 列表；`run_incident` 展示了每个负面剧本的完整
输入和稳定原因码。

## 内存上限

默认 `ResourceLimits` 对五类题面状态给出真实硬预算：

- `pending-verification-proofs`：256 条 / 2 MiB，超限的非 LRU 注册表抛 `CapacityExceeded`。
- `tree-head-cache`：160 个树头 / 512 KiB，LRU 淘汰；另有 64 个单调水位 / 64 KiB。
- `waiting-log-responses`：128 个在途请求 / 512 KiB。
- `failed-audit-records`：256 条 / 512 KiB 的 FIFO 环。
- `log-retry-state`：512 个重试键 / 512 KiB。

此外，裁决 LRU 为 8192 条 / 4 MiB，事件环为 2000 条 / 2 MiB。字节数由递归
对象估算和容器记账维护；`pressure` 命令会用极小限额验证计数、字节和 LRU/环淘汰。

## 模拟边界

这是协议语义和故障恢复的确定性参考实现，不是真实 CT 客户端或生产签发系统。
Merkle 树使用真实 SHA-256 和 RFC 6962 路径规则；为保持标准库零依赖和确定性，
SCT/STH 签名使用带 `key_id` 生命周期的 HMAC-SHA256 模型，而不是真实 ECDSA
证书签名。所有网络延迟、分区、重启和时间均由逻辑时钟与剧本驱动；报告中的
99.9% 以上成功率来自确定性流量模型和故障注入，用于回归协议不变量，不替代真实
网络和负载压测。
