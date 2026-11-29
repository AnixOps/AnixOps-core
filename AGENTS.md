
### `AGENTS.md` 完整内容

```md
# Agents

本文件用于兼容常见 AI 编码工具。项目主规范见 [AGENT.md](AGENT.md)。

必须遵守的最高优先级项目规则：

- 本机只负责代码和文档编写。
- 所有测试、构建、编译、打包、发布验证都必须在 GitHub Actions 中运行。
- 不得在本机运行本地测试或构建命令。
- 无法通过自动化完成的事项必须记录到 `docs/manual-intervention.md`。
- 当前切片尚未完成、工作区已有改动或 CI 为 `queued`/`in_progress` 都不是停止条件；必须继续完成当前切片或下一个不依赖 CI 结果的工作。
- 不得只重复“已开始”“尚未完成”“等待 CI”或相同的 `pending_ci` 状态，也不得在目标未变化时反复完整读取目标文件。
- 已指定当前切片或优先级时不得再次要求范围决策；只有真实权限、安全、许可、用户改动冲突或无法从仓库规范推导的互斥选择才允许暂停。
- 每个功能切片应以实现、入口、关键合同测试、错误/脱敏处理和必要文档组成一个可独立回滚的纵向提交，避免机械拆分微提交。
- 推送后只做非阻塞 CI 查询；运行中的 CI 只记录 run ID/URL，不等待或循环轮询，明确失败时才根据失败日志优先修复。
- 用户可见的改动（`crates/`、`apps/`、`third_party/` 下的代码）在 `changelog.d/` 新增一个片段文件 `<PR 编号>.<category>.md`，不得直接编辑 `CHANGELOG.md` 的 Unreleased 小节；格式、检查与发布时编译见 [changelog.d/README.md](changelog.d/README.md)。

开始任何任务前，请先阅读 [AGENT.md](AGENT.md) 和 [docs/ci-cd-policy.md](docs/ci-cd-policy.md)。