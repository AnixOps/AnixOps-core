# 更新日志片段

每个 PR 在本目录新增一个片段文件，不直接编辑 `CHANGELOG.md` 的 Unreleased 小节，避免并行 PR 在同一位置冲突。发布准备时由脚本把片段编译为版本小节并删除。

## 文件

- 文件名：`<PR 编号或短 slug>.<category>.md`，例如 `482.fixed.md`、`migrated-01.mesh.md`。PR 编号用纯数字；PR 编号未知时用小写字母、数字与连字符组成的 slug。
- `category` 与 `CHANGELOG.md` 的小节对应：

  | category | 小节 |
  | --- | --- |
  | `upgrade` | 从上一个小版本升级 |
  | `security` | Security |
  | `added` | Added |
  | `changed` | Changed |
  | `fixed` | Fixed |
  | `removed` | Removed |
  | `mesh` | Mesh |
  | `engine` | 引擎 |
  | `release-process` | Release process |

- 内容：一条或多条以 `- ` 开头的条目，写法、语言与风格与 `CHANGELOG.md` 现有条目相同；不写标题（小节由文件名决定），不得为空。
- 编译时按 category（上表顺序）再按 PR 编号排序；slug 排在编号之后。

## CI 检查

`policy-fast` 的 “Changelog fragments” 步骤对 PR 运行 `.github/scripts/changelog_fragments.py check`（基线可以是 `main` 或 `release/X.Y`）：

1. 改动 `crates/`、`apps/`、`third_party/` 下的非 Markdown 文件（`Cargo.toml`、`Cargo.lock` 除外）的 PR，必须新增至少一个合法片段；`crates/`、`apps/` 下路径含 `tests/`、`benches/`、`fuzz/` 目录段的文件，以及文件名为 `tests.rs` 或 `*_test.rs` 的文件视为纯测试代码，不算用户可见改动；文件名、category、内容非空且以 `- ` 开头、不含标题都要通过检查。没有豁免标签。
2. 所有新增或修改的片段都必须合法，不论 PR 改了什么。
3. PR 不得修改 `CHANGELOG.md` 的 Unreleased 小节；比较对象是 PR 与基线的合并基点（`git merge-base`），落后于基线的分支不会因基线自身的改动被误报。
4. 发布准备变更例外：以“删除了至少一个片段”识别（编译与同步回 `main` 时的清理都属此类）。它可以修改 `CHANGELOG.md`，但不得同时改动上述代码路径。`CHANGELOG.md` 其他小节（如版本小节）的改动不受第 3 条限制。

本目录的 `README.md` 在基线不存在时（引入本机制的 PR）上述规则暂不生效。

## 发布时编译

发布准备 PR（`main` 或 `release/X.Y`，打标签之前）运行：

```bash
python3 .github/scripts/changelog_fragments.py compile v0.3.1 --branch release/0.3
```

脚本在 Unreleased 之后插入 `## v0.3.1 - <UTC 日期>` 小节（可用 `--date YYYY-MM-DD`），并删除已编译的片段。`--branch` 在 `release/X.Y` 上校验版本属于 `X.Y`。小节标题格式保持 `release-version-check.sh` 要求的 `## vX.Y.Z[-rc.N] - YYYY-MM-DD`。版本小节已存在时脚本拒绝执行；RC 合并为正式版仍手工编辑版本小节。

维护分支的补丁修复：从 `main` 挑选到 `release/X.Y` 的提交必须带上原 PR 的片段文件（同名），补丁版发布准备时它被编译进补丁版小节。把该版本小节同步回 `main` 时，同一个同步 PR 要删除 `main` 上已被编译的同名片段，避免这些条目在下一个小版本中重复出现：

```bash
python3 .github/scripts/changelog_fragments.py prune <编译提交删除的片段文件名...>
```

文件名可用 `git show --diff-filter=D --name-only --pretty=format: <编译提交> -- changelog.d` 取得。
