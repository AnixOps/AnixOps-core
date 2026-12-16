"""Scenarios that wait for a feature (docs/mesh-e2e.md, status "待启用").

A pending scenario is listed in the results as pending and never counted as
passed. It is enabled by moving it to `ENABLED` in scenarios.py together with
its docs row; its assertions are not relaxed.
"""

from bidir import BIDIRECTIONAL

# id: (title, requirements, what it waits for)
PENDING = {
    "P01": ("两地区各两台边界节点经骨干互联，跨地区互访", ["R18", "R19", "R22"],
            "开源构建没有骨干链路实现（#342 已合并，engine-outbound 只有注册接口）；实际链路场景在闭源构建中运行"),
    "P02": ("一台边界节点下线后跨地区流量改走同区另一台边界节点", ["R19"],
            "同 P01"),
    "P03": ("地区间直连劣化时经第三地区绕行，恢复后切回", ["R19"],
            "同 P01；另需第三地区"),
    "P05": ("旧版节点与我方节点黑盒互通（两种模式）", ["R1", "R2"],
            "已在独立的互通工作流中运行（docs/mesh-interop.md 的 I01–I04），不进入本工作流的必过项；变量见 docs/manual-intervention.md"),
    "P06": ("旧版节点留在旧网，经我方桥接节点访问区域网络", ["R1", "R30"],
            "P05 与桥接迁移（规范 §15.11）"),
    # E28-E31 (bidirectional paths); the functions live in bidir.py.
    **{sid: (title, reqs, waits) for sid, (_, title, reqs, waits) in BIDIRECTIONAL.items()},
}
