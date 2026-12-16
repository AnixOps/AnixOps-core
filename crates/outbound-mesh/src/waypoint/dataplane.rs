//! 末端途经点数据面的丢弃原因计数与拒绝结果的归类，见协议 §17.2.9。
//!
//! 计数只按原因聚合，不含逐流地址、端口或登记编号。

use std::collections::BTreeMap;

use super::nat::Reject;
use crate::bidir_wire::ErrorCode;

/// 双向报文被丢弃的原因。
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub enum Reason {
    /// 本机不满足双向途经点的条件。
    Disabled,
    /// 线格式、公共头或明文头无效。
    Malformed,
    /// 外层来源不是 A 或已确认支持双向的途经点。
    Origin,
    /// 内层认证失败、没有会话或重放。
    Session,
    /// 登记缺失、过期、所有者或目的不符。
    Registration,
    /// 目标、源地址或地址族越权。
    Scope,
    /// 分片、不支持的协议或无法安全解析的报头。
    Unsupported,
    /// 转发计数、下一途经点或目的不可用。
    Route,
    /// 非新流首包且没有映射。
    NoMapping,
    /// 命中退役记录的旧应答。
    Retired,
    /// 回包的发送方不是登记的目的节点。
    Sender,
    /// 表、份额、端口或建流限速耗尽。
    Capacity,
    /// 回包超过种类 7 的长度上限。
    Mtu,
    /// 网关取样（明文种类 9）的校验或诊断映射失败，只计数。
    Sample,
    /// 登记被撤销或替换，但种类 8 代码 1 未能送出（无路由、限速或无会话）。
    Revoked,
}

/// 按原因聚合的丢弃计数。
#[derive(Default)]
pub struct Counters(BTreeMap<Reason, u64>);

impl Counters {
    pub fn count(&mut self, reason: Reason) {
        *self.0.entry(reason).or_default() += 1;
    }

    pub fn get(&self, reason: Reason) -> u64 {
        self.0.get(&reason).copied().unwrap_or(0)
    }
}

/// 拒绝结果的原因，以及应向已核实的发起方报告的种类 8 错误代码。
pub fn classify(reject: Reject) -> (Reason, Option<ErrorCode>) {
    match reject {
        Reject::Unsupported(_) => (Reason::Unsupported, None),
        Reject::NotAuthorized => (Reason::Registration, None),
        Reject::OutOfScope | Reject::Family => (Reason::Scope, None),
        Reject::NoMapping => (Reason::NoMapping, None),
        Reject::Retired => (Reason::Retired, None),
        Reject::WrongSender => (Reason::Sender, None),
        Reject::Capacity | Reject::RateLimited => (Reason::Capacity, Some(ErrorCode::Capacity)),
        Reject::Sample => (Reason::Sample, None),
        Reject::TooBig(_) => (Reason::Mtu, None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_capacity_is_reported_to_the_initiator() {
        for reject in [Reject::Capacity, Reject::RateLimited] {
            assert_eq!(
                classify(reject),
                (Reason::Capacity, Some(ErrorCode::Capacity))
            );
        }
        for reject in [
            Reject::NotAuthorized,
            Reject::OutOfScope,
            Reject::NoMapping,
            Reject::Retired,
            Reject::WrongSender,
            Reject::Sample,
            Reject::TooBig(1),
        ] {
            assert_eq!(classify(reject).1, None);
        }
        let mut counters = Counters::default();
        counters.count(Reason::Mtu);
        assert_eq!(
            (counters.get(Reason::Mtu), counters.get(Reason::Sample)),
            (1, 0)
        );
    }
}
