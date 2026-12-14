import Foundation
import SwiftUI

enum ScanMode: String, CaseIterable, Identifiable {
    case quick = "快速"
    case standard = "标准"
    case deep = "深度"

    var id: String { rawValue }

    var repeats: Int {
        switch self {
        case .quick: return 2
        case .standard: return 3
        case .deep: return 5
        }
    }

    var sampleNodes: Bool {
        self == .deep
    }

    var subtitle: String {
        switch self {
        case .quick: return "每域 2 次"
        case .standard: return "每域 3 次"
        case .deep: return "5 次 + 节点抽样"
        }
    }
}

enum FindingStatus: String {
    case ok, warn, fail

    var color: Color {
        switch self {
        case .ok: return DesignToken.okInk
        case .warn: return DesignToken.warnInk
        case .fail: return DesignToken.failInk
        }
    }

    var symbol: String {
        switch self {
        case .ok: return "checkmark.circle.fill"
        case .warn: return "exclamationmark.circle.fill"
        case .fail: return "xmark.circle.fill"
        }
    }
}

enum LayerKind: Int, CaseIterable, Identifiable {
    case l0Network = 0
    case l1Core = 1
    case l2Baseline = 2
    case l3Domains = 3
    case l4DeepDive = 4
    case l5Nodes = 5

    var id: Int { rawValue }

    var shortTitle: String {
        switch self {
        case .l0Network: return "L0 本机"
        case .l1Core: return "L1 内核"
        case .l2Baseline: return "L2 基线"
        case .l3Domains: return "L3 矩阵"
        case .l4DeepDive: return "L4 深挖"
        case .l5Nodes: return "L5 节点"
        }
    }

    var fullTitle: String {
        switch self {
        case .l0Network: return "L0 本机网络"
        case .l1Core: return "L1 代理内核"
        case .l2Baseline: return "L2 链路基线"
        case .l3Domains: return "L3 域名矩阵"
        case .l4DeepDive: return "L4 失败深挖"
        case .l5Nodes: return "L5 节点健康"
        }
    }
}

enum LayerProgress: Equatable {
    case idle
    case running
    case done(FindingStatus)
    case skipped
}

struct Finding: Identifiable {
    let id = UUID()
    let layer: LayerKind
    let item: String
    let status: FindingStatus
    let detail: String
}

enum DomainKind: String {
    case baseline = "基线"
    case cn = "国内"
    case intl = "国际"
}

struct TargetSpec {
    let url: String
    let name: String
    let family: String?
    let kind: DomainKind
}

struct ProbeRun: Identifiable {
    let id = UUID()
    let code: Int
    let seconds: Double
    let ok: Bool
}

struct DomainResult: Identifiable {
    var id: String { name }
    let name: String
    let url: String
    let family: String?
    let kind: DomainKind
    let runs: [ProbeRun]

    var okCount: Int { runs.filter(\.ok).count }
    var totalCount: Int { runs.count }
    var okAll: Bool { !runs.isEmpty && okCount == totalCount }
    var okNone: Bool { okCount == 0 }
    var mixed: Bool { !okAll && !okNone }

    var status: FindingStatus {
        if okAll { return .ok }
        if mixed { return .warn }
        return .fail
    }

    var avgSeconds: Double {
        let valid = runs.filter { $0.seconds > 0 }.map(\.seconds)
        guard !valid.isEmpty else { return 0 }
        return valid.reduce(0, +) / Double(valid.count)
    }

    var rateText: String { "\(okCount)/\(totalCount)" }
}

struct TLSProbeResult {
    let stage: String      // PROXY | CONNECT | TLS
    let ok: Bool
    let version: String?   // e.g. TLSv1.3
    let detail: String
    let connectSeconds: Double
    let tlsSeconds: Double
}

struct DNSServerSample: Identifiable {
    var id: String { server }
    let server: String
    let ips: [String]
    let owners: [String]
}

struct DeepDiveResult: Identifiable {
    var id: String { name }
    let name: String
    let host: String
    let family: String?
    let tls: TLSProbeResult
    let dnsSystem: [String]
    let dnsSuspect: Bool
    let dnsWhy: String
    let dnsServers: [DNSServerSample]
    let dnsCore: [String]?
    let coreBad: Bool
    let coreWhy: String
}

struct NodeDelay: Identifiable {
    var id: String { name }
    let name: String
    let delayMs: Int?
    let isCurrent: Bool
}

struct Verdict {
    let code: Int
    let category: String
    let summary: String
    let advice: [String]

    var accentColor: Color {
        switch code {
        case 0: return DesignToken.okInk
        case 5: return DesignToken.interceptInk
        case 1, 2, 8: return DesignToken.failInk
        case 3, 4, 6: return DesignToken.warnInk
        default: return .secondary
        }
    }
}

struct DiagnosticReport: Identifiable {
    let id = UUID()
    let timestamp: Date
    let mode: ScanMode
    let elapsedSeconds: Double
    let verdict: Verdict
    let findings: [Finding]
    let domains: [DomainResult]
    let deepDives: [DeepDiveResult]
    let nodeDelays: [NodeDelay]

    // 环境摘要字段
    let gateway: String?
    let interfaceName: String?
    let localIP: String?
    let systemDNS: [String]
    let coreAPI: String?
    let coreVersion: String?
    let mixedPort: Int
    let proxyProtocol: String
    let tunOn: Bool
    let utunIPs: [String]
    let runMode: String?
    let currentNode: String?
    let selectorGroup: String?
    let systemProxySummary: String

    func formattedTextReport() -> String {
        var lines: [String] = []
        let df = DateFormatter()
        df.dateFormat = "yyyy-MM-dd HH:mm:ss"
        lines.append("════════════════════════════════════════════════════════════")
        lines.append("VPNDoctor 诊断报告 · \(df.string(from: timestamp)) · \(mode.rawValue)模式")
        lines.append("判定：\(verdict.summary)")
        lines.append("类别：\(verdict.category)（退出码 \(verdict.code)）")
        lines.append("════════════════════════════════════════════════════════════")
        lines.append("")
        lines.append("【按层明细】")
        var lastLayer: LayerKind?
        for f in findings {
            if f.layer != lastLayer {
                lastLayer = f.layer
                lines.append("  \(f.layer.fullTitle)")
            }
            let icon = f.status == .ok ? "✓" : (f.status == .warn ? "!" : "✗")
            lines.append("    \(icon) \(f.item): \(f.detail)")
        }
        if !deepDives.isEmpty {
            lines.append("")
            lines.append("【失败域名深挖】")
            for d in deepDives {
                lines.append("  \(d.name) (\(d.host))")
                lines.append("    CONNECT \(String(format: "%.2f", d.tls.connectSeconds))s / TLS \(String(format: "%.2f", d.tls.tlsSeconds))s → \(d.tls.detail)")
                if !d.dnsSystem.isEmpty {
                    lines.append("    系统解析: \(d.dnsSystem.prefix(3).joined(separator: ", "))  \(d.dnsWhy)")
                }
                for srv in d.dnsServers where !srv.ips.isEmpty {
                    lines.append("    问 \(srv.server): \(srv.ips.prefix(3).joined(separator: ", "))  \(srv.owners.prefix(3).joined(separator: "、"))")
                }
                if let core = d.dnsCore, !core.isEmpty {
                    let mark = d.coreBad ? " ← 与实际站点不符" : ""
                    lines.append("    内核解析: \(core.prefix(3).joined(separator: ", "))\(mark)")
                }
            }
        }
        lines.append("")
        lines.append("【建议】")
        for (idx, adv) in verdict.advice.enumerated() {
            lines.append("  \(idx + 1). \(adv)")
        }
        lines.append("")
        lines.append("用时 \(String(format: "%.1f", elapsedSeconds))s · 只读检测，未改动任何设置")
        return lines.joined(separator: "\n")
    }
}
