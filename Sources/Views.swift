import SwiftUI

struct MainContentView: View {
    @ObservedObject var runner: DiagnosticRunner
    @State private var mode: ScanMode = .standard
    @State private var selectedReportID: UUID?
    @State private var showToast = false
    @State private var showAllFindings = false
    @Environment(\.colorScheme) private var scheme

    private var activeReport: DiagnosticReport? {
        if let id = selectedReportID, let found = runner.history.first(where: { $0.id == id }) {
            return found
        }
        return runner.report
    }

    var body: some View {
        ZStack(alignment: .bottom) {
            VisualEffectBackground(material: .hudWindow, blendingMode: .behindWindow)
                .ignoresSafeArea()

            VStack(spacing: 0) {
                headerBar
                    .padding(.horizontal, DesignToken.panelPaddingH)
                    .padding(.top, 14)
                    .padding(.bottom, 12)

                Divider()
                    .overlay(DesignToken.divider(scheme))

                ScrollView {
                    VStack(spacing: DesignToken.sectionSpacing) {
                        pipelineStrip

                        if let report = activeReport, !runner.isRunning {
                            verdictCard(report)
                            dashboardGrid(report)
                        } else if runner.isRunning {
                            runningLiveView
                        } else {
                            emptyWelcomeCard
                        }
                    }
                    .padding(DesignToken.panelPaddingH)
                }
            }

            if showToast {
                HStack(spacing: 6) {
                    Image(systemName: "checkmark.circle.fill")
                        .foregroundStyle(DesignToken.okInk)
                    Text("已复制到剪贴板")
                        .font(.system(size: 12, weight: .medium))
                }
                .padding(.horizontal, 14)
                .padding(.vertical, 8)
                .background(.ultraThickMaterial, in: Capsule())
                .overlay(Capsule().strokeBorder(DesignToken.cardStroke(scheme), lineWidth: 1))
                .shadow(color: .black.opacity(0.25), radius: 12, y: 4)
                .padding(.bottom, 18)
                .transition(.move(edge: .bottom).combined(with: .opacity))
            }
        }
        .frame(minWidth: 860, minHeight: 600)
        .onReceive(NotificationCenter.default.publisher(for: .vpnDoctorCopied)) { _ in
            withAnimation(.easeOut(duration: 0.18)) { showToast = true }
            DispatchQueue.main.asyncAfter(deadline: .now() + 1.8) {
                withAnimation(.easeIn(duration: 0.2)) { showToast = false }
            }
        }
        .onAppear {
            if runner.report == nil && !runner.isRunning {
                runner.start(mode: mode)
            }
        }
    }

    // MARK: - 顶部工具栏

    private var headerBar: some View {
        HStack(spacing: 14) {
            HStack(spacing: 10) {
                ZStack {
                    RoundedRectangle(cornerRadius: 9, style: .continuous)
                        .fill(DesignToken.pillFill(scheme))
                        .frame(width: 32, height: 32)
                    Image(systemName: "network.badge.shield.half.filled")
                        .font(.system(size: 15, weight: .semibold))
                        .foregroundStyle(.primary)
                }
                VStack(alignment: .leading, spacing: 1) {
                    Text("VPNDoctor")
                        .font(.system(size: 15, weight: .semibold))
                    Text("代理链路分层诊断 · 只读无侵入")
                        .font(.system(size: 11))
                        .foregroundStyle(.secondary)
                }
            }

            Spacer()

            // 模式分段胶囊
            HStack(spacing: 2) {
                ForEach(ScanMode.allCases) { m in
                    Button {
                        mode = m
                    } label: {
                        Text(m.rawValue)
                            .font(.system(size: 11.5, weight: mode == m ? .semibold : .regular))
                            .padding(.horizontal, 11)
                            .padding(.vertical, 5)
                            .background(
                                Capsule()
                                    .fill(mode == m ? DesignToken.shareFill(scheme) : .clear)
                            )
                    }
                    .buttonStyle(.plain)
                    .help(m.subtitle)
                }
            }
            .padding(3)
            .background(Capsule().fill(DesignToken.cardFill(scheme)))
            .overlay(Capsule().strokeBorder(DesignToken.cardStroke(scheme), lineWidth: 1))

            // 计时 / 状态
            HStack(spacing: 6) {
                if runner.isRunning {
                    ProgressView()
                        .controlSize(.small)
                        .scaleEffect(0.75)
                }
                Text(String(format: "%.1fs", runner.elapsedSeconds))
                    .font(.system(size: 12, weight: .medium))
                    .monospacedDigit()
                    .foregroundStyle(.secondary)
                    .frame(minWidth: 38, alignment: .trailing)
            }

            if let report = activeReport {
                Button {
                    copyToPasteboard(report.formattedTextReport())
                } label: {
                    Label("复制报告", systemImage: "doc.on.doc")
                        .font(.system(size: 12, weight: .medium))
                        .padding(.horizontal, 11)
                        .padding(.vertical, 6)
                        .background(Capsule().fill(DesignToken.pillFill(scheme)))
                        .overlay(Capsule().strokeBorder(DesignToken.cardStroke(scheme), lineWidth: 1))
                }
                .buttonStyle(.plain)
                .keyboardShortcut("c", modifiers: [.command, .shift])
            }

            Button {
                selectedReportID = nil
                if runner.isRunning {
                    runner.stop()
                } else {
                    runner.start(mode: mode)
                }
            } label: {
                HStack(spacing: 5) {
                    Image(systemName: runner.isRunning ? "stop.fill" : "play.fill")
                        .font(.system(size: 10.5))
                    Text(runner.isRunning ? "停止" : "开始诊断")
                        .font(.system(size: 12, weight: .semibold))
                }
                .foregroundStyle(scheme == .dark ? Color.black : Color.white)
                .padding(.horizontal, 14)
                .padding(.vertical, 6.5)
                .background(Capsule().fill(scheme == .dark ? Color.white : Color.black))
            }
            .buttonStyle(.plain)
            .keyboardShortcut("r", modifiers: .command)
        }
    }

    // MARK: - L0 ~ L5 链路可视化进度条

    private var pipelineStrip: some View {
        GlassCard(padding: 12) {
            HStack(spacing: 0) {
                ForEach(Array(LayerKind.allCases.enumerated()), id: \.element.id) { idx, layer in
                    if idx > 0 {
                        Rectangle()
                            .fill(DesignToken.divider(scheme))
                            .frame(height: 1)
                            .frame(maxWidth: .infinity)
                            .padding(.horizontal, 4)
                    }
                    pipelineNode(layer)
                }
            }
        }
    }

    private func pipelineNode(_ layer: LayerKind) -> some View {
        let state = runner.layerStates[layer] ?? .idle
        return HStack(spacing: 6) {
            Group {
                switch state {
                case .idle:
                    Circle()
                        .strokeBorder(DesignToken.cardStroke(scheme), lineWidth: 1.5)
                        .frame(width: 14, height: 14)
                case .running:
                    ProgressView()
                        .controlSize(.mini)
                        .frame(width: 14, height: 14)
                case .done(let status):
                    Image(systemName: status.symbol)
                        .font(.system(size: 13))
                        .foregroundStyle(status.color)
                case .skipped:
                    Image(systemName: "minus.circle.fill")
                        .font(.system(size: 13))
                        .foregroundStyle(.tertiary)
                }
            }
            Text(layer.shortTitle)
                .font(.system(size: 11.5, weight: state == .running ? .semibold : .medium))
                .foregroundStyle(state == .skipped ? .tertiary : .primary)
                .fixedSize()
        }
        .padding(.horizontal, 8)
        .padding(.vertical, 4)
        .background(
            Capsule().fill(state == .running ? DesignToken.pillFill(scheme) : .clear)
        )
    }

    // MARK: - 主判定卡片

    private func verdictCard(_ report: DiagnosticReport) -> some View {
        let v = report.verdict
        return GlassCard(padding: 16) {
            VStack(alignment: .leading, spacing: 12) {
                HStack(alignment: .center, spacing: 10) {
                    Text(v.category)
                        .font(.system(size: 11.5, weight: .semibold))
                        .foregroundStyle(v.accentColor)
                        .padding(.horizontal, 10)
                        .padding(.vertical, 4)
                        .background(Capsule().fill(v.accentColor.opacity(0.14)))

                    Text("退出码 \(v.code)")
                        .font(.system(size: 11, weight: .medium))
                        .monospacedDigit()
                        .foregroundStyle(.secondary)
                        .padding(.horizontal, 8)
                        .padding(.vertical, 3.5)
                        .background(Capsule().fill(DesignToken.pillFill(scheme)))

                    Spacer()

                    Text("\(report.mode.rawValue)模式 · 用时 \(String(format: "%.1f", report.elapsedSeconds))s")
                        .font(.system(size: 11))
                        .monospacedDigit()
                        .foregroundStyle(.secondary)
                }

                Text(v.summary)
                    .font(.system(size: 16, weight: .semibold))
                    .foregroundStyle(.primary)
                    .fixedSize(horizontal: false, vertical: true)
                    .copyable(v.summary, help: "点击复制判定结论")

                if !v.advice.isEmpty {
                    Divider().overlay(DesignToken.divider(scheme))
                    VStack(alignment: .leading, spacing: 5) {
                        ForEach(Array(v.advice.enumerated()), id: \.offset) { idx, item in
                            HStack(alignment: .top, spacing: 7) {
                                Text("\(idx + 1).")
                                    .font(.system(size: 12, weight: .semibold))
                                    .monospacedDigit()
                                    .foregroundStyle(.secondary)
                                Text(item)
                                    .font(.system(size: 12.5))
                                    .foregroundStyle(.primary.opacity(0.9))
                                    .fixedSize(horizontal: false, vertical: true)
                            }
                        }
                    }
                }
            }
        }
    }

    // MARK: - 主双栏仪表盘

    private func dashboardGrid(_ report: DiagnosticReport) -> some View {
        HStack(alignment: .top, spacing: DesignToken.sectionSpacing) {
            // 左栏：域名矩阵 + 失败深挖 + 按层明细
            VStack(spacing: DesignToken.sectionSpacing) {
                domainMatrixCard(report.domains)

                if !report.deepDives.isEmpty {
                    deepDiveCard(report.deepDives, tunOn: report.tunOn)
                }

                findingsCard(report.findings)
            }
            .frame(maxWidth: .infinity)

            // 右栏：环境与内核 + 节点健康排行 + 历史记录
            VStack(spacing: DesignToken.sectionSpacing) {
                environmentCard(report)
                if !report.nodeDelays.isEmpty {
                    nodeHealthCard(report.nodeDelays, groupName: report.selectorGroup)
                }
                if runner.history.count > 1 {
                    historyCard
                }
            }
            .frame(width: 300)
        }
    }

    // MARK: - L3 域名连通矩阵

    private func domainMatrixCard(_ domains: [DomainResult]) -> some View {
        GlassCard {
            VStack(alignment: .leading, spacing: 10) {
                HStack {
                    Text("L3 域名连通矩阵")
                        .font(.system(size: 13, weight: .semibold))
                    Spacer()
                    Text("按次延迟 · 成功率")
                        .font(.system(size: 11))
                        .foregroundStyle(.secondary)
                }

                if domains.isEmpty {
                    Text("暂无域名探测数据")
                        .font(.system(size: 12))
                        .foregroundStyle(.secondary)
                        .padding(.vertical, 8)
                } else {
                    let maxSec = max(domains.flatMap(\.runs).map(\.seconds).max() ?? 1.0, 0.5)
                    VStack(spacing: 4) {
                        ForEach(domains) { d in
                            HStack(spacing: 10) {
                                Image(systemName: d.status.symbol)
                                    .font(.system(size: 12))
                                    .foregroundStyle(d.status.color)
                                    .frame(width: 16)

                                Text(d.name)
                                    .font(.system(size: 12.5, weight: .medium))
                                    .frame(width: 72, alignment: .leading)

                                Text(d.kind.rawValue)
                                    .font(.system(size: 10, weight: .medium))
                                    .foregroundStyle(.secondary)
                                    .padding(.horizontal, 6)
                                    .padding(.vertical, 2)
                                    .background(Capsule().fill(DesignToken.pillFill(scheme)))
                                    .frame(width: 40)

                                // 每次采样的微型柱状图
                                HStack(spacing: 4) {
                                    ForEach(d.runs) { r in
                                        VStack(spacing: 2) {
                                            RoundedRectangle(cornerRadius: 2.5, style: .continuous)
                                                .fill(r.ok ? DesignToken.okInk.opacity(0.85) : DesignToken.failInk.opacity(0.85))
                                                .frame(
                                                    width: 14,
                                                    height: r.ok ? max(5, CGFloat(min(1.0, r.seconds / maxSec)) * 18) : 5
                                                )
                                        }
                                        .frame(height: 18, alignment: .bottom)
                                        .help("HTTP \(r.code) · \(String(format: "%.2f", r.seconds))s")
                                    }
                                }
                                .frame(minWidth: 70, alignment: .leading)

                                Spacer()

                                Text(d.rateText)
                                    .font(.system(size: 11.5, weight: .semibold))
                                    .monospacedDigit()
                                    .foregroundStyle(d.status.color)
                                    .frame(width: 32, alignment: .trailing)

                                Text(d.avgSeconds > 0 ? String(format: "%.2fs", d.avgSeconds) : "超时")
                                    .font(.system(size: 11.5))
                                    .monospacedDigit()
                                    .foregroundStyle(.secondary)
                                    .frame(width: 48, alignment: .trailing)
                            }
                            .padding(.horizontal, 8)
                            .padding(.vertical, 5)
                            .copyable("\(d.name) (\(d.url)): \(d.rateText), avg \(String(format: "%.2fs", d.avgSeconds))")
                        }
                    }
                }
            }
        }
    }

    // MARK: - L4 失败域名深挖

    private func deepDiveCard(_ items: [DeepDiveResult], tunOn: Bool) -> some View {
        GlassCard {
            VStack(alignment: .leading, spacing: 12) {
                HStack {
                    Text("L4 失败域名深挖")
                        .font(.system(size: 13, weight: .semibold))
                    Spacer()
                    if tunOn {
                        Text("TUN 已开启：直查 DNS 仅供参考")
                            .font(.system(size: 10.5))
                            .foregroundStyle(.secondary)
                    }
                }

                ForEach(Array(items.enumerated()), id: \.element.id) { idx, d in
                    if idx > 0 { Divider().overlay(DesignToken.divider(scheme)) }
                    VStack(alignment: .leading, spacing: 8) {
                        HStack {
                            Text(d.name)
                                .font(.system(size: 12.5, weight: .semibold))
                            Text(d.host)
                                .font(.system(size: 11))
                                .foregroundStyle(.secondary)
                            Spacer()
                            if let fam = d.family {
                                Text("预期归属: \(fam)")
                                    .font(.system(size: 10.5))
                                    .foregroundStyle(.secondary)
                            }
                        }

                        // 隧道 + TLS 阶段
                        HStack(spacing: 8) {
                            stagePill(title: "CONNECT",
                                      ok: d.tls.stage != "CONNECT" && d.tls.stage != "PROXY",
                                      detail: String(format: "%.2fs", d.tls.connectSeconds))
                            Image(systemName: "chevron.right")
                                .font(.system(size: 9))
                                .foregroundStyle(.tertiary)
                            stagePill(title: d.tls.version ?? "TLS 握手",
                                      ok: d.tls.ok,
                                      detail: d.tls.ok ? String(format: "%.2fs", d.tls.tlsSeconds) : "失败")
                            Text(d.tls.detail)
                                .font(.system(size: 11))
                                .foregroundStyle(d.tls.ok ? Color.secondary : DesignToken.failInk)
                                .lineLimit(1)
                                .truncationMode(.middle)
                        }

                        // DNS 对比表
                        VStack(spacing: 3) {
                            if !d.dnsSystem.isEmpty {
                                dnsRow(label: "系统解析", ips: d.dnsSystem, note: d.dnsWhy, bad: d.dnsSuspect)
                            }
                            if let core = d.dnsCore, !core.isEmpty {
                                dnsRow(label: "内核解析", ips: core, note: d.coreBad ? d.coreWhy : "正常", bad: d.coreBad)
                            }
                            ForEach(d.dnsServers) { srv in
                                if !srv.ips.isEmpty {
                                    dnsRow(label: "DNS \(srv.server)", ips: srv.ips,
                                           note: srv.owners.prefix(2).joined(separator: "、"), bad: false)
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    private func stagePill(title: String, ok: Bool, detail: String) -> some View {
        HStack(spacing: 5) {
            Circle()
                .fill(ok ? DesignToken.okInk : DesignToken.failInk)
                .frame(width: 6, height: 6)
            Text(title)
                .font(.system(size: 11, weight: .medium))
            Text(detail)
                .font(.system(size: 10.5))
                .monospacedDigit()
                .foregroundStyle(.secondary)
        }
        .padding(.horizontal, 8)
        .padding(.vertical, 4)
        .background(Capsule().fill(DesignToken.pillFill(scheme)))
    }

    private func dnsRow(label: String, ips: [String], note: String, bad: Bool) -> some View {
        let ipStr = ips.prefix(3).joined(separator: ", ")
        return HStack(spacing: 8) {
            Text(label)
                .font(.system(size: 11))
                .foregroundStyle(.secondary)
                .frame(width: 110, alignment: .leading)
            Text(ipStr)
                .font(.system(size: 11))
                .monospacedDigit()
                .foregroundStyle(bad ? DesignToken.failInk : .primary)
            Spacer()
            Text(note)
                .font(.system(size: 11))
                .foregroundStyle(bad ? DesignToken.failInk : .secondary)
        }
        .padding(.horizontal, 8)
        .padding(.vertical, 3)
        .copyable("\(label): \(ipStr) (\(note))")
    }

    // MARK: - 按层明细

    private func findingsCard(_ findings: [Finding]) -> some View {
        GlassCard {
            VStack(alignment: .leading, spacing: 8) {
                HStack {
                    Text("按层检测明细")
                        .font(.system(size: 13, weight: .semibold))
                    Spacer()
                    Button(showAllFindings ? "收起" : "展开全部 (\(findings.count))") {
                        withAnimation(.easeInOut(duration: 0.18)) {
                            showAllFindings.toggle()
                        }
                    }
                    .buttonStyle(.plain)
                    .font(.system(size: 11, weight: .medium))
                    .foregroundStyle(.secondary)
                }

                let visible = showAllFindings
                    ? findings
                    : findings.filter { $0.status != .ok || $0.layer == .l0Network || $0.layer == .l1Core || $0.layer == .l2Baseline }

                VStack(spacing: 3) {
                    ForEach(visible) { f in
                        HStack(spacing: 8) {
                            Image(systemName: f.status.symbol)
                                .font(.system(size: 11))
                                .foregroundStyle(f.status.color)
                                .frame(width: 14)
                            Text(f.layer.shortTitle)
                                .font(.system(size: 10.5, weight: .medium))
                                .foregroundStyle(.secondary)
                                .frame(width: 52, alignment: .leading)
                            Text(f.item)
                                .font(.system(size: 11.5, weight: .medium))
                                .frame(width: 96, alignment: .leading)
                            Text(f.detail)
                                .font(.system(size: 11.5))
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                                .truncationMode(.tail)
                            Spacer()
                        }
                        .padding(.horizontal, 8)
                        .padding(.vertical, 4)
                        .copyable("[\(f.layer.shortTitle)] \(f.item): \(f.detail)")
                    }
                }
            }
        }
    }

    // MARK: - 右栏：环境与内核

    private func environmentCard(_ r: DiagnosticReport) -> some View {
        GlassCard {
            VStack(alignment: .leading, spacing: 10) {
                Text("L0 / L1 环境与内核")
                    .font(.system(size: 13, weight: .semibold))

                VStack(spacing: 5) {
                    envRow("网卡 / 网关", "\(r.interfaceName ?? "—") → \(r.gateway ?? "—")")
                    if let ip = r.localIP {
                        envRow("本机 IP", ip)
                    }
                    if !r.systemDNS.isEmpty {
                        envRow("系统 DNS", r.systemDNS.prefix(2).joined(separator: ", "))
                    }
                    envRow("内核接口", r.coreAPI ?? "未发现")
                    if let ver = r.coreVersion {
                        envRow("内核版本", ver)
                    }
                    envRow("代理端口", "127.0.0.1:\(r.mixedPort) (\(r.proxyProtocol.uppercased()))")
                    envRow("TUN 模式", r.tunOn ? "已开启 (\(r.utunIPs.first ?? "utun"))" : "已关闭")
                    envRow("系统代理", r.systemProxySummary)
                    if let mode = r.runMode {
                        envRow("运行模式", mode)
                    }
                    if let node = r.currentNode {
                        envRow("当前节点", node)
                    }
                }
            }
        }
    }

    private func envRow(_ key: String, _ value: String) -> some View {
        HStack {
            Text(key)
                .font(.system(size: 11.5))
                .foregroundStyle(.secondary)
            Spacer()
            Text(value)
                .font(.system(size: 11.5, weight: .medium))
                .monospacedDigit()
                .lineLimit(1)
                .truncationMode(.middle)
        }
        .padding(.horizontal, 6)
        .padding(.vertical, 3)
        .copyable("\(key): \(value)")
    }

    // MARK: - 右栏：L5 节点延迟排行

    private func nodeHealthCard(_ nodes: [NodeDelay], groupName: String?) -> some View {
        let maxDelay = max(nodes.compactMap(\.delayMs).max() ?? 500, 100)
        return GlassCard {
            VStack(alignment: .leading, spacing: 10) {
                HStack {
                    Text("L5 节点延迟")
                        .font(.system(size: 13, weight: .semibold))
                    Spacer()
                    if let groupName {
                        Text(groupName)
                            .font(.system(size: 10.5))
                            .foregroundStyle(.secondary)
                    }
                }

                VStack(spacing: 7) {
                    ForEach(nodes) { n in
                        VStack(alignment: .leading, spacing: 3) {
                            HStack {
                                if n.isCurrent {
                                    Circle()
                                        .fill(DesignToken.okInk)
                                        .frame(width: 6, height: 6)
                                }
                                Text(n.name)
                                    .font(.system(size: 11.5, weight: n.isCurrent ? .semibold : .regular))
                                    .lineLimit(1)
                                    .truncationMode(.middle)
                                Spacer()
                                Text(n.delayMs.map { "\($0)ms" } ?? "超时")
                                    .font(.system(size: 11, weight: .medium))
                                    .monospacedDigit()
                                    .foregroundStyle(n.delayMs == nil ? DesignToken.failInk : .secondary)
                            }
                            GeometryReader { geo in
                                let ratio = n.delayMs.map { min(1.0, Double($0) / Double(maxDelay)) } ?? 1.0
                                ZStack(alignment: .leading) {
                                    Capsule()
                                        .fill(DesignToken.pillFill(scheme))
                                        .frame(height: 5)
                                    Capsule()
                                        .fill(n.delayMs == nil
                                              ? DesignToken.failInk.opacity(0.6)
                                              : DesignToken.barColor(scheme, ratio: ratio, highlight: n.isCurrent))
                                        .frame(width: max(6, geo.size.width * ratio), height: 5)
                                }
                            }
                            .frame(height: 5)
                        }
                        .padding(.horizontal, 6)
                        .padding(.vertical, 3)
                        .copyable("\(n.name): \(n.delayMs.map { "\($0)ms" } ?? "超时")")
                    }
                }
            }
        }
    }

    // MARK: - 右栏：会话历史

    private var historyCard: some View {
        let df = DateFormatter()
        df.dateFormat = "HH:mm:ss"
        return GlassCard {
            VStack(alignment: .leading, spacing: 8) {
                Text("本次会话历史")
                    .font(.system(size: 13, weight: .semibold))
                VStack(spacing: 3) {
                    ForEach(runner.history.prefix(6)) { item in
                        let isSelected = (activeReport?.id == item.id)
                        Button {
                            selectedReportID = item.id
                        } label: {
                            HStack(spacing: 8) {
                                Circle()
                                    .fill(item.verdict.accentColor)
                                    .frame(width: 7, height: 7)
                                Text(df.string(from: item.timestamp))
                                    .font(.system(size: 11))
                                    .monospacedDigit()
                                    .foregroundStyle(.secondary)
                                Text(item.verdict.category)
                                    .font(.system(size: 11.5, weight: isSelected ? .semibold : .regular))
                                Spacer()
                                Text("\(item.mode.rawValue)")
                                    .font(.system(size: 10))
                                    .foregroundStyle(.secondary)
                            }
                            .padding(.horizontal, 8)
                            .padding(.vertical, 5)
                            .background(
                                RoundedRectangle(cornerRadius: DesignToken.rowRadius, style: .continuous)
                                    .fill(isSelected ? DesignToken.shareFill(scheme) : .clear)
                            )
                        }
                        .buttonStyle(.plain)
                    }
                }
            }
        }
    }

    // MARK: - 运行中实时视图 / 初始态

    private var runningLiveView: some View {
        VStack(spacing: DesignToken.sectionSpacing) {
            GlassCard(padding: 16) {
                HStack(spacing: 10) {
                    ProgressView()
                        .controlSize(.small)
                    Text(runner.currentStageText)
                        .font(.system(size: 14, weight: .semibold))
                    Spacer()
                    Text("\(runner.liveFindings.count) 项已检")
                        .font(.system(size: 11.5))
                        .monospacedDigit()
                        .foregroundStyle(.secondary)
                }
            }

            if !runner.liveDomains.isEmpty {
                domainMatrixCard(runner.liveDomains)
            }

            if !runner.liveFindings.isEmpty {
                GlassCard {
                    VStack(alignment: .leading, spacing: 6) {
                        Text("实时检测流水")
                            .font(.system(size: 12.5, weight: .semibold))
                        VStack(spacing: 4) {
                            ForEach(runner.liveFindings.suffix(8)) { f in
                                HStack(spacing: 8) {
                                    Image(systemName: f.status.symbol)
                                        .font(.system(size: 11))
                                        .foregroundStyle(f.status.color)
                                    Text(f.layer.shortTitle)
                                        .font(.system(size: 11))
                                        .foregroundStyle(.secondary)
                                        .frame(width: 54, alignment: .leading)
                                    Text(f.item)
                                        .font(.system(size: 11.5, weight: .medium))
                                        .frame(width: 100, alignment: .leading)
                                    Text(f.detail)
                                        .font(.system(size: 11.5))
                                        .foregroundStyle(.secondary)
                                        .lineLimit(1)
                                    Spacer()
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    private var emptyWelcomeCard: some View {
        GlassCard(padding: 28) {
            VStack(spacing: 10) {
                Image(systemName: "waveform.path.ecg")
                    .font(.system(size: 28))
                    .foregroundStyle(.secondary)
                Text("点击右上角「开始诊断」")
                    .font(.system(size: 15, weight: .semibold))
                Text("将依次检测本机网络、代理内核、链路基线、8 组域名矩阵、DNS/TLS 隧道深挖与节点健康")
                    .font(.system(size: 12))
                    .foregroundStyle(.secondary)
            }
            .frame(maxWidth: .infinity)
        }
    }
}
