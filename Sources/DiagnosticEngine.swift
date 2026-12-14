import Foundation
import Combine

@MainActor
final class DiagnosticRunner: ObservableObject {
    @Published var isRunning = false
    @Published var currentStageText = "准备就绪"
    @Published var elapsedSeconds: Double = 0
    @Published var layerStates: [LayerKind: LayerProgress] = Dictionary(
        uniqueKeysWithValues: LayerKind.allCases.map { ($0, .idle) }
    )
    @Published var liveFindings: [Finding] = []
    @Published var liveDomains: [DomainResult] = []
    @Published var report: DiagnosticReport?
    @Published var history: [DiagnosticReport] = []

    private var activeTask: Task<Void, Never>?
    private var timerTask: Task<Void, Never>?

    func start(mode: ScanMode) {
        stop()
        isRunning = true
        elapsedSeconds = 0
        currentStageText = "正在初始化诊断…"
        liveFindings = []
        liveDomains = []
        for layer in LayerKind.allCases {
            layerStates[layer] = .idle
        }

        let startTime = Date()
        timerTask = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: 100_000_000)
                guard let self, self.isRunning else { break }
                self.elapsedSeconds = Date().timeIntervalSince(startTime)
            }
        }

        let emitUpdate: @Sendable (EngineUpdate) -> Void = { [weak self] update in
            Task { @MainActor [weak self] in
                guard let self else { return }
                switch update {
                case .stage(let text):
                    self.currentStageText = text
                case .layerState(let layer, let state):
                    self.layerStates[layer] = state
                case .finding(let finding):
                    self.liveFindings.append(finding)
                case .domain(let domain):
                    if let idx = self.liveDomains.firstIndex(where: { $0.name == domain.name }) {
                        self.liveDomains[idx] = domain
                    } else {
                        self.liveDomains.append(domain)
                    }
                }
            }
        }

        activeTask = Task.detached(priority: .userInitiated) { [weak self] in
            let engine = DiagnosticEngine()
            let result = await engine.run(mode: mode, emit: emitUpdate)

            await MainActor.run { [weak self] in
                guard let self else { return }
                self.timerTask?.cancel()
                self.isRunning = false
                if let result {
                    self.report = result
                    self.elapsedSeconds = result.elapsedSeconds
                    self.history.insert(result, at: 0)
                    if self.history.count > 12 {
                        self.history = Array(self.history.prefix(12))
                    }
                    self.currentStageText = "诊断完成"
                } else {
                    self.currentStageText = "已取消"
                }
            }
        }
    }

    func stop() {
        activeTask?.cancel()
        activeTask = nil
        timerTask?.cancel()
        timerTask = nil
        isRunning = false
    }
}

// MARK: - 诊断引擎（纯 Swift 原生实现）

private enum EngineUpdate {
    case stage(String)
    case layerState(LayerKind, LayerProgress)
    case finding(Finding)
    case domain(DomainResult)
}

private final class DiagnosticEngine: @unchecked Sendable {
    private let targets: [TargetSpec] = [
        TargetSpec(url: "https://www.gstatic.com/generate_204", name: "gstatic", family: "GOOGLE", kind: .baseline),
        TargetSpec(url: "https://www.baidu.com/", name: "baidu", family: nil, kind: .cn),
        TargetSpec(url: "https://www.google.com/", name: "google", family: "GOOGLE", kind: .intl),
        TargetSpec(url: "https://chat.openai.com/", name: "openai", family: "CLOUDFLARE", kind: .intl),
        TargetSpec(url: "https://www.youtube.com/", name: "youtube", family: "GOOGLE", kind: .intl),
        TargetSpec(url: "https://accounts.google.com/", name: "accounts", family: "GOOGLE", kind: .intl),
        TargetSpec(url: "https://cloudcode-pa.googleapis.com/", name: "gcp-pa", family: "GOOGLE", kind: .intl),
        TargetSpec(url: "https://github.com/", name: "github", family: nil, kind: .intl),
    ]

    private let asnPrefixes: [(String, [String])] = [
        ("GOOGLE", ["142.249.", "142.250.", "142.251.", "142.252.", "172.217.", "172.253.",
                    "74.125.", "108.177.", "216.58.", "173.194.", "209.85.", "64.233."]),
        ("CLOUDFLARE", ["104.16.", "104.17.", "104.18.", "104.19.", "104.20.", "104.21.",
                        "172.64.", "172.65.", "172.66.", "162.158.", "188.114.", "131.0.72."]),
        ("Facebook", ["157.240.", "31.13.", "179.60.", "185.89.", "163.70."]),
        ("Twitter", ["104.244.42.", "104.244.43."]),
    ]

    private let dnsServers = ["223.5.5.5", "119.29.29.29", "180.76.76.76"]
    private let okCodes: Set<Int> = [200, 204, 301, 302, 303, 304, 307, 308, 400, 401, 403, 404, 405, 418, 429]

    func run(mode: ScanMode, emit: @escaping @Sendable (EngineUpdate) -> Void) async -> DiagnosticReport? {
        let tStart = Date()
        var findings: [Finding] = []

        func add(_ layer: LayerKind, _ item: String, _ status: FindingStatus, _ detail: String) {
            let f = Finding(layer: layer, item: item, status: status, detail: detail)
            findings.append(f)
            emit(.finding(f))
        }

        // ── L0 本机网络 ──
        emit(.layerState(.l0Network, .running))
        emit(.stage("L0 · 检查默认路由、网关与系统 DNS…"))

        let sysDNS = currentSystemDNS()
        let (gw, ifc) = defaultRoute()
        if gw == nil || ifc == nil {
            add(.l0Network, "默认路由", .fail, "没有默认路由：断网，或正在切换网络")
            emit(.layerState(.l0Network, .done(.fail)))
            for l in [LayerKind.l1Core, .l2Baseline, .l3Domains, .l4DeepDive, .l5Nodes] {
                emit(.layerState(l, .skipped))
            }
            let v = Verdict(
                code: 1,
                category: "本机网络",
                summary: "本机没有默认路由 —— 网络断了或网卡正在切换",
                advice: ["等网络恢复后重测", "这不是代理问题"]
            )
            return DiagnosticReport(
                timestamp: Date(), mode: mode,
                elapsedSeconds: Date().timeIntervalSince(tStart),
                verdict: v, findings: findings, domains: [], deepDives: [], nodeDelays: [],
                gateway: nil, interfaceName: nil, localIP: nil, systemDNS: sysDNS,
                coreAPI: nil, coreVersion: nil, mixedPort: 7897, proxyProtocol: "http",
                tunOn: false, utunIPs: [], runMode: nil, currentNode: nil,
                selectorGroup: nil, systemProxySummary: "未检测"
            )
        }

        let gwVal = gw!
        let ifcVal = ifc!
        let localIP = ifaceIP(ifcVal)
        add(.l0Network, "默认路由", .ok, "\(ifcVal) → \(gwVal)" + (localIP != nil ? "（本机 \(localIP!)）" : ""))
        let gwOk = pingOK(gwVal)
        add(.l0Network, "网关可达", gwOk ? .ok : .fail, gwVal)
        if !sysDNS.isEmpty {
            add(.l0Network, "系统 DNS", .ok, sysDNS.prefix(3).joined(separator: ", "))
        }
        emit(.layerState(.l0Network, .done(gwOk ? .ok : .fail)))
        if Task.isCancelled { return nil }

        // ── L1 代理内核与系统代理 ──
        emit(.layerState(.l1Core, .running))
        emit(.stage("L1 · 探测代理内核、系统代理与端口…"))

        let (api, ver) = await findCoreAPI()
        let cfg = api != nil ? await apiJSON(api!, "/configs") : nil

        let svc = activeService(ifcVal)
        let ps = proxyState(svc)
        var sysProxySummary = "未配置"
        var sysProxyPort: Int?
        var sysProxyIsSocks = false

        if let svc, let ps {
            let web = ps["web"]
            let https = ps["https"]
            let socks = ps["socks"]
            let enabled = (web?.enabled == true) || (https?.enabled == true) || (socks?.enabled == true)
            let p = (web?.enabled == true ? web : nil) ?? (https?.enabled == true ? https : nil) ?? socks
            if enabled, let p {
                sysProxySummary = "\(svc) → \(p.server):\(p.port)"
                if p.port > 0 {
                    sysProxyPort = p.port
                    sysProxyIsSocks = (web?.enabled != true && https?.enabled != true && socks?.enabled == true)
                }
            } else {
                sysProxySummary = "\(svc) 未开启"
            }
        }

        let corePort = (cfg?["mixed-port"] as? Int).flatMap { $0 > 0 ? $0 : nil }
            ?? (cfg?["port"] as? Int).flatMap { $0 > 0 ? $0 : nil }
        let socksOnlyPort = (corePort == nil) ? (cfg?["socks-port"] as? Int).flatMap { $0 > 0 ? $0 : nil } : nil

        let mixedPort = corePort ?? socksOnlyPort ?? sysProxyPort ?? 7897
        let proxyProtocol = (corePort != nil) ? "http" : ((socksOnlyPort != nil || sysProxyIsSocks) ? "socks5h" : "http")

        if let api, let ver {
            add(.l1Core, "控制接口", .ok, "\(api)  内核 \(ver)")
        } else {
            add(.l1Core, "控制接口", .warn, "未发现 Clash/Mihomo 控制接口（若使用 Surge/Shadowrocket/V2ray 等属正常）")
        }

        let listening = portOpen("127.0.0.1", mixedPort)
        let portTag = corePort != nil ? "内核" : (sysProxyPort != nil ? "系统代理" : "默认回退")
        add(.l1Core, "代理端口", listening ? .ok : .fail, "127.0.0.1:\(mixedPort)（\(proxyProtocol.uppercased()) · \(portTag)）")

        let tunDict = cfg?["tun"] as? [String: Any]
        let uips = utunIPs()
        let tunOn = (tunDict?["enable"] as? Bool) ?? (!uips.isEmpty && api == nil)
        add(.l1Core, "TUN 模式", tunOn ? .ok : .warn,
            tunOn ? "已开启，utun \(uips.isEmpty ? "未发现" : uips.joined(separator: ", "))"
                  : "已关闭：只有认系统代理的程序走代理，命令行/原生 App 会裸连")

        if let svc, ps != nil {
            let isOn = sysProxyPort != nil
            add(.l1Core, "系统代理", isOn ? .ok : .warn,
                isOn ? sysProxySummary : "\(svc) 上未开启系统代理")
        } else {
            add(.l1Core, "系统代理", .warn, "取不到当前网络服务的代理设置")
        }

        let runMode = cfg?["mode"] as? String
        if let runMode {
            add(.l1Core, "运行模式", .ok, runMode)
        } else if api == nil {
            add(.l1Core, "运行模式", .warn, "未知（无控制接口）")
        }

        var currentNode: String?
        var currentLeafNode: String?
        var selectorGroup: String?
        var groupAllNodes: [String] = []
        if let api {
            let proxiesRoot = await apiJSON(api, "/proxies")
            let proxiesMap = proxiesRoot?["proxies"] as? [String: [String: Any]] ?? [:]
            if let preferred = pickSelectorGroup(proxiesMap, runMode: runMode) {
                selectorGroup = preferred.name
                currentNode = preferred.displayNow
                currentLeafNode = preferred.leaf
                groupAllNodes = preferred.all
            }
            add(.l1Core, "当前节点", currentNode != nil ? .ok : .warn, currentNode ?? "未取到")
        }

        let l1Status: FindingStatus = !listening ? .fail : (api == nil && sysProxyPort == nil ? .warn : .ok)
        emit(.layerState(.l1Core, .done(l1Status)))
        if Task.isCancelled { return nil }

        // ── L2 链路基线 ──
        emit(.layerState(.l2Baseline, .running))
        emit(.stage("L2 · 测试直连与代理基线…"))

        let (dCode, dt) = curlDirect("https://www.baidu.com/", timeout: 6)
        let directOK = okCodes.contains(dCode)
        add(.l2Baseline, "直连国内站", directOK ? .ok : .fail, String(format: "baidu %d %.2fs", dCode, dt))

        var baseTries: [Int] = []
        var baseCode = 0
        var baseT = 0.0
        let baseAttempts = mode == .quick ? 2 : 3
        for _ in 0..<baseAttempts {
            let (c, t) = curlProbe("https://www.gstatic.com/generate_204", port: mixedPort, proto: proxyProtocol, timeout: 6)
            baseTries.append(c)
            if okCodes.contains(c) {
                baseCode = c
                baseT = t
                break
            }
        }
        let baseOK = okCodes.contains(baseCode)
        let triesSuffix = baseTries.count > 1 ? "（采样 \(baseTries.map(String.init).joined(separator: ", "))）" : ""
        add(.l2Baseline, "代理出网", baseOK ? .ok : .fail,
            String(format: "gstatic %d %.2fs%@", baseCode, baseT, triesSuffix))
        emit(.layerState(.l2Baseline, .done((directOK && baseOK) ? .ok : .fail)))
        if Task.isCancelled { return nil }

        // ── L3 域名矩阵（限制最大 6 并发，避免突发压垮弱节点） ──
        emit(.layerState(.l3Domains, .running))
        emit(.stage("L3 · 探测 8 个目标域名（每域 \(mode.repeats) 次，限流并发）…"))

        let repeats = mode.repeats
        let okCodesLocal = okCodes
        var groupedRuns: [String: [ProbeRun]] = [:]

        // 交错排布任务，避免同一域名在同一毫秒连发 N 次
        var allJobs: [(TargetSpec, Int)] = []
        for roundIdx in 0..<repeats {
            for spec in targets {
                allJobs.append((spec, roundIdx))
            }
        }

        let maxConcurrent = 6
        var nextIdx = 0

        await withTaskGroup(of: (TargetSpec, ProbeRun).self) { group in
            let initial = min(maxConcurrent, allJobs.count)
            for _ in 0..<initial {
                let (spec, _) = allJobs[nextIdx]
                nextIdx += 1
                group.addTask {
                    let (code, sec) = self.curlProbe(spec.url, port: mixedPort, proto: proxyProtocol, timeout: 6)
                    let run = ProbeRun(code: code, seconds: (sec * 100).rounded() / 100, ok: okCodesLocal.contains(code))
                    return (spec, run)
                }
            }

            for await (spec, run) in group {
                groupedRuns[spec.name, default: []].append(run)
                let currentRuns = groupedRuns[spec.name] ?? []
                let partial = DomainResult(name: spec.name, url: spec.url, family: spec.family, kind: spec.kind, runs: currentRuns)
                emit(.domain(partial))

                if nextIdx < allJobs.count && !Task.isCancelled {
                    let (nextSpec, _) = allJobs[nextIdx]
                    nextIdx += 1
                    group.addTask {
                        let (code, sec) = self.curlProbe(nextSpec.url, port: mixedPort, proto: proxyProtocol, timeout: 6)
                        let nextRun = ProbeRun(code: code, seconds: (sec * 100).rounded() / 100, ok: okCodesLocal.contains(code))
                        return (nextSpec, nextRun)
                    }
                }
            }
        }

        var domainResults: [DomainResult] = []
        for spec in targets {
            let runs = groupedRuns[spec.name] ?? []
            let dr = DomainResult(name: spec.name, url: spec.url, family: spec.family, kind: spec.kind, runs: runs)
            domainResults.append(dr)
            emit(.domain(dr))
            let detailRuns = runs.map { "\($0.code)(\(String(format: "%.2f", $0.seconds))s)" }.joined(separator: " ")
            add(.l3Domains, "\(spec.name) [\(spec.kind.rawValue)]", dr.status, "\(dr.rateText)  \(detailRuns)")
        }

        let intl = domainResults.filter { $0.kind == .intl }
        let badIntl = intl.filter(\.okNone)
        let mixIntl = intl.filter(\.mixed)
        let okIntl = intl.filter(\.okAll)

        let l3Status: FindingStatus = (!badIntl.isEmpty ? .fail : (!mixIntl.isEmpty ? .warn : .ok))
        emit(.layerState(.l3Domains, .done(l3Status)))
        if Task.isCancelled { return nil }

        // ── L4 失败域名深挖 ──
        var deepDives: [DeepDiveResult] = []
        let suspectDomains = Array((badIntl + mixIntl).prefix(3))
        if suspectDomains.isEmpty {
            emit(.layerState(.l4DeepDive, .skipped))
        } else {
            emit(.layerState(.l4DeepDive, .running))
            emit(.stage("L4 · 对异常域名做 CONNECT / TLS / DNS 深挖…"))

            for dr in suspectDomains {
                guard let host = URL(string: dr.url)?.host else { continue }
                let tp = tlsProbe(port: mixedPort, proto: proxyProtocol, host: host, timeout: 6)
                let ds = systemResolve(host)
                let (sus, why) = dnsVerdict(ds, expect: dr.family)

                var perSrv: [DNSServerSample] = []
                for srv in dnsServers {
                    let ips = dnsQuery(server: srv, name: host) ?? []
                    let owners = ips.map { ipOwner($0) }
                    perSrv.append(DNSServerSample(server: srv, ips: ips, owners: owners))
                }

                var coreDNS: [String]?
                if let api {
                    let encoded = host.addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed) ?? host
                    if let q = await apiJSON(api, "/dns/query?name=\(encoded)&type=A", timeout: 5),
                       let answers = q["Answer"] as? [[String: Any]] {
                        let ips = answers.compactMap { $0["data"] as? String }
                        if !ips.isEmpty { coreDNS = ips }
                    }
                }
                var coreBad = false
                var coreWhy = ""
                if let coreDNS, let fam = dr.family {
                    (coreBad, coreWhy) = dnsVerdict(coreDNS, expect: fam)
                }

                let dd = DeepDiveResult(
                    name: dr.name, host: host, family: dr.family,
                    tls: tp, dnsSystem: ds, dnsSuspect: sus, dnsWhy: why,
                    dnsServers: perSrv, dnsCore: coreDNS, coreBad: coreBad, coreWhy: coreWhy
                )
                deepDives.append(dd)

                add(.l4DeepDive, "\(dr.name) 隧道", tp.stage != "CONNECT" && tp.stage != "PROXY" ? .ok : .fail,
                    tp.stage != "CONNECT" && tp.stage != "PROXY" ? "CONNECT 成功" : tp.detail)
                if tp.stage != "CONNECT" && tp.stage != "PROXY" {
                    add(.l4DeepDive, "\(dr.name) 握手", tp.ok ? .ok : .fail,
                        String(format: "%@（connect %.2fs / tls %.2fs）", tp.detail, tp.connectSeconds, tp.tlsSeconds))
                }
                add(.l4DeepDive, "\(dr.name) 解析", sus ? .fail : .ok,
                    "\(ds.joined(separator: ", "))  \(why)")
            }

            let l4Fail = deepDives.contains { !$0.tls.ok || $0.dnsSuspect || $0.coreBad }
            emit(.layerState(.l4DeepDive, .done(l4Fail ? .fail : .ok)))
        }
        if Task.isCancelled { return nil }

        // ── L5 节点健康 ──
        var nodeOK: Bool?
        var nodeDelays: [NodeDelay] = []
        if let api, let node = currentLeafNode {
            emit(.layerState(.l5Nodes, .running))
            emit(.stage("L5 · 检测当前节点延迟\(mode.sampleNodes ? "并抽样同组节点" : "")…"))

            let encodedNode = node.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? node
            let testURL = "https://www.gstatic.com/generate_204"
                .addingPercentEncoding(withAllowedCharacters: .urlQueryAllowed) ?? ""
            let r = await apiJSON(api, "/proxies/\(encodedNode)/delay?timeout=5000&url=\(testURL)", timeout: 8)
            if let delay = r?["delay"] as? Int {
                nodeOK = true
                nodeDelays.append(NodeDelay(name: node, delayMs: delay, isCurrent: true))
                add(.l5Nodes, "当前节点延迟", .ok, "\(node)  \(delay)ms")
            } else {
                nodeOK = false
                nodeDelays.append(NodeDelay(name: node, delayMs: nil, isCurrent: true))
                add(.l5Nodes, "当前节点延迟", .fail, "\(node)  无响应")
            }

            if mode.sampleNodes {
                let skipSet: Set<String> = [node, "DIRECT", "REJECT", "COMPATIBLE", "GLOBAL"]
                let others = Array(groupAllNodes.filter { !skipSet.contains($0) }.prefix(8))
                var alive = 0
                var summaryRows: [String] = []
                for other in others {
                    let enc = other.addingPercentEncoding(withAllowedCharacters: .urlPathAllowed) ?? other
                    let rr = await apiJSON(api, "/proxies/\(enc)/delay?timeout=4000&url=\(testURL)", timeout: 6)
                    let d = rr?["delay"] as? Int
                    nodeDelays.append(NodeDelay(name: other, delayMs: d, isCurrent: false))
                    if let d {
                        alive += 1
                        summaryRows.append("\(other) \(d)ms")
                    }
                }
                add(.l5Nodes, "同组抽样", alive > 0 ? .ok : .warn,
                    "\(alive)/\(others.count) 可用" + (summaryRows.isEmpty ? "" : "：" + summaryRows.prefix(3).joined(separator: "; ")))
            }
            emit(.layerState(.l5Nodes, .done(nodeOK == true ? .ok : .fail)))
        } else {
            emit(.layerState(.l5Nodes, .skipped))
        }

        // ── 判决 ──
        let verdict = judge(
            findings: findings,
            coreAPI: api,
            tunOn: tunOn,
            directOK: directOK,
            baseOK: baseOK,
            nodeOK: nodeOK,
            badIntl: badIntl,
            mixIntl: mixIntl,
            okIntl: okIntl,
            deepDives: deepDives
        )

        return DiagnosticReport(
            timestamp: Date(),
            mode: mode,
            elapsedSeconds: (Date().timeIntervalSince(tStart) * 10).rounded() / 10,
            verdict: verdict,
            findings: findings,
            domains: domainResults,
            deepDives: deepDives,
            nodeDelays: nodeDelays.sorted {
                if $0.isCurrent != $1.isCurrent { return $0.isCurrent }
                return ($0.delayMs ?? 99999) < ($1.delayMs ?? 99999)
            },
            gateway: gwVal,
            interfaceName: ifcVal,
            localIP: localIP,
            systemDNS: sysDNS,
            coreAPI: api,
            coreVersion: ver,
            mixedPort: mixedPort,
            proxyProtocol: proxyProtocol,
            tunOn: tunOn,
            utunIPs: uips,
            runMode: runMode,
            currentNode: currentNode,
            selectorGroup: selectorGroup,
            systemProxySummary: sysProxySummary
        )
    }

    // MARK: - 判决引擎

    private func judge(
        findings: [Finding],
        coreAPI: String?,
        tunOn: Bool,
        directOK: Bool,
        baseOK: Bool,
        nodeOK: Bool?,
        badIntl: [DomainResult],
        mixIntl: [DomainResult],
        okIntl: [DomainResult],
        deepDives: [DeepDiveResult]
    ) -> Verdict {
        func failed(_ item: String) -> Bool {
            findings.contains { $0.item == item && $0.status == .fail }
        }

        if failed("网关可达") {
            return Verdict(code: 1, category: "本机网络",
                           summary: "连不上网关 —— 本地网络故障（Wi-Fi / 路由器 / 热点）",
                           advice: ["重连 Wi-Fi 或热点后再测", "换个网络对比一次"])
        }

        if failed("代理端口") {
            return Verdict(code: 2, category: "内核未运行",
                           summary: "代理端口不通 —— 代理客户端未运行或未开启监听",
                           advice: ["打开或重启代理客户端，确认处于「已连接」", "检查系统代理或内核端口是否一致后重测"])
        }

        if !directOK {
            return Verdict(code: 1, category: "本机网络",
                           summary: "直连国内站也不通 —— 本机网络或运营商问题",
                           advice: ["关掉代理用浏览器打开百度确认", "重启路由器或换网络"])
        }

        if !baseOK {
            if nodeOK == false {
                return Verdict(code: 4, category: "节点 / 机场",
                               summary: "当前节点完全不可用 —— 节点或机场侧问题",
                               advice: ["换一个节点", "多个节点都不行就是机场故障，只能等"])
            }
            if nodeOK == nil && coreAPI == nil {
                return Verdict(code: 2, category: "内核未运行",
                               summary: "代理出网失败，且未检测到控制接口 —— 先确认客户端是否正常运行或节点是否过期",
                               advice: ["重启代理客户端再测", "仍失败就换节点"])
            }
            return Verdict(code: 4, category: "节点 / 机场",
                           summary: "代理出网失败，但节点延迟正常 —— 分流规则或配置下发异常",
                           advice: ["重连一次让内核重新下发配置", "仍不行就换节点对比"])
        }

        let allIntl = badIntl.count + mixIntl.count + okIntl.count

        if badIntl.isEmpty && mixIntl.isEmpty {
            if !tunOn {
                return Verdict(code: 0, category: "正常",
                               summary: "全部正常。注意 TUN 关着：只有认系统代理的程序走代理",
                               advice: ["一般不用处理", "要让终端/原生 App 都走代理，就把 TUN 打开"])
            }
            return Verdict(code: 0, category: "正常", summary: "全部正常", advice: ["不用处理"])
        }

        let connectFail = deepDives.filter { $0.tls.stage == "CONNECT" || $0.tls.stage == "PROXY" }
        let tlsFail = deepDives.filter { $0.tls.stage == "TLS" && !$0.tls.ok }

        if !mixIntl.isEmpty {
            let names = mixIntl.map(\.name).joined(separator: "、")
            let rates = mixIntl.map { "\($0.name) \($0.rateText)" }.joined(separator: "、")
            return Verdict(code: 6, category: "间歇抖动",
                           summary: "间歇性故障：\(names) 同一轮测试里时通时不通（成功率 \(rates)）",
                           advice: ["切换「深度」模式再跑一次确认",
                                    "换另一个地区节点绕过",
                                    "这种抖动基本在机场侧，客户端改不动"])
        }

        if badIntl.count >= max(2, (allIntl + 1) / 2) && okIntl.isEmpty {
            return Verdict(code: 4, category: "节点 / 机场",
                           summary: "出口大面积不可用：\(badIntl.count)/\(allIntl) 个国际站点全挂，但隧道基线正常 —— 节点出口问题",
                           advice: ["立刻换节点", "多个节点同样表现 → 机场整体故障，找客服"])
        }

        let coreBadList = deepDives.filter(\.coreBad)
        if !coreBadList.isEmpty && !tlsFail.isEmpty {
            let detail = coreBadList.map { "\($0.name) → \(($0.dnsCore ?? []).prefix(3).joined(separator: ", "))" }.joined(separator: "；")
            var adv: [String]
            if tunOn {
                adv = [
                    "TUN 开着时 DNS 被内核劫持，而内核自身缺少有效 DNS 配置，解析退回到被污染的系统 DNS",
                    "解法一：在代理客户端设置里把 DNS / DoH 改成远程解析（最稳）",
                    "解法二：关掉 TUN，把系统 DNS 换成 180.76.76.76，重测看「内核解析」是否恢复真 IP",
                    "换节点无效：内核解析错了，换哪条线都一样"
                ]
            } else {
                adv = [
                    "把系统 DNS 换成 180.76.76.76（可返回真实 IP），然后重测",
                    "或在代理客户端设置里把 DNS 改成 DoH / 远程解析",
                    "换节点无效：问题在本地解析，不在线路"
                ]
            }
            let coreBadNames = Set(coreBadList.map(\.name))
            let otherTLS = tlsFail.filter { !coreBadNames.contains($0.name) }
            let tail = otherTLS.isEmpty ? "" : "；另有 \(otherTLS.map(\.name).joined(separator: "、")) 解析正确但握手仍失败 —— 这部分属链路侧，换节点才有用"
            return Verdict(code: 8, category: "本地解析污染",
                           summary: "本地解析出错 —— 内核把域名解析成别家公司的 IP，节点拿着假 IP 握手必然失败。\(detail)\(tail)",
                           advice: adv)
        }

        if !tlsFail.isEmpty && !okIntl.isEmpty {
            let failNames = tlsFail.map(\.name).joined(separator: "、")
            let okNames = okIntl.map(\.name).joined(separator: "、")
            return Verdict(code: 5, category: "域名被拦截",
                           summary: "指定域名被链路拦截：\(failNames) —— CONNECT 隧道能建，TLS 握不上；同时 \(okNames) 正常",
                           advice: ["换节点（不同入口/落地）绕过",
                                    "这是链路上按域名放行，客户端没有可改的开关",
                                    "点击右上角「复制报告」，直接发给机场客服定位"])
        }

        if !connectFail.isEmpty {
            let names = connectFail.map(\.name).joined(separator: "、")
            return Verdict(code: 5, category: "域名被拦截",
                           summary: "分流把这些域名拒了：\(names) —— CONNECT 阶段就被拒绝",
                           advice: ["检查内核规则里是否有 REJECT", "换节点对比"])
        }

        return Verdict(code: 7, category: "无法判定",
                       summary: "部分域名异常：\(badIntl.map(\.name).joined(separator: "、"))，但证据不足以定到唯一原因",
                       advice: ["切换到「深度」模式再跑一次", "换节点对比"])
    }

    // MARK: - 底层系统与网络工具

    private func sh(_ cmd: String) -> String {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: "/bin/zsh")
        p.arguments = ["-c", cmd]
        let out = Pipe()
        p.standardOutput = out
        p.standardError = Pipe()
        do { try p.run() } catch { return "" }
        let data = out.fileHandleForReading.readDataToEndOfFile()
        p.waitUntilExit()
        return String(data: data, encoding: .utf8)?.trimmingCharacters(in: .whitespacesAndNewlines) ?? ""
    }

    private func curlProbe(_ url: String, port: Int, proto: String, timeout: Int = 6) -> (Int, Double) {
        let out = sh("/usr/bin/curl -s -m \(timeout) -o /dev/null -w \"%{http_code} %{time_total}\" -x \(proto)://127.0.0.1:\(port) \"\(url)\"")
        return parseCurlPair(out)
    }

    private func curlDirect(_ url: String, timeout: Int = 6) -> (Int, Double) {
        let out = sh("/usr/bin/curl -s -m \(timeout) -o /dev/null -w \"%{http_code} %{time_total}\" \"\(url)\"")
        return parseCurlPair(out)
    }

    private func parseCurlPair(_ out: String) -> (Int, Double) {
        let parts = out.split(separator: " ")
        if parts.count == 2, let code = Int(parts[0]), let sec = Double(parts[1]) {
            return (code, sec)
        }
        return (0, 0.0)
    }

    private func portOpen(_ host: String, _ port: Int, timeout: TimeInterval = 1.5) -> Bool {
        let fd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
        guard fd >= 0 else { return false }
        defer { Darwin.close(fd) }

        var tv = timeval(tv_sec: Int(timeout), tv_usec: Int32((timeout - Double(Int(timeout))) * 1_000_000))
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = in_port_t(UInt16(port).bigEndian)
        addr.sin_addr.s_addr = inet_addr(host)

        let res = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        return res == 0
    }

    private func apiJSON(_ api: String, _ path: String, timeout: TimeInterval = 4, retries: Int = 2) async -> [String: Any]? {
        guard let url = URL(string: "http://\(api)\(path)") else { return nil }
        for i in 0..<retries {
            var req = URLRequest(url: url, timeoutInterval: timeout)
            req.cachePolicy = .reloadIgnoringLocalCacheData
            if let (data, _) = try? await URLSession.shared.data(for: req),
               let obj = try? JSONSerialization.jsonObject(with: data) as? [String: Any] {
                return obj
            }
            if i + 1 < retries {
                try? await Task.sleep(nanoseconds: 450_000_000)
            }
        }
        return nil
    }

    private func findCoreAPI() async -> (String?, String?) {
        var cands: [String] = []
        if let txt = try? String(contentsOfFile: "/Library/LaunchDaemons/com.vortex.helper.plist", encoding: .utf8) {
            if let m = firstMatch(#"-ext-ctl</string>\s*<string>([^<]+)</string>"#, in: txt) {
                cands.append(m.trimmingCharacters(in: .whitespacesAndNewlines))
            }
        }
        let home = NSHomeDirectory()
        for yaml in ["\(home)/.config/clash/config.yaml", "\(home)/.config/mihomo/config.yaml"] {
            if let txt = try? String(contentsOfFile: yaml, encoding: .utf8),
               let m = firstMatch(#"(?m)^external-controller:\s*['"]?([^\s'"]+)"#, in: txt) {
                cands.append(m.trimmingCharacters(in: .whitespacesAndNewlines))
            }
        }
        cands += ["127.0.0.1:39798", "127.0.0.1:9090", "127.0.0.1:9097", "127.0.0.1:6170", "127.0.0.1:20123"]
        var seen = Set<String>()
        for raw in cands {
            var c = raw.contains(":") ? raw : "127.0.0.1:\(raw)"
            if c.hasPrefix(":") { c = "127.0.0.1" + c }
            if seen.contains(c) { continue }
            seen.insert(c)
            if let v = await apiJSON(c, "/version", timeout: 2.0, retries: 2),
               let ver = v["version"] as? String {
                return (c, ver)
            }
        }
        return (nil, nil)
    }

    private func pickSelectorGroup(_ proxies: [String: [String: Any]], runMode: String?) -> (name: String, displayNow: String, leaf: String, all: [String])? {
        let isGlobal = runMode?.lowercased() == "global"
        let order = isGlobal
            ? ["GLOBAL", "节点选择", "Proxy", "PROXY"]
            : ["节点选择", "Proxy", "PROXY", "GLOBAL"]

        var chosen: (name: String, now: String, all: [String])?
        for preferred in order {
            if let g = proxies[preferred], let now = g["now"] as? String {
                chosen = (preferred, now, g["all"] as? [String] ?? [])
                break
            }
        }
        if chosen == nil {
            for (name, g) in proxies {
                if (g["type"] as? String) == "Selector", let now = g["now"] as? String {
                    chosen = (name, now, g["all"] as? [String] ?? [])
                    break
                }
            }
        }
        guard let c = chosen else { return nil }

        // 若选中项本身是子策略组（如 自动节点 / 日本自动），沿 now 向下解析出实际落地节点
        var leaf = c.now
        var visited = Set<String>([c.name, leaf])
        while let sub = proxies[leaf], let subNow = sub["now"] as? String, !visited.contains(subNow) {
            visited.insert(subNow)
            leaf = subNow
        }
        let displayNow = (leaf == c.now) ? c.now : "\(c.now) → \(leaf)"
        return (c.name, displayNow, leaf, c.all)
    }

    private func currentSystemDNS() -> [String] {
        let out = sh("scutil --dns 2>/dev/null | grep 'nameserver\\['")
        guard let regex = try? NSRegularExpression(pattern: #"nameserver\[\d+\]\s*:\s*([\d.]+)"#) else { return [] }
        var seen = Set<String>()
        var result: [String] = []
        for m in regex.matches(in: out, range: NSRange(out.startIndex..., in: out)) {
            if let r = Range(m.range(at: 1), in: out) {
                let ip = String(out[r])
                if !seen.contains(ip) {
                    seen.insert(ip)
                    result.append(ip)
                }
            }
        }
        return result
    }

    private func defaultRoute() -> (String?, String?) {
        let out = sh("route -n get default 2>/dev/null")
        let gw = firstMatch(#"gateway:\s*(\S+)"#, in: out)
        let ifc = firstMatch(#"interface:\s*(\S+)"#, in: out)
        return (gw, ifc)
    }

    private func ifaceIP(_ dev: String) -> String? {
        let out = sh("ifconfig \(dev) 2>/dev/null")
        return firstMatch(#"inet (\d+\.\d+\.\d+\.\d+)"#, in: out)
    }

    private func pingOK(_ target: String) -> Bool {
        sh("/sbin/ping -c 2 -t 2 \(target) 2>/dev/null").contains("bytes from")
    }

    private func activeService(_ dev: String) -> String? {
        let out = sh("networksetup -listnetworkserviceorder 2>/dev/null")
        var cur: String?
        for line in out.components(separatedBy: .newlines) {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if let m = firstMatch(#"^\(\d+\) (.+)$"#, in: trimmed) {
                cur = m
            }
            if trimmed.contains("Device: \(dev)"), let cur {
                return cur
            }
        }
        return nil
    }

    private struct ProxyEntry {
        let enabled: Bool
        let server: String
        let port: Int
    }

    private func proxyState(_ service: String?) -> [String: ProxyEntry]? {
        guard let service else { return nil }
        var res: [String: ProxyEntry] = [:]
        for (kind, cmd) in [("web", "getwebproxy"), ("https", "getsecurewebproxy"), ("socks", "getsocksfirewallproxy")] {
            let out = sh("networksetup -\(cmd) \"\(service)\" 2>/dev/null")
            if out.isEmpty { continue }
            let en = firstMatch(#"Enabled:\s*(\w+)"#, in: out) == "Yes"
            let sv = firstMatch(#"Server:\s*(\S+)"#, in: out) ?? ""
            let pt = Int(firstMatch(#"Port:\s*(\d+)"#, in: out) ?? "") ?? 0
            res[kind] = ProxyEntry(enabled: en, server: sv, port: pt)
        }
        return res
    }

    private func utunIPs() -> [String] {
        let out = sh("ifconfig 2>/dev/null | grep -A8 '^utun' | grep 'inet '")
        guard let regex = try? NSRegularExpression(pattern: #"inet (\d+\.\d+\.\d+\.\d+)"#) else { return [] }
        return regex.matches(in: out, range: NSRange(out.startIndex..., in: out)).compactMap {
            Range($0.range(at: 1), in: out).map { String(out[$0]) }
        }
    }

    private func systemResolve(_ name: String) -> [String] {
        let out = sh("dscacheutil -q host -a name \(name) 2>/dev/null")
        guard let regex = try? NSRegularExpression(pattern: #"ip_address:\s*([\d.]+)"#) else { return [] }
        return regex.matches(in: out, range: NSRange(out.startIndex..., in: out)).compactMap {
            Range($0.range(at: 1), in: out).map { String(out[$0]) }
        }
    }

    private func ipOwner(_ ip: String) -> String {
        if ip.hasPrefix("198.18.") || ip.hasPrefix("198.19.") { return "fake-ip" }
        for (who, prefixes) in asnPrefixes {
            if prefixes.contains(where: { ip.hasPrefix($0) }) { return who }
        }
        return "其它"
    }

    private func dnsVerdict(_ ips: [String], expect: String?) -> (Bool, String) {
        if ips.isEmpty { return (false, "无解析结果") }
        let owners = ips.map { ipOwner($0) }
        if owners.allSatisfy({ $0 == "fake-ip" }) {
            return (false, "fake-ip（TUN 接管，正常）")
        }
        guard let expect else { return (false, owners.joined(separator: "、")) }
        if owners.contains(expect) {
            return (false, owners.joined(separator: "、"))
        }
        return (true, owners.joined(separator: "、") + "（应为 \(expect)）")
    }

    private func dnsQuery(server: String, name: String, timeout: TimeInterval = 2.5) -> [String]? {
        var pkt = Data()
        let tid = UInt16.random(in: 0...UInt16.max)
        pkt.append(UInt8(tid >> 8))
        pkt.append(UInt8(tid & 0xFF))
        pkt.append(contentsOf: [0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00])
        for part in name.split(separator: ".") {
            let utf8 = Array(part.utf8)
            pkt.append(UInt8(utf8.count))
            pkt.append(contentsOf: utf8)
        }
        pkt.append(contentsOf: [0x00, 0x00, 0x01, 0x00, 0x01])

        let fd = Darwin.socket(AF_INET, SOCK_DGRAM, 0)
        guard fd >= 0 else { return nil }
        defer { Darwin.close(fd) }

        var tv = timeval(tv_sec: Int(timeout), tv_usec: Int32((timeout - Double(Int(timeout))) * 1_000_000))
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = in_port_t(UInt16(53).bigEndian)
        addr.sin_addr.s_addr = inet_addr(server)

        let sent = pkt.withUnsafeBytes { rawBuf in
            withUnsafePointer(to: &addr) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    Darwin.sendto(fd, rawBuf.baseAddress, pkt.count, 0, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
        }
        guard sent == pkt.count else { return nil }

        var buf = [UInt8](repeating: 0, count: 2048)
        let n = Darwin.recv(fd, &buf, buf.count, 0)
        guard n > 12 else { return nil }

        var i = 12
        while i < n && buf[i] != 0 {
            i += Int(buf[i]) + 1
        }
        i += 5
        var out: [String] = []
        while i + 14 <= n && buf[i] == 0xC0 {
            i += 2
            let ip = "\(buf[i + 10]).\(buf[i + 11]).\(buf[i + 12]).\(buf[i + 13])"
            out.append(ip)
            i += 14
        }
        return out.isEmpty ? nil : out
    }

    private func tlsProbe(port: Int, proto: String, host: String, timeout: Int = 6) -> TLSProbeResult {
        // 阶段 1：如果是 HTTP 代理，先用 POSIX CONNECT 精确判断隧道是否被拒
        var connectSec = 0.0
        if proto == "http" {
            let t0 = Date()
            let fd = Darwin.socket(AF_INET, SOCK_STREAM, 0)
            guard fd >= 0 else {
                return TLSProbeResult(stage: "PROXY", ok: false, version: nil, detail: "无法创建本地 Socket", connectSeconds: 0, tlsSeconds: 0)
            }

            var tv = timeval(tv_sec: timeout, tv_usec: 0)
            setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
            setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))

            var addr = sockaddr_in()
            addr.sin_family = sa_family_t(AF_INET)
            addr.sin_port = in_port_t(UInt16(port).bigEndian)
            addr.sin_addr.s_addr = inet_addr("127.0.0.1")

            let connRes = withUnsafePointer(to: &addr) {
                $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                    Darwin.connect(fd, $0, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
            guard connRes == 0 else {
                Darwin.close(fd)
                return TLSProbeResult(stage: "PROXY", ok: false, version: nil, detail: "连不上本地代理 127.0.0.1:\(port)", connectSeconds: 0, tlsSeconds: 0)
            }

            let req = "CONNECT \(host):443 HTTP/1.1\r\nHost: \(host):443\r\n\r\n"
            _ = req.withCString { Darwin.send(fd, $0, strlen($0), 0) }
            var buf = Data()
            var chunk = [UInt8](repeating: 0, count: 4096)
            while !buf.contains(Data("\r\n\r\n".utf8)) {
                let n = Darwin.recv(fd, &chunk, chunk.count, 0)
                if n <= 0 { break }
                buf.append(contentsOf: chunk[0..<n])
            }
            Darwin.close(fd)
            connectSec = Date().timeIntervalSince(t0)

            let headStr = String(data: buf, encoding: .utf8) ?? ""
            let firstLine = headStr.components(separatedBy: "\r\n").first ?? "无响应"
            let parts = firstLine.split(separator: " ")
            let status = parts.count > 1 ? (Int(parts[1]) ?? 0) : 0
            if status != 200 {
                return TLSProbeResult(stage: "CONNECT", ok: false, version: nil,
                                      detail: "CONNECT 被拒: \(firstLine)",
                                      connectSeconds: (connectSec * 100).rounded() / 100, tlsSeconds: 0)
            }
        }

        // 阶段 2：用 curl -v 验证 TLS 握手版本（即使 HTTP 返回 403/429，只要看到 SSL connection using 即说明 TLS 握手成功）
        let out = sh("/usr/bin/curl -s -S -v --http1.1 -m \(timeout) -o /dev/null -w \"\\nCURL_METRICS %{http_code} %{time_connect} %{time_appconnect}\" -x \(proto)://127.0.0.1:\(port) \"https://\(host)/\" 2>&1")
        let tlsVer = firstMatch(#"SSL connection using (TLSv[\d.]+)"#, in: out)
        let metricsLine = out.components(separatedBy: "\n").first(where: { $0.hasPrefix("CURL_METRICS ") }) ?? ""
        let segs = metricsLine.split(separator: " ")
        let cTime = segs.count > 2 ? (Double(segs[2]) ?? connectSec) : connectSec
        let appTime = segs.count > 3 ? (Double(segs[3]) ?? 0) : 0
        let finalConnect = connectSec > 0 ? connectSec : cTime

        if let tlsVer {
            let tlsDur = max(0.01, appTime > finalConnect ? appTime - finalConnect : appTime)
            return TLSProbeResult(
                stage: "TLS", ok: true, version: tlsVer,
                detail: "握手成功（\(tlsVer)）",
                connectSeconds: (finalConnect * 100).rounded() / 100,
                tlsSeconds: (tlsDur * 100).rounded() / 100
            )
        } else {
            let errLine = out.components(separatedBy: "\n")
                .first(where: { $0.contains("curl:") || $0.contains("SSL") || $0.contains("LibreSSL") })
                ?? "TLS 握手失败"
            return TLSProbeResult(
                stage: "TLS", ok: false, version: nil,
                detail: errLine.trimmingCharacters(in: .whitespaces),
                connectSeconds: (finalConnect * 100).rounded() / 100,
                tlsSeconds: 0
            )
        }
    }

    private func firstMatch(_ pattern: String, in text: String) -> String? {
        guard let regex = try? NSRegularExpression(pattern: pattern),
              let match = regex.firstMatch(in: text, range: NSRange(text.startIndex..., in: text)),
              match.numberOfRanges > 1,
              let range = Range(match.range(at: 1), in: text) else {
            return nil
        }
        return String(text[range])
    }
}
