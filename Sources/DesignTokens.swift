import Cocoa
import SwiftUI

// MARK: - 全局 Design Tokens（曜石液态玻璃 · 纯黑白铂金，参考 TokenLensBar 风格）

enum DesignToken {
    static let panelPaddingH: CGFloat = 20
    static let sectionSpacing: CGFloat = 14
    static let cardRadius: CGFloat = 12
    static let rowRadius: CGFloat = 8
    static let pillRadius: CGFloat = 999

    static func cardFill(_ scheme: ColorScheme) -> Color {
        scheme == .dark ? Color.white.opacity(0.045) : Color.black.opacity(0.032)
    }

    static func cardStroke(_ scheme: ColorScheme) -> Color {
        scheme == .dark ? Color.white.opacity(0.095) : Color.black.opacity(0.075)
    }

    static func divider(_ scheme: ColorScheme) -> Color {
        scheme == .dark ? Color.white.opacity(0.08) : Color.black.opacity(0.08)
    }

    static func rowHover(_ scheme: ColorScheme) -> Color {
        scheme == .dark ? Color.white.opacity(0.075) : Color.black.opacity(0.05)
    }

    static func shareFill(_ scheme: ColorScheme) -> Color {
        scheme == .dark ? Color.white.opacity(0.11) : Color.black.opacity(0.095)
    }

    static func pillFill(_ scheme: ColorScheme) -> Color {
        scheme == .dark ? Color.white.opacity(0.08) : Color.black.opacity(0.06)
    }

    static func barColor(_ scheme: ColorScheme, ratio: Double, highlight: Bool = false) -> Color {
        let base = scheme == .dark ? Color.white : Color.black
        if highlight { return base.opacity(0.92) }
        if ratio > 0.72 { return base.opacity(0.68) }
        if ratio > 0.42 { return base.opacity(0.38) }
        return base.opacity(0.20)
    }

    // 语义状态色（克制使用，仅用于状态点与结论徽章）
    static let okInk = Color(red: 0.20, green: 0.82, blue: 0.55)
    static let warnInk = Color.orange.opacity(0.92)
    static let failInk = Color(red: 0.96, green: 0.33, blue: 0.36)
    static let interceptInk = Color(red: 0.74, green: 0.48, blue: 0.98)
}

// MARK: - 剪贴板通知

extension Notification.Name {
    static let vpnDoctorCopied = Notification.Name("VPNDoctorCopied")
}

func copyToPasteboard(_ text: String) {
    let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !trimmed.isEmpty else { return }
    let pb = NSPasteboard.general
    pb.clearContents()
    pb.setString(trimmed, forType: .string)
    NotificationCenter.default.post(name: .vpnDoctorCopied, object: nil)
}

// MARK: - 复用卡片与行修饰器

struct GlassCard<Content: View>: View {
    @Environment(\.colorScheme) private var scheme
    var padding: CGFloat = 14
    @ViewBuilder let content: () -> Content

    var body: some View {
        content()
            .padding(padding)
            .background(
                RoundedRectangle(cornerRadius: DesignToken.cardRadius, style: .continuous)
                    .fill(DesignToken.cardFill(scheme))
            )
            .overlay(
                RoundedRectangle(cornerRadius: DesignToken.cardRadius, style: .continuous)
                    .strokeBorder(DesignToken.cardStroke(scheme), lineWidth: 1)
            )
    }
}

private struct CopyableRow: ViewModifier {
    let text: String
    var helpText: String = "点击复制"
    @Environment(\.colorScheme) private var scheme
    @State private var hovering = false

    func body(content: Content) -> some View {
        content
            .contentShape(Rectangle())
            .background(
                RoundedRectangle(cornerRadius: DesignToken.rowRadius, style: .continuous)
                    .fill(hovering ? DesignToken.rowHover(scheme) : .clear)
            )
            .onHover { hovering = $0 }
            .onTapGesture { copyToPasteboard(text) }
            .help(helpText)
    }
}

extension View {
    func copyable(_ text: String, help: String = "点击复制") -> some View {
        modifier(CopyableRow(text: text, helpText: help))
    }
}

// MARK: - 毛玻璃窗口背景

struct VisualEffectBackground: NSViewRepresentable {
    var material: NSVisualEffectView.Material = .hudWindow
    var blendingMode: NSVisualEffectView.BlendingMode = .behindWindow

    func makeNSView(context: Context) -> NSVisualEffectView {
        let view = NSVisualEffectView()
        view.material = material
        view.blendingMode = blendingMode
        view.state = .active
        return view
    }

    func updateNSView(_ nsView: NSVisualEffectView, context: Context) {
        nsView.material = material
        nsView.blendingMode = blendingMode
    }
}
