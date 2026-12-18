import SwiftUI

// A height assertion alone misses moving glyphs inside a stationary window.
// Compare the same view after checking with a fresh, stationary reference.
@MainActor @main enum Render {
    static func main() throws {
        _ = NSApplication.shared
        NSApp.setActivationPolicy(.prohibited)
        for dark in [false, true] {
            let name = dark ? "dark" : "light"
            let reference = try capture(name + "-reference", dark, transition: false)
            let frames = try capture(name, dark, transition: true)
            for (i, frame) in frames.enumerated() {
                if frame != reference[0] { print("\(name) drift at frame \(i)"); exit(1) }
            }
            print(name, frames.count, "frames matched")
        }
    }

    static func capture(_ name: String, _ dark: Bool, transition: Bool) throws -> [Data] {
        let model = AppModel()
        model.autoRefreshOnAppear = false
        func ready() {
            model.teamKeyStatus = .validUnknownExpiry
            model.proxyState = .on
            model.phase = .idle
        }
        if !transition { ready() }
        let controller = Diagnostics40GUI.Controller(
            inputs: .init(context: { fatalError() }, recorder: { fatalError() }, downloads: { .noSilentBasis }),
            effects: .desktop())
        let win = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 380, height: 332),
                           styleMask: [.titled, .closable, .miniaturizable], backing: .buffered, defer: false)
        win.appearance = NSAppearance(named: dark ? .darkAqua : .aqua)
        win.isReleasedWhenClosed = false
        let view = ContentView(overrideReduceMotion: !transition, onIntrinsicHeightChange: { [weak win] h in
            guard let win, let height = win.contentView?.bounds.height, abs(height - ceil(h)) >= 1 else { return }
            win.setContentSize(NSSize(width: 380, height: max(332, ceil(h))))
        }).environmentObject(model).environmentObject(controller)
        let host = NSHostingView(rootView: view)
        win.contentView = host
        defer { win.contentView = nil; win.close() }
        RunLoop.main.run(until: Date().addingTimeInterval(0.2))
        if transition { ready() }
        var frames = [Data]()
        for i in 0..<(transition ? 14 : 1) {
            if i == 7 { model.lastDiagnosticFailure = .init(stage: "fixture", reason: "fixture") }
            RunLoop.main.run(until: Date().addingTimeInterval(0.1))
            host.layoutSubtreeIfNeeded()
            let bounds = host.bounds
            precondition(bounds.width == 380 && bounds.height >= ceil(host.fittingSize.height))
            precondition(model.presentation.ctaTitle == "关闭系统代理")
            let rep = host.bitmapImageRepForCachingDisplay(in: bounds)!
            host.cacheDisplay(in: bounds, to: rep)
            let png = rep.representation(using: .png, properties: [:])!
            try png.write(to: URL(fileURLWithPath: CommandLine.arguments[1]).appendingPathComponent("\(name)-\(i).png"))
            frames.append(png)
        }
        return frames
    }
}
