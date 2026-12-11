import AppKit
import SwiftUI

@main
@MainActor
struct FT3DRConsole: App {
    @NSApplicationDelegateAdaptor(ConsoleDelegate.self) private var delegate

    var body: some Scene {
        Window("FT3DR Firmware Console", id: "simulator") {
            FrontPanel(radio: delegate.radio)
                .task { await delegate.radio.monitor() }
        }
        .defaultSize(width: 596, height: 836)
        .windowResizability(.contentMinSize)
        .commands {
            CommandMenu("Radio") {
                Button("Power") { delegate.radio.power() }
                    .keyboardShortcut("p", modifiers: [.command, .shift])
                Button("Pause or Resume") { delegate.radio.togglePause() }
                Button("Reset Firmware") { delegate.radio.reset() }
                Divider()
                Button("Show Firmware Log") { delegate.radio.showLog() }
            }
        }
    }
}

@MainActor
final class ConsoleDelegate: NSObject, NSApplicationDelegate {
    let radio = RadioSession()

    func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }

    func applicationWillTerminate(_ notification: Notification) {
        radio.stop()
    }
}
