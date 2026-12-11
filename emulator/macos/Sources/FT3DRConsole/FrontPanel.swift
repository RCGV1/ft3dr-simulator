import AppKit
import SwiftUI

private let accent = Color(red: 0.94, green: 0.35, blue: 0.27)
private let signal = Color(red: 0.48, green: 0.82, blue: 0.72)
private let panelFill = Color(red: 0.086, green: 0.106, blue: 0.131)

struct FrontPanel: View {
    @ObservedObject var radio: RadioSession
    @State private var showsTools = false

    var body: some View {
        VStack(spacing: 0) {
            toolbar
            Divider()
            GeometryReader { geometry in
                let size = geometry.size
                let scale = min((size.width - 24) / 414, (size.height - 20) / 650)
                Handheld(radio: radio)
                    .frame(width: 414, height: 650)
                    .scaleEffect(max(0.1, scale))
                    .position(x: size.width / 2 - 10, y: size.height / 2)
            }
            .background {
                RadialGradient(
                    colors: [Color(red: 0.14, green: 0.17, blue: 0.18), Color(red: 0.052, green: 0.064, blue: 0.073)],
                    center: UnitPoint(x: 0.53, y: 0.41), startRadius: 18, endRadius: 370
                )
            }
        }
        .frame(minWidth: 394, minHeight: 615)
        .background(panelFill)
        .preferredColorScheme(.dark)
        .sheet(isPresented: $showsTools) {
            BenchTools(radio: radio)
        }
        .onReceive(NotificationCenter.default.publisher(for: NSApplication.didResignActiveNotification)) { _ in
            radio.releaseInputs()
        }
    }

    private var statusColor: Color {
        if radio.failed { return accent }
        if radio.paused || radio.frame == nil { return .secondary }
        return signal
    }

    private var toolbar: some View {
        HStack(spacing: 14) {
            VStack(alignment: .leading, spacing: 4) {
                Text("FT3DR").font(.system(size: 16, weight: .semibold))
                Label(radio.status, systemImage: "circle.fill")
                    .labelStyle(StatusLabelStyle(color: statusColor))
                    .font(.system(size: 11, weight: .medium))
                    .lineLimit(1)
            }
            Spacer(minLength: 12)
            Button {
                radio.togglePause()
            } label: {
                Label(radio.paused ? "Resume" : "Pause", systemImage: radio.paused ? "play.fill" : "pause.fill")
            }
            .disabled(!radio.available || radio.resetting)
            Button {
                radio.releaseInputs()
                showsTools = true
            } label: {
                Label("Bench Tools", systemImage: "slider.horizontal.3")
            }
        }
        .buttonStyle(.bordered)
        .controlSize(.regular)
        .padding(.horizontal, 20)
        .padding(.vertical, 11)
    }
}

private struct BenchTools: View {
    @Environment(\.dismiss) private var dismiss
    @ObservedObject var radio: RadioSession

    var body: some View {
        VStack(spacing: 14) {
            HStack {
                Text("Bench Tools").font(.title2.weight(.semibold))
                Spacer()
                Button("Done") { dismiss() }
                    .keyboardShortcut(.defaultAction)
            }
            .padding([.top, .horizontal], 22)

            Form {
                Section("Signal and sound") {
                    Toggle("Receiver A test carrier", isOn: Binding(get: { radio.rfA }, set: {
                        radio.setReceiverCarrier("A", enabled: $0)
                    }))
                    .disabled(!radio.canSetReceiverCarrier("A"))
                    Toggle("Receiver B test carrier", isOn: Binding(get: { radio.rfB }, set: {
                        radio.setReceiverCarrier("B", enabled: $0)
                    }))
                    .disabled(!radio.canSetReceiverCarrier("B"))
                    if let carriers = radio.receiveTuning?.carrierSummary {
                        Text(carriers).font(.caption).foregroundStyle(.secondary)
                    }
                    Toggle("Firmware sound", isOn: $radio.soundEnabled)
                    LabeledContent("FM input", value: radio.fmSource)
                    HStack {
                        Button("Load Receiver A I/Q…") { radio.chooseFMRecording() }
                        Button("Use Test Carriers") { radio.useGeneratedFM() }
                    }
                    if let error = radio.fmError {
                        Text(error).font(.caption).foregroundStyle(.red)
                    }
                }

                Section("Diagnostics") {
                    LabeledContent("MAIN PC", value: radio.telemetry.mainPC)
                    LabeledContent("SUB PC", value: radio.telemetry.subPC)
                    LabeledContent("Board instructions", value: radio.telemetry.cycle.formatted())
                    LabeledContent("LCD writes", value: radio.telemetry.lcdWrites.formatted())
                    HStack {
                        Button("Open Firmware Log") { radio.showLog() }
                        Button("Reset Firmware") {
                            dismiss()
                            radio.reset()
                        }
                        .disabled(radio.resetting)
                        .help("Restart both processors and keep virtual EEPROM")
                    }
                }
            }
            .formStyle(.grouped)
        }
        .frame(width: 490, height: 500)
    }
}

private struct StatusLabelStyle: LabelStyle {
    let color: Color

    func makeBody(configuration: Configuration) -> some View {
        HStack(spacing: 5) {
            configuration.icon
                .font(.system(size: 6))
                .foregroundStyle(color)
                .accessibilityHidden(true)
            configuration.title.foregroundStyle(.secondary)
        }
    }
}

private struct FirmwareDisplay: View {
    let frame: NSImage?
    let status: String
    let label: String
    let touch: (CGPoint?) -> Void

    var body: some View {
        ZStack {
            Rectangle()
                .fill(Color(red: 0.023, green: 0.035, blue: 0.039))
                .allowsHitTesting(false)
            if let frame {
                Image(nsImage: frame)
                    .resizable()
                    .interpolation(.high)
                    .accessibilityHidden(true)
                    .allowsHitTesting(false)
                InputSurface(label: label, touch: touch)
            } else {
                Text(status == "Standby" ? "Hold POWER to start" : status)
                    .font(.system(size: 12, weight: .medium))
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                    .padding(10)
            }
        }
    }
}

private struct Handheld: View {
    @ObservedObject var radio: RadioSession

    var body: some View {
        ZStack(alignment: .topLeading) {
            antenna.position(x: 114, y: 88).accessibilityHidden(true)
            dial.position(x: 321, y: 115)
            RoundedRectangle(cornerRadius: 31)
                .fill(LinearGradient(colors: [Color(white: 0.26), Color(white: 0.09), Color(white: 0.042)],
                                     startPoint: .topLeading, endPoint: .bottomTrailing))
                .overlay { RoundedRectangle(cornerRadius: 31).strokeBorder(.white.opacity(0.11), lineWidth: 1) }
                .shadow(color: .black.opacity(0.7), radius: 16, x: 8, y: 14)
                .frame(width: 296, height: 479)
                .position(x: 221, y: 392)
                .accessibilityHidden(true)
            RoundedRectangle(cornerRadius: 26)
                .strokeBorder(.black.opacity(0.75), lineWidth: 2)
                .frame(width: 285, height: 468)
                .position(x: 221, y: 392)
                .accessibilityHidden(true)

            shoulder.position(x: 221, y: 154).accessibilityHidden(true)
            Capsule()
                .fill(Color(red: 0.14, green: 0.22, blue: 0.19))
                .overlay { Capsule().strokeBorder(.white.opacity(0.13), lineWidth: 1) }
                .frame(width: 29, height: 8)
                .rotationEffect(.degrees(-6)).position(x: 115, y: 182)
                .accessibilityHidden(true)

            face.position(x: 221, y: 310)

            keyRow([("BACK", "BACK"), ("DISP", "DISP"), ("BAND", "BAND")], width: 66)
                .position(x: 221, y: 450)
            keyRow([("X", "X"), ("GM", "GM"), ("A/B", "AB"), ("V/M", "VM")], width: 53)
                .position(x: 221, y: 483)

            Speaker().frame(width: 251, height: 92)
                .position(x: 221, y: 564).accessibilityHidden(true)
            RoundedRectangle(cornerRadius: 9)
                .fill(Color(white: 0.065))
                .frame(width: 37, height: 245)
                .position(x: 78, y: 342)
                .accessibilityHidden(true)
            RadioKey(title: "PTT", enabled: radio.available) { radio.key("PTT", down: $0) }
                .frame(width: 46, height: 65).position(x: 65, y: 261)
            RadioKey(title: "MONI", enabled: radio.available) { radio.key("MONI", down: $0) }
                .frame(width: 46, height: 28).position(x: 65, y: 317)
            RadioKey(title: "SQL", enabled: radio.available) { radio.key("SQL", down: $0) }
                .frame(width: 46, height: 28).position(x: 65, y: 351)
            RadioKey(title: "POWER", red: true, enabled: radio.available, requiresHold: true,
                     shortPress: radio.tapPower) { down in
                if down { radio.power() }
            }
            .frame(width: 52, height: 28).position(x: 65, y: 415)
            .help("Click to lock the keys. Hold for half a second to toggle power.")
        }
        .accessibilityElement(children: .contain)
        .accessibilityLabel("FT3DR handheld")
    }

    private func keyRow(_ entries: [(String, String)], width: CGFloat) -> some View {
        HStack(spacing: 7) {
            ForEach(entries, id: \.1) { title, code in
                RadioKey(title: title, red: code == "X" || code == "GM", enabled: radio.available) {
                    radio.key(code, down: $0)
                }
                .frame(width: width, height: 27)
            }
        }
        .fixedSize()
    }

    private var face: some View {
        VStack(spacing: 10) {
            FirmwareDisplay(frame: radio.frame, status: radio.status, label: "Radio touchscreen", touch: radio.touch)
                .frame(width: 240, height: 180)
                .clipShape(RoundedRectangle(cornerRadius: 6))
                .padding(5)
                .background(.black, in: RoundedRectangle(cornerRadius: 10))
                .overlay {
                    RoundedRectangle(cornerRadius: 10)
                        .strokeBorder(.white.opacity(0.17), lineWidth: 1)
                        .allowsHitTesting(false)
                }
            VStack(spacing: 0) {
                Text("YAESU").font(.system(size: 21, weight: .black)).italic().tracking(1.4)
                Text("FT3D").font(.system(size: 9, weight: .bold)).tracking(2)
            }
            .foregroundStyle(Color(white: 0.72))
            .accessibilityHidden(true)
        }
        .padding(10)
        .background {
            RoundedRectangle(cornerRadius: 18)
                .fill(LinearGradient(colors: [Color(white: 0.15), Color(white: 0.045)],
                                     startPoint: .topLeading, endPoint: .bottomTrailing))
        }
        .overlay {
            RoundedRectangle(cornerRadius: 18)
                .strokeBorder(.white.opacity(0.13), lineWidth: 1.5)
                .allowsHitTesting(false)
        }
    }

    private var antenna: some View {
        VStack(spacing: -3) {
            Capsule()
                .fill(LinearGradient(colors: [Color(white: 0.24), Color(white: 0.09), Color(white: 0.041)],
                                     startPoint: .leading, endPoint: .trailing))
                .overlay { Capsule().strokeBorder(.white.opacity(0.11), lineWidth: 1) }
                .frame(width: 29, height: 131)
            RibbedPiece(width: 41, height: 23, ribs: 7)
        }
    }

    private var shoulder: some View {
        RoundedRectangle(cornerRadius: 8)
            .fill(LinearGradient(colors: [Color(white: 0.27), Color(white: 0.13)], startPoint: .top, endPoint: .bottom))
            .overlay { RoundedRectangle(cornerRadius: 8).strokeBorder(.white.opacity(0.12), lineWidth: 1) }
            .overlay { Text("GPS").font(.system(size: 14, weight: .heavy)).foregroundStyle(.black.opacity(0.61)) }
            .frame(width: 92, height: 31)
    }

    private var dial: some View {
        VStack(spacing: -4) {
            RibbedPiece(width: 36, height: 44, ribs: 8)
                .overlay { EncoderSurface(label: "Tuning dial", enabled: radio.available) { radio.rotate("DIAL", clockwise: $0) } }
                .help("Scroll over the tuning dial or click its left or right half")
            RibbedPiece(width: 58, height: 31, ribs: 13)
                .overlay { EncoderSurface(label: "Volume knob", enabled: radio.available) { radio.rotate("VOL", clockwise: $0) } }
                .help("Scroll over the volume knob or click its left or right half")
        }
    }
}

private struct EncoderSurface: NSViewRepresentable {
    let label: String
    let enabled: Bool
    let turn: (Bool) -> Void

    func makeNSView(context: Context) -> EncoderView { EncoderView() }

    func updateNSView(_ view: EncoderView, context: Context) {
        view.setAccessibilityLabel(label)
        view.enabled = enabled
        view.turn = turn
    }
}

private final class EncoderView: NSView {
    var enabled = true
    var turn: (Bool) -> Void = { _ in }
    private var scrollRemainder: CGFloat = 0

    override init(frame: NSRect) {
        super.init(frame: frame)
        setAccessibilityElement(true)
        setAccessibilityRole(.incrementor)
    }

    required init?(coder: NSCoder) { nil }

    override var acceptsFirstResponder: Bool { enabled }
    override func acceptsFirstMouse(for event: NSEvent?) -> Bool { true }
    override func resetCursorRects() { if enabled { addCursorRect(bounds, cursor: .pointingHand) } }

    override func mouseDown(with event: NSEvent) {
        guard enabled else { return }
        window?.makeFirstResponder(self)
        turn(convert(event.locationInWindow, from: nil).x >= bounds.midX)
    }

    override func scrollWheel(with event: NSEvent) {
        guard enabled else { return }
        guard event.momentumPhase.isEmpty else { return }
        if !event.hasPreciseScrollingDeltas {
            if event.scrollingDeltaY != 0 { turn(event.scrollingDeltaY > 0) }
            return
        }
        if event.phase.contains(.began) { scrollRemainder = 0 }
        scrollRemainder += event.scrollingDeltaY
        let detents = min(4, max(-4, Int(scrollRemainder / 20)))
        scrollRemainder -= CGFloat(detents * 20)
        for _ in 0..<abs(detents) { turn(detents > 0) }
        if event.phase.contains(.ended) { scrollRemainder = 0 }
    }

    override func keyDown(with event: NSEvent) {
        guard enabled else { return }
        switch event.keyCode {
        case 124, 126: turn(true)
        case 123, 125: turn(false)
        default: super.keyDown(with: event)
        }
    }

    override func accessibilityPerformIncrement() -> Bool {
        guard enabled else { return false }
        turn(true)
        return true
    }

    override func accessibilityPerformDecrement() -> Bool {
        guard enabled else { return false }
        turn(false)
        return true
    }
}

private struct RibbedPiece: View {
    let width: CGFloat
    let height: CGFloat
    let ribs: Int

    var body: some View {
        RoundedRectangle(cornerRadius: 7)
            .fill(LinearGradient(colors: [Color(white: 0.31), Color(white: 0.14), Color(white: 0.062)],
                                 startPoint: .leading, endPoint: .trailing))
            .overlay {
                HStack(spacing: 2) {
                    ForEach(0..<ribs, id: \.self) { _ in
                        Capsule().fill(.black.opacity(0.56)).frame(width: 2)
                    }
                }
                .padding(.vertical, 5)
            }
            .overlay { RoundedRectangle(cornerRadius: 7).strokeBorder(.white.opacity(0.12), lineWidth: 1) }
            .frame(width: width, height: height)
    }
}

private struct Speaker: View {
    var body: some View {
        VStack(spacing: 8) {
            ForEach(0..<5, id: \.self) { slot in
                Capsule()
                    .fill(LinearGradient(colors: [Color(white: 0.026), Color(white: 0.065)],
                                         startPoint: .top, endPoint: .bottom))
                    .overlay(alignment: .bottom) { Capsule().fill(.white.opacity(0.13)).frame(height: 1).padding(.horizontal, 4) }
                    .shadow(color: .black.opacity(0.42), radius: 1, y: -1)
                    .frame(height: 8)
                    .padding(.horizontal, CGFloat(slot * 2))
            }
        }
    }
}

private struct RadioKey: View {
    let title: String
    var red = false
    let enabled: Bool
    var requiresHold = false
    var shortPress: (() -> Void)?
    let action: (Bool) -> Void
    @State private var pressed = false

    var body: some View {
        RoundedRectangle(cornerRadius: 6)
            .fill(LinearGradient(colors: [Color(white: pressed ? 0.41 : 0.275), Color(white: pressed ? 0.24 : 0.086)],
                                 startPoint: .top, endPoint: .bottom))
            .overlay { RoundedRectangle(cornerRadius: 6).strokeBorder(.white.opacity(pressed ? 0.4 : 0.17), lineWidth: 1) }
            .overlay {
                Text(title).font(.system(size: 11, weight: .bold, design: .monospaced))
                    .offset(y: pressed ? 1 : 0)
                    .foregroundStyle(red ? accent : Color(white: 0.9))
                    .accessibilityHidden(true)
            }
            .shadow(color: .black.opacity(0.7), radius: 2, y: pressed ? 0 : 2)
            .opacity(enabled ? 1 : 0.6)
            .overlay {
                InputSurface(label: title, enabled: enabled, requiresHold: requiresHold, shortPress: shortPress,
                             pressed: { pressed = $0 }, key: action)
            }
    }
}

private struct InputSurface: NSViewRepresentable {
    let label: String
    var enabled = true
    var requiresHold = false
    var shortPress: (() -> Void)?
    var pressed: (Bool) -> Void = { _ in }
    var key: ((Bool) -> Void)?
    var touch: ((CGPoint?) -> Void)?

    func makeNSView(context: Context) -> ControlSurface { ControlSurface() }

    func updateNSView(_ view: ControlSurface, context: Context) {
        view.setAccessibilityLabel(label)
        view.setAccessibilityRole(touch == nil ? .button : .group)
        view.enabled = enabled
        view.requiresHold = requiresHold
        view.shortPress = shortPress
        view.pressed = pressed
        view.key = key
        view.touch = touch
    }
}

private final class ControlSurface: NSView {
    var enabled = true
    var requiresHold = false
    var shortPress: (() -> Void)?
    var pressed: (Bool) -> Void = { _ in }
    var key: ((Bool) -> Void)?
    var touch: ((CGPoint?) -> Void)?
    private var started: TimeInterval?

    override var acceptsFirstResponder: Bool { enabled && key != nil }
    override var isFlipped: Bool { true }

    override init(frame: NSRect) {
        super.init(frame: frame)
        setAccessibilityElement(true)
    }

    required init?(coder: NSCoder) { nil }

    override func acceptsFirstMouse(for event: NSEvent?) -> Bool { true }

    override func resetCursorRects() {
        if enabled { addCursorRect(bounds, cursor: touch == nil ? .pointingHand : .crosshair) }
    }

    override func mouseDown(with event: NSEvent) {
        if touch != nil { onTouch(event); return }
        window?.makeFirstResponder(self)
        begin(event.timestamp)
    }

    override func mouseDragged(with event: NSEvent) { if touch != nil { onTouch(event) } }

    override func mouseUp(with event: NSEvent) {
        if touch != nil { touch?(nil); return }
        end(event.timestamp)
    }

    override func keyDown(with event: NSEvent) {
        if event.keyCode == 49 || event.keyCode == 36 {
            if !event.isARepeat { begin(event.timestamp) }
        } else {
            super.keyDown(with: event)
        }
    }

    override func keyUp(with event: NSEvent) {
        if event.keyCode == 49 || event.keyCode == 36 { end(event.timestamp) }
        else { super.keyUp(with: event) }
    }

    override func resignFirstResponder() -> Bool {
        if started != nil { end(0) }
        return super.resignFirstResponder()
    }

    override func accessibilityPerformPress() -> Bool {
        guard enabled, let key else { return false }
        pressed(true)
        key(true)
        key(false)
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.12) { [weak self] in self?.pressed(false) }
        return true
    }

    private func begin(_ time: TimeInterval) {
        guard enabled, started == nil else { return }
        started = time
        pressed(true)
        if !requiresHold { key?(true) }
    }

    private func end(_ time: TimeInterval) {
        guard let start = started else { return }
        started = nil
        pressed(false)
        if requiresHold {
            if time - start >= 0.5 { key?(true) }
            else if time >= start { shortPress?() }
        } else {
            key?(false)
        }
    }

    private func onTouch(_ event: NSEvent) {
        guard enabled, bounds.width > 0, bounds.height > 0 else { return }
        let location = convert(event.locationInWindow, from: nil)
        guard bounds.contains(location) else { touch?(nil); return }
        touch?(CGPoint(x: location.x / bounds.width, y: location.y / bounds.height))
    }
}
