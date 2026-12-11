import AppKit
import Foundation

@MainActor
final class RadioSession: ObservableObject {
    struct Snapshot: Decodable {
        let cycle: Int
        let main_pc: String
        let sub_pc: String
        let standby: Bool
        let paused: Bool
        let main_fault: Bool
        let sub_fault: Bool
        let lcd_on: Bool
        let lcd_writes: Int
        let lcd_state: Int?
        let power_held: Bool
        let rf_a: Int?
        let rf_b: Int?
        let rf_audio: Int?
        let rx_tuning: Bool?
        let rx_a_hz: Int?
        let rx_b_hz: Int?
        let rf_a_source_hz: Int?
        let rf_b_source_hz: Int?
        let beep_sequence: Int?
        let console_snapshot: [Int]?
    }

    struct ReceiveTuning: Equatable {
        let a: Int
        let b: Int
        let carrierA: Int
        let carrierB: Int

        func tunedFrequency(for band: String) -> Int {
            band == "A" ? a : b
        }

        var carrierSummary: String? {
            let carriers = [("A", carrierA), ("B", carrierB)].compactMap { band, hz -> String? in
                guard hz > 0 else { return nil }
                let mhz = (Double(hz) / 1_000_000).formatted(.number.precision(.fractionLength(4)))
                return "\(band) carrier · \(mhz) MHz"
            }
            return carriers.isEmpty ? nil : carriers.joined(separator: "  /  ")
        }
    }

    struct Telemetry {
        let mainPC: String
        let subPC: String
        let cycle: Int
        let lcdWrites: Int

        static let empty = Telemetry(mainPC: "—", subPC: "—", cycle: 0, lcdWrites: 0)
    }

    @Published private(set) var frame: NSImage?
    @Published private(set) var status = "Starting firmware"
    @Published private(set) var paused = false
    @Published private(set) var available = false
    @Published private(set) var resetting = false
    @Published private(set) var failed = false
    @Published private(set) var telemetry = Telemetry.empty
    @Published private(set) var rfA = false
    @Published private(set) var rfB = false
    @Published private(set) var receiveTuning: ReceiveTuning?
    @Published private(set) var fmSource = "Generated FM carriers"
    @Published private(set) var fmError: String?
    @Published var soundEnabled = true {
        didSet {
            if !soundEnabled { activeSound?.stop() }
            updateReceiverAudio()
        }
    }

    private let workspace: URL
    private let directory: URL
    private var process: Process?
    private var attachedPID: Int32?
    private var log: FileHandle?
    private var lastWrites = -1
    private var held: Set<String> = []
    private var touchPixel: CGPoint?
    private var telemetryUpdatedAt = ContinuousClock.now
    private var beepSequence = 0
    private var activeSound: NSSound?
    private var receiverSounds: [NSSound] = []
    private lazy var generatedFM = [800.0, 1200.0].map(FMReceiver.testCarrier)
    private var fmWave: Data?
    private var fmLoading: Task<Void, Never>?
    private var receiverMask = 0
    private var playingMask = 0
    private let logRedraws = ProcessInfo.processInfo.environment["FT3DR_TIME_AB"] == "1"
    private let logFrameTiming = ProcessInfo.processInfo.environment["FT3DR_TRACE_SWIFTUI_FRAMES"] == "1"
    private var redrawStart: (time: ContinuousClock.Instant, writes: Int, receiver: Int?)?
    private var activeReceiver: Int?
    private var lastFrameAt: ContinuousClock.Instant?

    init() {
        let environment = ProcessInfo.processInfo.environment
        let bundledWorkspace = Bundle.main.object(forInfoDictionaryKey: "FirmwareWorkspace") as? String
        workspace = URL(fileURLWithPath: environment["FT3DR_WORKSPACE"] ?? bundledWorkspace
            ?? FileManager.default.currentDirectoryPath, isDirectory: true)
        let support = FileManager.default.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        directory = environment["FT3DR_SESSION"].map { URL(fileURLWithPath: $0, isDirectory: true) }
            ?? support.appendingPathComponent("FT3DR Firmware Console", isDirectory: true)
        if let rawPID = environment["FT3DR_ATTACH_PID"], let pid = Int32(rawPID), pid > 1 {
            attachedPID = pid
        }
    }

    private var runnerIsActive: Bool {
        if let attachedPID { return kill(attachedPID, 0) == 0 }
        return process?.isRunning == true
    }

    func monitor() async {
        if !runnerIsActive { start() }
        while !Task.isCancelled {
            readSnapshot()
            let interval = frame != nil && !paused && NSApp.isActive ? 8 : 45
            do { try await Task.sleep(for: .milliseconds(interval)) } catch { break }
        }
    }

    private func start() {
        let files = FileManager.default
        do {
            try files.createDirectory(at: directory, withIntermediateDirectories: true)
            for name in ["state.json", "lcd.png", "trace.txt", "beep.wav"] {
                let old = directory.appendingPathComponent(name)
                if files.fileExists(atPath: old.path) { try files.removeItem(at: old) }
            }
            try Data().write(to: directory.appendingPathComponent("keys.txt"), options: .atomic)
            let output = directory.appendingPathComponent("ghidra.log")
            try Data().write(to: output)
            try log?.close()
            log = try FileHandle(forWritingTo: output)
            let backend = Process()
            backend.executableURL = workspace.appendingPathComponent("emulator/run.sh")
            backend.arguments = ["0"]
            backend.currentDirectoryURL = workspace
            var environment = ProcessInfo.processInfo.environment
            environment["FT3DR_LIVE"] = directory.path
            environment["FT3DR_TRACE"] = directory.appendingPathComponent("trace.txt").path
            environment["FT3DR_EEPROM"] = directory.appendingPathComponent("eeprom.bin").path
            environment["FT3DR_EVENTS"] = ""
            environment["FT3DR_BLUETOOTH_PROBE"] = ""
            environment["FT3DR_SUPPLY"] = environment["FT3DR_SUPPLY"] ?? "battery"
            backend.environment = environment
            backend.standardOutput = log
            backend.standardError = log
            try backend.run()
            process = backend
            held.removeAll()
            touchPixel = nil
            activeSound?.stop()
            receiverMask = 0
            updateReceiverAudio()
            beepSequence = 0
            rfA = false
            rfB = false
            receiveTuning = nil
            lastWrites = -1
            redrawStart = nil
            activeReceiver = nil
            lastFrameAt = nil
            telemetry = .empty
            telemetryUpdatedAt = ContinuousClock.now
            paused = false
            failed = false
            frame = nil
            status = "Starting firmware"
            available = true
        } catch {
            available = false
            failed = true
            status = "Firmware could not start. \(error.localizedDescription)"
        }
    }

    private func readSnapshot() {
        guard !resetting else { return }
        guard runnerIsActive else {
            receiverMask = 0
            updateReceiverAudio()
            if available { available = false }
            let stopped = "Firmware stopped · See firmware log"
            if !failed && status != stopped { status = stopped }
            return
        }
        if !available { available = true }
        let url = directory.appendingPathComponent("state.json")
        guard let data = try? Data(contentsOf: url),
              let state = try? JSONDecoder().decode(Snapshot.self, from: data) else { return }
        if paused != state.paused { paused = state.paused }
        receiverMask = (state.main_fault || state.sub_fault) ? 0 : state.rf_audio ?? 0
        updateReceiverAudio()
        let a = (state.rf_a ?? -1) >= 0
        let b = (state.rf_b ?? -1) >= 0
        if rfA != a { rfA = a }
        if rfB != b { rfB = b }
        let tuning = state.rx_tuning == true ? ReceiveTuning(a: state.rx_a_hz ?? 0, b: state.rx_b_hz ?? 0,
            carrierA: state.rf_a_source_hz ?? -1, carrierB: state.rf_b_source_hz ?? -1) : nil
        if receiveTuning != tuning { receiveTuning = tuning }
        if let sequence = state.beep_sequence, sequence != beepSequence {
            beepSequence = sequence
            if soundEnabled, !paused, let sound = NSSound(contentsOf: directory.appendingPathComponent("beep.wav"),
                                                           byReference: false) {
                sound.volume = 0.45
                activeSound?.stop()
                activeSound = sound
                sound.play()
            }
        }
        if state.main_fault || state.sub_fault {
            if !failed { failed = true }
            let fault = "Firmware fault · See firmware log"
            if status != fault { status = fault }
        } else if state.paused {
            if status != "Paused" { status = "Paused" }
        } else if state.standby {
            if status != "Standby" { status = "Standby" }
        } else if state.lcd_on && state.lcd_writes > 0 {
            if status != "Firmware running" { status = "Firmware running" }
        } else if state.power_held {
            if status != "Power transition" { status = "Power transition" }
        } else if status != "Starting firmware" {
            status = "Starting firmware"
        }
        let now = ContinuousClock.now
        if !state.paused, now - telemetryUpdatedAt >= .milliseconds(400),
           telemetry.cycle != state.cycle || telemetry.lcdWrites != state.lcd_writes {
            telemetry = Telemetry(mainPC: state.main_pc, subPC: state.sub_pc, cycle: state.cycle, lcdWrites: state.lcd_writes)
            telemetryUpdatedAt = now
        }
        if state.lcd_on, state.lcd_writes > 0, state.lcd_writes != lastWrites {
            let imageURL = directory.appendingPathComponent("lcd.png")
            if let imageData = try? Data(contentsOf: imageURL), let image = NSImage(data: imageData) {
                frame = image
                lastWrites = state.lcd_writes
                lastFrameAt = .now
                if logFrameTiming {
                    let line = "FT3DR SwiftUI frame \(lastWrites) \(DispatchTime.now().uptimeNanoseconds)\n"
                    FileHandle.standardError.write(Data(line.utf8))
                }
            }
        } else if !state.lcd_on && frame != nil {
            frame = nil
            lastWrites = -1
        }
        if logRedraws {
            activeReceiver = state.console_snapshot?.first
            logCompletedRedraw(state)
        }
    }

    private func logCompletedRedraw(_ state: Snapshot) {
        guard let start = redrawStart, let lastFrameAt, lastWrites > start.writes else { return }
        if let receiver = start.receiver {
            guard let activeReceiver, activeReceiver != receiver,
                  state.lcd_writes == lastWrites, ContinuousClock.now - lastFrameAt >= .milliseconds(60) else {
                return
            }
        } else {
            guard lastWrites - start.writes >= 320 * 240, state.lcd_state == 3 else { return }
        }
        let span = (lastFrameAt - start.time).components
        let seconds = Double(span.seconds) + Double(span.attoseconds) / 1e18
        let line = String(format: "SwiftUI A/B framebuffer %.3f seconds (%lld TFT writes)\n",
                          seconds, lastWrites - start.writes)
        FileHandle.standardError.write(Data(line.utf8))
        redrawStart = nil
    }

    private func write(_ text: String) {
        guard runnerIsActive else { return }
        let input = directory.appendingPathComponent("keys.txt")
        do {
            let descriptor = Darwin.open(input.path, O_WRONLY | O_APPEND)
            guard descriptor >= 0 else { throw POSIXError(POSIXErrorCode(rawValue: errno) ?? .EIO) }
            let file = FileHandle(fileDescriptor: descriptor, closeOnDealloc: true)
            defer { try? file.close() }
            try file.write(contentsOf: Data((text + "\n").utf8))
        } catch {
            failed = true
            status = "Cannot send radio input. \(error.localizedDescription)"
        }
    }

    func key(_ code: String, down: Bool) {
        guard available, !resetting else { return }
        if down {
            if held.insert(code).inserted {
                if logRedraws && code == "AB" && lastWrites > 0 {
                    redrawStart = (.now, lastWrites, activeReceiver)
                }
                write("\(code) down")
            }
        } else if held.remove(code) != nil {
            write("\(code) up")
        }
    }

    func touch(_ point: CGPoint?) {
        guard available, !resetting else { return }
        if let point {
            guard frame != nil else { return }
            let x = min(319, max(0, Int(point.x * 320)))
            let y = min(239, max(0, Int(point.y * 240)))
            let pixel = CGPoint(x: x, y: y)
            if touchPixel != pixel {
                touchPixel = pixel
                write("TOUCH \(x) \(y)")
            }
        } else if touchPixel != nil {
            touchPixel = nil
            write("TOUCH up")
        }
    }

    func power() { if !resetting { write("POWER hold") } }
    func tapPower() {
        guard available, frame != nil, !resetting, !paused else { return }
        write("POWER down\nPOWER up")
    }

    func rotate(_ encoder: String, clockwise: Bool) {
        guard available, frame != nil, !resetting, !paused else { return }
        write("\(encoder) \(clockwise ? "+" : "-")")
    }

    func canSetReceiverCarrier(_ band: String) -> Bool {
        guard available, !resetting else { return false }
        if band == "A" ? rfA : rfB { return true }
        return receiveTuning.map { $0.tunedFrequency(for: band) > 0 } ?? true
    }

    func setReceiverCarrier(_ band: String, enabled: Bool) {
        guard canSetReceiverCarrier(band) else { return }
        if !enabled {
            write("RF \(band) off")
        } else if let tuning = receiveTuning {
            write("RF \(band) \(tuning.tunedFrequency(for: band)) 224 0")
        } else {
            write("RF \(band) 224 0")
        }
    }

    func chooseFMRecording() {
        let panel = NSOpenPanel()
        panel.message = "Select centered 48 kHz signed 16-bit little-endian I/Q for Band A."
        panel.allowsMultipleSelection = false
        panel.canChooseDirectories = false
        panel.begin { [weak self] response in
            guard response == .OK, let url = panel.url else { return }
            self?.loadFMRecording(url)
        }
    }

    private func loadFMRecording(_ url: URL) {
        fmLoading?.cancel()
        fmError = nil
        fmSource = "Decoding " + url.lastPathComponent
        fmLoading = Task {
            let result = await Task.detached(priority: .userInitiated) {
                Result {
                    let bytes = try url.resourceValues(forKeys: [.fileSizeKey]).fileSize ?? 0
                    guard (8...FMReceiver.maxBytes).contains(bytes) else { throw FMReceiver.InputError.invalidLength }
                    return try FMReceiver.wave(fromIQ: Data(contentsOf: url, options: .mappedIfSafe))
                }
            }.value
            guard !Task.isCancelled else { return }
            switch result {
            case let .success(wave):
                fmWave = wave
                fmSource = "Band A: " + url.lastPathComponent
                playingMask = -1
                updateReceiverAudio()
            case let .failure(error):
                fmError = error.localizedDescription
                fmSource = fmWave == nil ? "Generated FM carriers" : "Previous Band A recording"
            }
        }
    }

    func useGeneratedFM() {
        fmLoading?.cancel()
        fmError = nil
        fmSource = "Generated FM carriers"
        fmWave = nil
        playingMask = -1
        updateReceiverAudio()
    }

    private func updateReceiverAudio() {
        let nextMask = soundEnabled && !paused ? receiverMask : 0
        guard nextMask != playingMask else { return }
        playingMask = nextMask
        receiverSounds.forEach { $0.stop() }
        receiverSounds.removeAll()
        guard nextMask != 0 else { return }
        for band in 0..<2 where nextMask & (1 << band) != 0 {
            let wave = band == 0 ? (fmWave ?? generatedFM[band]) : generatedFM[band]
            guard let sound = NSSound(data: wave) else { continue }
            sound.volume = 0.65
            sound.loops = true
            receiverSounds.append(sound)
            sound.play()
        }
    }

    func togglePause() { if !resetting { write(paused ? "session resume" : "session pause") } }

    func releaseInputs() {
        for code in held.sorted() { key(code, down: false) }
        touch(nil)
    }

    func stop() {
        releaseInputs()
        write("session stop")
    }

    func reset() {
        guard !resetting else { return }
        stop()
        resetting = true
        status = "Restarting firmware"
        Task {
            let deadline = ContinuousClock.now + .seconds(8)
            while runnerIsActive && ContinuousClock.now < deadline {
                try? await Task.sleep(for: .milliseconds(50))
            }
            defer { resetting = false }
            guard !runnerIsActive else {
                failed = true
                status = "Firmware restart timed out"
                return
            }
            attachedPID = nil
            start()
        }
    }

    func showLog() {
        NSWorkspace.shared.open(directory.appendingPathComponent("ghidra.log"))
    }
}
