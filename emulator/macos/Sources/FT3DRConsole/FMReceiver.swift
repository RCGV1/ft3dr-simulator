import Foundation

enum FMReceiver {
    static let inputRate = 48_000
    static let outputRate = 24_000
    static let maxBytes = 60 * inputRate * 4
    static let deviation = 5_000.0

    enum InputError: LocalizedError {
        case invalidLength

        var errorDescription: String? {
            "Choose up to 60 seconds of 48 kHz, signed 16-bit little-endian I/Q with interleaved I and Q samples."
        }
    }

    static func wave(fromIQ data: Data) throws -> Data {
        guard (8...maxBytes).contains(data.count), data.count.isMultiple(of: 4) else {
            throw InputError.invalidLength
        }
        var discriminator = Discriminator()
        var pcm = [Int16]()
        pcm.reserveCapacity(data.count / 8)
        data.withUnsafeBytes { samples in
            for offset in stride(from: 0, to: samples.count, by: 4) {
                let i = Int16(littleEndian: samples.loadUnaligned(fromByteOffset: offset, as: Int16.self))
                let q = Int16(littleEndian: samples.loadUnaligned(fromByteOffset: offset + 2, as: Int16.self))
                if let value = discriminator.sample(i: Double(i), q: Double(q)) { pcm.append(value) }
            }
        }
        return wave(pcm)
    }

    static func testCarrier(frequency: Double) -> Data {
        var discriminator = Discriminator()
        var pcm = [Int16]()
        var phase = 0.0
        for index in 0..<inputRate {
            let audioPhase = 2 * Double.pi * frequency * Double(index) / Double(inputRate)
            phase += 2 * Double.pi * deviation / Double(inputRate) * 0.45 * sin(audioPhase)
            if let value = discriminator.sample(i: cos(phase) * 16_000, q: sin(phase) * 16_000) {
                pcm.append(value)
            }
        }
        return wave(pcm)
    }

    static func wave(_ pcm: [Int16], sampleRate: Int = outputRate) -> Data {
        var result = Data()
        func append<T: FixedWidthInteger>(_ value: T) {
            var littleEndian = value.littleEndian
            withUnsafeBytes(of: &littleEndian) { result.append(contentsOf: $0) }
        }
        let size = UInt32(pcm.count * 2)
        result.append(contentsOf: "RIFF".utf8)
        append(36 + size)
        result.append(contentsOf: "WAVEfmt ".utf8)
        append(UInt32(16))
        append(UInt16(1))
        append(UInt16(1))
        append(UInt32(sampleRate))
        append(UInt32(sampleRate * 2))
        append(UInt16(2))
        append(UInt16(16))
        result.append(contentsOf: "data".utf8)
        append(size)
        for sample in pcm { append(sample) }
        return result
    }

    private struct Discriminator {
        // Single centered channel. Limit the I/Q bandwidth before taking the phase difference.
        private static let channel = coefficient(8_500)
        private static let dc = coefficient(180)
        private static let voice = coefficient(3_000)
        private static let emphasis = 1 - exp(-1 / (0.000075 * Double(inputRate)))
        private static let scale = Double(inputRate) / (2 * Double.pi * deviation)

        private var channelI = 0.0
        private var channelQ = 0.0
        private var previousI = 0.0
        private var previousQ = 0.0
        private var center = 0.0
        private var deemphasized = 0.0
        private var voiceA = 0.0
        private var voiceB = 0.0
        private var emit = false

        private static func coefficient(_ frequency: Double) -> Double {
            1 - exp(-2 * Double.pi * frequency / Double(inputRate))
        }

        mutating func sample(i: Double, q: Double) -> Int16? {
            channelI += Self.channel * (i - channelI)
            channelQ += Self.channel * (q - channelQ)
            let real = channelI * previousI + channelQ * previousQ
            let imaginary = channelQ * previousI - channelI * previousQ
            let discriminated = atan2(imaginary, real) * Self.scale
            previousI = channelI
            previousQ = channelQ

            center += Self.dc * (discriminated - center)
            deemphasized += Self.emphasis * (discriminated - center - deemphasized)
            voiceA += Self.voice * (deemphasized - voiceA)
            voiceB += Self.voice * (voiceA - voiceB)
            emit.toggle()
            return emit ? nil : Int16(max(-1, min(1, voiceB)) * 8_000)
        }
    }
}
