import Foundation

enum WidebandReceiveFixture {
    enum Mode {
        case am
        case wideFM

        var outputRate: Int { self == .am ? 24_000 : 48_000 }
        var audioCutoff: Double { self == .am ? 4_500 : 15_000 }

        func accepts(sampleRate: Int) -> Bool {
            self == .am ? sampleRate == 48_000 : sampleRate == 240_000 || sampleRate == 480_000
        }
    }

    enum Receiver { case a, b }

    enum Band {
        case mediumWaveAM, shortwaveAM, airbandAM, broadcastFM

        var mode: Mode { self == .broadcastFM ? .wideFM : .am }

        func accepts(_ receiver: Receiver, frequencyHz: Int) -> Bool {
            switch self {
            case .mediumWaveAM: return receiver == .a && (520_000...1_710_000).contains(frequencyHz)
            case .shortwaveAM: return receiver == .a && (1_800_000...30_000_000).contains(frequencyHz)
            case .airbandAM: return (108_000_000...136_995_000).contains(frequencyHz)
            case .broadcastFM: return receiver == .a && (76_000_000...108_000_000).contains(frequencyHz)
            }
        }
    }

    enum InputError: Error {
        case invalidSampleRate
        case invalidLength
        case unsupportedChannel
        case awaitingReadiness
    }

    static func wave(fromIQ data: Data, sampleRate: Int, band: Band, receiver: Receiver,
                     frequencyHz: Int, ready: Bool) throws -> Data {
        guard band.accepts(receiver, frequencyHz: frequencyHz) else { throw InputError.unsupportedChannel }
        guard ready else { throw InputError.awaitingReadiness }
        return try wave(fromIQ: data, sampleRate: sampleRate, mode: band.mode)
    }

    static func wave(fromIQ data: Data, sampleRate: Int, mode: Mode) throws -> Data {
        guard mode.accepts(sampleRate: sampleRate) else { throw InputError.invalidSampleRate }
        guard data.count.isMultiple(of: 4), (8...(60 * sampleRate * 4)).contains(data.count) else {
            throw InputError.invalidLength
        }
        let stride = sampleRate / mode.outputRate
        var pcm = [Int16]()
        pcm.reserveCapacity(data.count / (4 * stride))
        var demodulator = Demodulator(mode: mode, sampleRate: sampleRate)
        data.withUnsafeBytes { input in
            for frame in 0..<(data.count / 4) {
                let i = Int16(littleEndian: input.loadUnaligned(fromByteOffset: frame * 4, as: Int16.self))
                let q = Int16(littleEndian: input.loadUnaligned(fromByteOffset: frame * 4 + 2, as: Int16.self))
                let audio = demodulator.sample(i: Double(i), q: Double(q))
                if frame % stride == stride - 1 {
                    pcm.append(Int16(max(-1, min(1, audio)) * 16_000))
                }
            }
        }
        return FMReceiver.wave(pcm, sampleRate: mode.outputRate)
    }

    private struct Demodulator {
        let mode: Mode
        let centerCoefficient: Double
        let deemphasisCoefficient: Double
        let discriminatorScale: Double
        var stageOne: LowPass
        var stageTwo: LowPass
        var previousI = 0.0
        var previousQ = 0.0
        var center: Double?
        var deemphasized = 0.0

        init(mode: Mode, sampleRate: Int) {
            self.mode = mode
            let rate = Double(sampleRate)
            centerCoefficient = 1 - exp(-2 * Double.pi * 35 / rate)
            deemphasisCoefficient = 1 - exp(-1 / (0.000075 * rate))
            discriminatorScale = rate / (2 * Double.pi * 75_000)
            stageOne = LowPass(rate: rate, cutoff: mode.audioCutoff, quality: 0.541196)
            stageTwo = LowPass(rate: rate, cutoff: mode.audioCutoff, quality: 1.306563)
        }

        mutating func sample(i: Double, q: Double) -> Double {
            let baseband: Double
            switch mode {
            case .am:
                baseband = hypot(i, q) / 16_384
            case .wideFM:
                let cross = q * previousI - i * previousQ
                let dot = i * previousI + q * previousQ
                baseband = atan2(cross, dot) * discriminatorScale
                previousI = i
                previousQ = q
            }
            let mean = center ?? baseband
            let dcRemoved = baseband - mean
            center = mean + centerCoefficient * dcRemoved
            deemphasized += deemphasisCoefficient * (dcRemoved - deemphasized)
            return stageTwo.sample(stageOne.sample(mode == .am ? dcRemoved : deemphasized))
        }
    }

    private struct LowPass {
        let b0: Double
        let b1: Double
        let a1: Double
        let a2: Double
        var delayOne = 0.0
        var delayTwo = 0.0

        init(rate: Double, cutoff: Double, quality: Double) {
            let angle = 2 * Double.pi * cutoff / rate
            let cosine = cos(angle)
            let alpha = sin(angle) / (2 * quality)
            b0 = (1 - cosine) / (2 * (1 + alpha))
            b1 = 2 * b0
            a1 = -2 * cosine / (1 + alpha)
            a2 = (1 - alpha) / (1 + alpha)
        }

        mutating func sample(_ input: Double) -> Double {
            let output = input * b0 + delayOne
            delayOne = input * b1 - output * a1 + delayTwo
            delayTwo = input * b0 - output * a2
            return output
        }
    }
}
