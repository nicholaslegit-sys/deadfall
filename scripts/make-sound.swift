// Synthesizes Deadfall's "caught bait" sound: swift scripts/make-sound.swift Resources/Tripped.caf
//
// Gentle: soft bell strikes with no click, no harsh waveforms, a quiet peak and a long fade.
// Alarming: a falling tritone, struck twice, each note shimmering against a slightly sharp twin.
import AVFoundation

let out = URL(fileURLWithPath: CommandLine.arguments.dropFirst().first ?? "Resources/Tripped.caf")
let rate = 44_100.0
let length = 2.0
var samples = [Double](repeating: 0, count: Int(rate * length))

/// One soft bell strike: a sine with a few quiet, decaying overtones, plus a twin 4 Hz sharp that beats slowly against it.
func bell(at start: Double, _ freq: Double, gain: Double) {
    let partials: [(ratio: Double, amp: Double, decay: Double)] = [(1, 1, 0.55), (2, 0.25, 0.30), (2.76, 0.10, 0.20), (5.4, 0.03, 0.09)]
    let first = Int(start * rate)
    for i in first..<samples.count {
        let t = Double(i - first) / rate
        let attack = min(1, t / 0.008)          // 8 ms strike: soft, no click
        var v = 0.0
        for p in partials { v += p.amp * exp(-t / p.decay) * sin(2 * .pi * freq * p.ratio * t) }
        v += 0.35 * exp(-t / 0.55) * sin(2 * .pi * (freq + 4) * t)
        samples[i] += gain * attack * v
    }
}

let high = 880.0, low = 622.25                  // A5 falling to D#5, a tritone
bell(at: 0.00, high, gain: 0.80)
bell(at: 0.17, low, gain: 0.80)
bell(at: 0.52, high, gain: 0.90)
bell(at: 0.69, low, gain: 1.00)

// Quiet peak (-4 dBFS), and a fade over the last half second so it ends without a cut.
let peak = samples.map(abs).max()!
let fadeFrom = samples.count - Int(rate * 0.5)
for i in samples.indices {
    samples[i] *= 0.63 / peak
    if i >= fadeFrom { samples[i] *= Double(samples.count - i) / Double(samples.count - fadeFrom) }
}

let format = AVAudioFormat(standardFormatWithSampleRate: rate, channels: 1)!
let buffer = AVAudioPCMBuffer(pcmFormat: format, frameCapacity: AVAudioFrameCount(samples.count))!
buffer.frameLength = AVAudioFrameCount(samples.count)
for (i, s) in samples.enumerated() { buffer.floatChannelData![0][i] = Float(s) }

// 16-bit linear PCM in a CAF file: a format macOS notifications accept for custom sounds.
try? FileManager.default.removeItem(at: out)
let file = try AVAudioFile(forWriting: out, settings: [
    AVFormatIDKey: kAudioFormatLinearPCM, AVSampleRateKey: rate, AVNumberOfChannelsKey: 1,
    AVLinearPCMBitDepthKey: 16, AVLinearPCMIsFloatKey: false, AVLinearPCMIsBigEndianKey: false,
], commonFormat: .pcmFormatFloat32, interleaved: false)
try file.write(from: buffer)

let written = samples.map(abs).max()!
precondition(written <= 0.64 && abs(samples.first!) < 0.001 && abs(samples.last!) < 0.001, "no clipping, no click at either end")
print("Wrote \(out.path): \(length)s, peak \(String(format: "%.1f", 20 * log10(written))) dBFS")
