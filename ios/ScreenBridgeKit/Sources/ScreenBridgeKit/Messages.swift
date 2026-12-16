import Foundation

/// Protocol limits shared with the Go implementation (internal/proto).
public enum Limits {
    public static let maxNoiseMessage = 65_535
    public static let maxChunkPlaintext = maxNoiseMessage - 16
    public static let maxChunkPayload = maxChunkPlaintext - 1
    public static let maxRecord = 8 << 20
    public static let maxControl = 16 << 10
}

/// First byte of every relay binary message.
public enum EnvelopeKind: UInt8 {
    case sessionHS1 = 0x01
    case sessionHS2 = 0x02
    case pairHS1 = 0x11
    case pairHS2 = 0x12
    case transport = 0x20
}

/// Noise mode bound into the prologue.
public enum NoiseMode: UInt8 {
    case session = 0x01
    case pairing = 0x02
}

/// First byte of a reassembled record.
public enum RecordType: UInt8 {
    case videoConfig = 0x01
    case videoFrame = 0x02
    case control = 0x03
}

public enum WireError: Error, Equatable {
    case malformed(String)
}

private func appendBE<T: FixedWidthInteger>(_ v: T, to out: inout [UInt8]) {
    withUnsafeBytes(of: v.bigEndian) { out.append(contentsOf: $0) }
}

/// Decoder configuration (avcC) for an H.264 stream.
public struct VideoConfig: Equatable {
    public var width: UInt16
    public var height: UInt16
    public var avcC: [UInt8]

    public init(width: UInt16, height: UInt16, avcC: [UInt8]) {
        self.width = width
        self.height = height
        self.avcC = avcC
    }

    /// type | codec(1=H.264) | width u16 | height u16 | avcC
    public func marshal() -> [UInt8] {
        var out: [UInt8] = [RecordType.videoConfig.rawValue, 1]
        appendBE(width, to: &out)
        appendBE(height, to: &out)
        return out + avcC
    }
}

/// One encoded access unit in AVCC (length-prefixed) format.
public struct VideoFrame: Equatable {
    public var isKey: Bool
    public var orientation: UInt8 // CGImagePropertyOrientation 1…8
    public var timestampMicros: UInt64
    public var data: [UInt8]

    public init(isKey: Bool, orientation: UInt8, timestampMicros: UInt64, data: [UInt8]) {
        self.isKey = isKey
        self.orientation = orientation
        self.timestampMicros = timestampMicros
        self.data = data
    }

    /// type | flags | orientation | timestamp u64 | data
    public func marshal() -> [UInt8] {
        var out: [UInt8] = [RecordType.videoFrame.rawValue, isKey ? 1 : 0, orientation]
        out.reserveCapacity(11 + data.count)
        appendBE(timestampMicros, to: &out)
        return out + data
    }
}

/// Small JSON command or status message.
public struct Control: Codable, Equatable {
    public var t: String
    public var id: UInt64?
    public var maxDim: Int?
    public var fps: Int?
    public var kbps: Int?
    public var name: String?
    public var model: String?
    public var os: String?
    public var reason: String?

    public init(t: String, id: UInt64? = nil, maxDim: Int? = nil, fps: Int? = nil, kbps: Int? = nil,
                name: String? = nil, model: String? = nil, os: String? = nil, reason: String? = nil) {
        self.t = t
        self.id = id
        self.maxDim = maxDim
        self.fps = fps
        self.kbps = kbps
        self.name = name
        self.model = model
        self.os = os
        self.reason = reason
    }

    public func marshal() throws -> [UInt8] {
        let json = try JSONEncoder().encode(self)
        guard json.count <= Limits.maxControl else { throw WireError.malformed("control too large") }
        return [RecordType.control.rawValue] + [UInt8](json)
    }

    public static func parse(_ rec: [UInt8]) throws -> Control {
        guard rec.count >= 2, rec[0] == RecordType.control.rawValue else { throw WireError.malformed("not a control") }
        guard rec.count - 1 <= Limits.maxControl else { throw WireError.malformed("control too large") }
        guard let c = try? JSONDecoder().decode(Control.self, from: Data(rec[1...])), !c.t.isEmpty else {
            throw WireError.malformed("bad control JSON")
        }
        return c
    }
}

public let chunkFinal: UInt8 = 0x01

/// Splits a record into transport plaintexts: flags | payload.
public func splitRecord(_ rec: [UInt8]) -> [[UInt8]] {
    let n = max(1, (rec.count + Limits.maxChunkPayload - 1) / Limits.maxChunkPayload)
    return (0..<n).map { i in
        let start = i * Limits.maxChunkPayload
        let end = min(start + Limits.maxChunkPayload, rec.count)
        return [i == n - 1 ? chunkFinal : 0] + rec[start..<end]
    }
}

/// Joins chunks into records with an upper size bound.
public struct Reassembler {
    private let maxRecord: Int
    private var buf: [UInt8] = []

    public init(maxRecord: Int = Limits.maxRecord) { self.maxRecord = maxRecord }

    /// Returns the record when the final chunk arrives, nil otherwise.
    public mutating func add(_ chunk: [UInt8]) throws -> [UInt8]? {
        guard !chunk.isEmpty, chunk.count <= Limits.maxChunkPlaintext else {
            buf = []
            throw WireError.malformed("bad chunk size")
        }
        let flags = chunk[0]
        guard flags & ~chunkFinal == 0 else {
            buf = []
            throw WireError.malformed("reserved bits")
        }
        guard buf.count + chunk.count - 1 <= maxRecord else {
            buf = []
            throw WireError.malformed("record too large")
        }
        buf.append(contentsOf: chunk[1...])
        guard flags & chunkFinal != 0 else { return nil }
        let rec = buf
        buf = []
        guard !rec.isEmpty else { throw WireError.malformed("empty record") }
        return rec
    }
}
