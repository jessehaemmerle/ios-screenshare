import CoreMedia
import CoreVideo
import ScreenBridgeKit
import VideoToolbox

/// Encoder settings, adjustable by the viewer within safe bounds.
struct EncoderSettings: Equatable {
    var maxDimension = 1280
    var fps = 30
    var kbps = 3000

    mutating func apply(_ c: Control) {
        if let d = c.maxDim { maxDimension = min(max(d, 240), 2560) }
        if let f = c.fps { fps = min(max(f, 1), 60) }
        if let k = c.kbps { kbps = min(max(k, 100), 20_000) }
    }
}

/// Hardware H.264 encoder: scales ReplayKit frames with VTPixelTransferSession
/// and encodes with a low-latency VTCompressionSession (no B-frames).
/// Confined to the queue passed in; output is delivered on that queue.
final class H264Encoder {
    var onConfig: ((VideoConfig) -> Void)?
    var onFrame: ((VideoFrame) -> Void)?

    private let queue: DispatchQueue
    private(set) var settings: EncoderSettings
    private var session: VTCompressionSession?
    private var transfer: VTPixelTransferSession?
    private var pool: CVPixelBufferPool?
    private var size: (width: Int32, height: Int32) = (0, 0)
    private var sourceSize: (Int, Int) = (0, 0)
    private var lastAvcC: [UInt8] = []
    private var lastScaled: CVPixelBuffer?
    private var lastOrientation: UInt8 = 1
    private var forceKey = true

    init(settings: EncoderSettings, queue: DispatchQueue) {
        self.settings = settings
        self.queue = queue
    }

    func update(_ s: EncoderSettings) {
        guard s != settings else { return }
        settings = s
        teardown() // rebuilt with the new size/rate on the next frame
    }

    /// Requests an IDR frame. If the screen is static (ReplayKit sends no new
    /// frames), the last frame is re-encoded so a new viewer gets a picture.
    func requestKeyframe() {
        forceKey = true
        lastAvcC = [] // resend config with the keyframe
        if let last = lastScaled { encodeScaled(last, orientation: lastOrientation) }
    }

    func encode(_ pixelBuffer: CVPixelBuffer, orientation: UInt8) {
        let w = CVPixelBufferGetWidth(pixelBuffer), h = CVPixelBufferGetHeight(pixelBuffer)
        if session == nil || (w, h) != sourceSize {
            guard setup(sourceWidth: w, sourceHeight: h, format: CVPixelBufferGetPixelFormatType(pixelBuffer)) else { return }
        }
        guard let transfer, let pool else { return }
        var out: CVPixelBuffer?
        guard CVPixelBufferPoolCreatePixelBuffer(nil, pool, &out) == kCVReturnSuccess, let scaled = out,
              VTPixelTransferSessionTransferImage(transfer, from: pixelBuffer, to: scaled) == noErr else { return }
        lastScaled = scaled
        lastOrientation = orientation
        encodeScaled(scaled, orientation: orientation)
    }

    private func encodeScaled(_ buffer: CVPixelBuffer, orientation: UInt8) {
        guard let session else { return }
        let pts = CMClockGetTime(CMClockGetHostTimeClock())
        var props: CFDictionary?
        if forceKey {
            props = [kVTEncodeFrameOptionKey_ForceKeyFrame: kCFBooleanTrue] as CFDictionary
            forceKey = false
        }
        VTCompressionSessionEncodeFrame(session, imageBuffer: buffer, presentationTimeStamp: pts, duration: .invalid,
                                        frameProperties: props, infoFlagsOut: nil) { [weak self] status, _, sample in
            guard status == noErr, let sample else { return }
            self?.queue.async { self?.emit(sample, orientation: orientation) }
        }
    }

    private func emit(_ sample: CMSampleBuffer, orientation: UInt8) {
        guard let fmt = CMSampleBufferGetFormatDescription(sample), let block = CMSampleBufferGetDataBuffer(sample) else { return }
        let attachments = CMSampleBufferGetSampleAttachmentsArray(sample, createIfNecessary: false) as? [[CFString: Any]]
        let isKey = !(attachments?.first?[kCMSampleAttachmentKey_NotSync] as? Bool ?? false)
        if isKey, let avcC = Self.avcC(fmt), avcC != lastAvcC {
            lastAvcC = avcC
            onConfig?(VideoConfig(width: UInt16(size.width), height: UInt16(size.height), avcC: avcC))
        }
        let length = CMBlockBufferGetDataLength(block)
        var data = [UInt8](repeating: 0, count: length)
        guard CMBlockBufferCopyDataBytes(block, atOffset: 0, dataLength: length, destination: &data) == noErr else { return }
        let pts = CMSampleBufferGetPresentationTimeStamp(sample)
        let micros = UInt64(max(0, CMTimeGetSeconds(pts)) * 1_000_000)
        onFrame?(VideoFrame(isKey: isKey, orientation: orientation, timestampMicros: micros, data: data))
    }

    static func avcC(_ fmt: CMFormatDescription) -> [UInt8]? {
        guard let atoms = CMFormatDescriptionGetExtension(fmt, extensionKey: kCMFormatDescriptionExtension_SampleDescriptionExtensionAtoms) as? [String: Any],
              let data = atoms["avcC"] as? Data else { return nil }
        return [UInt8](data)
    }

    private func setup(sourceWidth: Int, sourceHeight: Int, format: OSType) -> Bool {
        teardown()
        sourceSize = (sourceWidth, sourceHeight)
        let scale = min(1, Double(settings.maxDimension) / Double(max(sourceWidth, sourceHeight)))
        let w = Int32(Double(sourceWidth) * scale) & ~1, h = Int32(Double(sourceHeight) * scale) & ~1
        size = (w, h)

        let attrs: [CFString: Any] = [
            kCVPixelBufferPixelFormatTypeKey: format,
            kCVPixelBufferWidthKey: w, kCVPixelBufferHeightKey: h,
            kCVPixelBufferIOSurfacePropertiesKey: [CFString: Any](),
        ]
        guard CVPixelBufferPoolCreate(nil, [kCVPixelBufferPoolMinimumBufferCountKey: 3] as CFDictionary,
                                      attrs as CFDictionary, &pool) == kCVReturnSuccess else { return false }
        guard VTPixelTransferSessionCreate(allocator: nil, pixelTransferSessionOut: &transfer) == noErr, let transfer else { return false }
        VTSessionSetProperty(transfer, key: kVTPixelTransferPropertyKey_ScalingMode, value: kVTScalingMode_Normal)

        var s: VTCompressionSession?
        guard VTCompressionSessionCreate(allocator: nil, width: w, height: h, codecType: kCMVideoCodecType_H264,
                                         encoderSpecification: nil, imageBufferAttributes: nil, compressedDataAllocator: nil,
                                         outputCallback: nil, refcon: nil, compressionSessionOut: &s) == noErr, let s else { return false }
        let bytesPerSecond = settings.kbps * 1000 / 8
        let props: [CFString: Any] = [
            kVTCompressionPropertyKey_RealTime: true,
            kVTCompressionPropertyKey_ProfileLevel: kVTProfileLevel_H264_High_AutoLevel,
            kVTCompressionPropertyKey_AllowFrameReordering: false,
            kVTCompressionPropertyKey_AverageBitRate: settings.kbps * 1000,
            kVTCompressionPropertyKey_DataRateLimits: [bytesPerSecond * 3 / 2, 1] as CFArray,
            kVTCompressionPropertyKey_ExpectedFrameRate: settings.fps,
            kVTCompressionPropertyKey_MaxKeyFrameInterval: settings.fps * 4,
            kVTCompressionPropertyKey_MaxKeyFrameIntervalDuration: 4,
        ]
        for (k, v) in props { VTSessionSetProperty(s, key: k, value: v as CFTypeRef) }
        VTCompressionSessionPrepareToEncodeFrames(s)
        session = s
        forceKey = true
        lastAvcC = []
        return true
    }

    func teardown() {
        if let session {
            VTCompressionSessionCompleteFrames(session, untilPresentationTimeStamp: .invalid)
            VTCompressionSessionInvalidate(session)
        }
        if let transfer { VTPixelTransferSessionInvalidate(transfer) }
        session = nil
        transfer = nil
        pool = nil
        lastScaled = nil
        sourceSize = (0, 0)
    }
}
