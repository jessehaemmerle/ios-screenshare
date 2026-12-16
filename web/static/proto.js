// Parser for the viewer's local video messages:
//   u8 idLen | id (ASCII) | ScreenBridge record (see docs/PROTOCOL.md)
// Input comes from our own loopback server, but is parsed defensively anyway.

export const RecVideoConfig = 1;
export const RecVideoFrame = 2;

const ascii = new TextDecoder('ascii');

export function parseVideoMessage(buf) {
  if (!(buf instanceof Uint8Array) || buf.length < 2) return null;
  const idLen = buf[0];
  if (buf.length < 1 + idLen + 1) return null;
  const id = ascii.decode(buf.subarray(1, 1 + idLen));
  const rec = buf.subarray(1 + idLen);
  const view = new DataView(rec.buffer, rec.byteOffset, rec.byteLength);
  switch (rec[0]) {
    case RecVideoConfig: {
      if (rec.length < 7 || rec[1] !== 1) return null;
      const width = view.getUint16(2), height = view.getUint16(4);
      if (!width || !height) return null;
      return { id, type: RecVideoConfig, width, height, avcc: rec.slice(6) };
    }
    case RecVideoFrame: {
      if (rec.length < 12 || (rec[1] & ~1) !== 0) return null;
      const orientation = rec[2];
      if (orientation < 1 || orientation > 8) return null;
      return {
        id, type: RecVideoFrame, key: (rec[1] & 1) === 1, orientation,
        timestamp: Number(view.getBigUint64(3)), data: rec.subarray(11),
      };
    }
    default:
      return null;
  }
}

// RFC 6381 codec string from an avcC record: avc1.PPCCLL.
export function codecString(avcc) {
  const hex = (b) => b.toString(16).padStart(2, '0');
  return `avc1.${hex(avcc[1])}${hex(avcc[2])}${hex(avcc[3])}`;
}

// Rotation (degrees clockwise) for a CGImagePropertyOrientation value.
export function rotationFor(orientation) {
  switch (orientation) {
    case 3: case 4: return 180;
    case 6: case 5: return 90;
    case 8: case 7: return 270;
    default: return 0;
  }
}
