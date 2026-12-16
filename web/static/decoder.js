// Hardware H.264 decoding with WebCodecs and rendering to a canvas.
import { codecString, rotationFor } from './proto.js';

export class StreamDecoder {
  constructor(canvas, { onFirstFrame, requestKeyframe }) {
    this.canvas = canvas;
    this.ctx = canvas.getContext('2d', { alpha: false, desynchronized: true });
    this.onFirstFrame = onFirstFrame;
    this.requestKeyframe = requestKeyframe;
    this.decoder = null;
    this.config = null;
    this.waitKey = true;
    this.frames = 0;
    this.bytes = 0;
    this.live = false;
  }

  static supported() {
    return typeof window.VideoDecoder === 'function';
  }

  async configure(cfg) {
    const same = this.config && this.config.avcc.length === cfg.avcc.length &&
      this.config.avcc.every((b, i) => b === cfg.avcc[i]);
    if (same && this.decoder && this.decoder.state === 'configured') return;
    this.close();
    const config = {
      codec: codecString(cfg.avcc),
      description: cfg.avcc,
      optimizeForLatency: true,
      hardwareAcceleration: 'no-preference',
    };
    const support = await VideoDecoder.isConfigSupported(config);
    if (!support.supported) throw new Error(`Der Browser kann ${config.codec} nicht dekodieren.`);
    this.config = cfg;
    this.decoder = new VideoDecoder({
      output: (frame) => this.draw(frame),
      error: () => this.recover(),
    });
    this.decoder.configure(config);
    this.waitKey = true;
  }

  frame(f) {
    this.bytes += f.data.length;
    if (!this.decoder || this.decoder.state !== 'configured') return;
    if (this.waitKey && !f.key) return;
    // A decoder that falls behind adds latency; skip to the next keyframe.
    if (this.decoder.decodeQueueSize > 4 && !f.key) {
      this.waitKey = true;
      this.requestKeyframe();
      return;
    }
    this.waitKey = false;
    this.orientation = f.orientation;
    try {
      this.decoder.decode(new EncodedVideoChunk({
        type: f.key ? 'key' : 'delta', timestamp: f.timestamp, data: f.data,
      }));
    } catch {
      this.recover();
    }
  }

  draw(frame) {
    try {
      const rot = rotationFor(this.orientation || 1);
      const w = frame.displayWidth, h = frame.displayHeight;
      const [cw, ch] = rot % 180 === 0 ? [w, h] : [h, w];
      if (this.canvas.width !== cw || this.canvas.height !== ch) {
        this.canvas.width = cw;
        this.canvas.height = ch;
      }
      const c = this.ctx;
      c.save();
      c.translate(cw / 2, ch / 2);
      c.rotate((rot * Math.PI) / 180);
      c.drawImage(frame, -w / 2, -h / 2, w, h);
      c.restore();
      this.frames++;
      if (!this.live) {
        this.live = true;
        this.onFirstFrame();
      }
    } finally {
      frame.close();
    }
  }

  recover() {
    const cfg = this.config;
    this.close();
    if (cfg) this.configure(cfg).catch(() => {});
    this.requestKeyframe();
  }

  takeStats() {
    const s = { frames: this.frames, bytes: this.bytes };
    this.frames = 0;
    this.bytes = 0;
    return s;
  }

  close() {
    if (this.decoder && this.decoder.state !== 'closed') this.decoder.close();
    this.decoder = null;
    this.config = null;
    this.waitKey = true;
  }

  stop() {
    this.close();
    this.live = false;
  }
}
