// Cross-language contract test: the browser parser must read the Go golden files.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { parseVideoMessage, codecString, RecVideoConfig, RecVideoFrame } from '../static/proto.js';

const golden = (n) => new Uint8Array(readFileSync(new URL(`../../testdata/golden/${n}`, import.meta.url)));
const wrap = (id, rec) => { const b = new Uint8Array(1 + id.length + rec.length); b[0] = id.length; b.set(new TextEncoder().encode(id), 1); b.set(rec, 1 + id.length); return b; };

test('parses golden video config', () => {
  const m = parseVideoMessage(wrap('abc123', golden('videoconfig.bin')));
  assert.equal(m.id, 'abc123');
  assert.equal(m.type, RecVideoConfig);
  assert.equal(m.width, 1280);
  assert.equal(m.height, 2770);
  assert.equal(codecString(m.avcc), 'avc1.64001f');
});

test('parses golden video frame', () => {
  const m = parseVideoMessage(wrap('d', golden('videoframe.bin')));
  assert.equal(m.type, RecVideoFrame);
  assert.equal(m.key, true);
  assert.equal(m.orientation, 6);
  assert.equal(m.timestamp, 1234567890123);
  assert.equal(m.data.length, 300);
  assert.equal(m.data[1], (1 * 7 + 3) & 0xff);
});

test('rejects malformed messages', () => {
  assert.equal(parseVideoMessage(new Uint8Array([])), null);
  assert.equal(parseVideoMessage(new Uint8Array([5, 1, 2])), null);
  assert.equal(parseVideoMessage(wrap('d', new Uint8Array([2, 0, 9, 0, 0, 0, 0, 0, 0, 0, 0, 1]))), null, 'bad orientation');
  assert.equal(parseVideoMessage(wrap('d', new Uint8Array([1, 1, 0, 0, 0, 1, 1]))), null, 'zero width');
  assert.equal(parseVideoMessage(wrap('d', new Uint8Array([9, 0]))), null, 'unknown type');
});
