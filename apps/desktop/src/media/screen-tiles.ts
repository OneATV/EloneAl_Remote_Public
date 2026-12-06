/** Strict binary boundary for E2E-authenticated WebP and JPEG screen tiles.
 * Tauri owns the verified bytes and the session-scoped queue; no JavaScript
 * event can mint a tile or authorize desktop viewing.
 */
export interface ScreenTile {
  sequence: number;
  monitorId: number;
  timestampUs: number;
  screenWidth: number;
  screenHeight: number;
  x: number;
  y: number;
  width: number;
  height: number;
  reset: boolean;
  webp: Uint8Array;
  mimeType: "image/webp" | "image/jpeg";
}
const HEADER = 39;
const MAX_BYTES = 1024 * 1024;
const MAX_WIDTH = 3840;
const MAX_HEIGHT = 2160;
const MAX_TILE = 256;

export class ScreenTileGuard {
  private last = 0;
  private lastTimestamp = 0;
  private width = 0;
  private height = 0;
  private monitorId = 0;
  private synchronized = false;
  private closed = false;

  accept(bytes: Uint8Array): ScreenTile | null {
    if (this.closed || bytes.length < HEADER + 4 || bytes.length > HEADER + MAX_BYTES) return null;
    const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const marker = view.getUint32(0);
    if (marker !== 0x45525333 && marker !== 0x45525334) return null; // ERS3 WebP, ERS4 JPEG
    const mimeType = marker === 0x45525334 ? "image/jpeg" : "image/webp";
    const seqBig = view.getBigUint64(4);
    const stampBig = view.getBigUint64(12);
    if (seqBig === 0n || stampBig === 0n ||
      seqBig > BigInt(Number.MAX_SAFE_INTEGER) || stampBig > BigInt(Number.MAX_SAFE_INTEGER)) return null;
    const sequence = Number(seqBig);
    const timestampUs = Number(stampBig);
    const screenWidth = view.getUint16(20);
    const screenHeight = view.getUint16(22);
    const x = view.getUint16(24);
    const y = view.getUint16(26);
    const width = view.getUint16(28);
    const height = view.getUint16(30);
    const reset = view.getUint8(32) === 1;
    const monitorId = view.getUint16(33);
    const length = view.getUint32(35);
    if (monitorId === 0 || view.getUint8(32) > 1 || length < 12 || length > MAX_BYTES ||
      HEADER + length !== bytes.length ||
      screenWidth < 2 || screenWidth > MAX_WIDTH ||
      screenHeight < 2 || screenHeight > MAX_HEIGHT ||
      (screenWidth & 1) !== 0 || (screenHeight & 1) !== 0 ||
      width < 1 || width > MAX_TILE || height < 1 || height > MAX_TILE ||
      x + width > screenWidth || y + height > screenHeight ||
      (reset && (x !== 0 || y !== 0))) return null;
    const webp = bytes.subarray(HEADER);
    if(mimeType === "image/webp") {
      if(length < 12 || view.getUint32(HEADER, false) !== 0x52494646 ||
         view.getUint32(HEADER + 8, false) !== 0x57454250) return null;
    } else {
      if(length < 4 || webp[0] !== 0xff || webp[1] !== 0xd8 ||
         webp[2] !== 0xff || webp[length-2] !== 0xff || webp[length-1] !== 0xd9) return null;
    }
    if (!reset) {
      if (!this.synchronized || sequence !== this.last + 1 ||
          screenWidth !== this.width || screenHeight !== this.height ||
          monitorId !== this.monitorId ||
          timestampUs <= this.lastTimestamp) {
        this.synchronized = false;
        return null;
      }
    } else {
      if (this.last === 0 && sequence !== 1) return null;
      this.synchronized = true;
      this.width = screenWidth;
      this.height = screenHeight;
      this.monitorId = monitorId;
    }
    this.last = sequence;
    this.lastTimestamp = timestampUs;
    return {sequence,timestampUs,monitorId,screenWidth,screenHeight,x,y,width,height,reset,webp,mimeType};
  }
  invalidate(): void { this.synchronized = false; }
  close(): void { this.closed = true; this.synchronized = false; }
}
