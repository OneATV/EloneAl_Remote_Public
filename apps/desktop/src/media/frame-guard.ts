/**
 * 23.084 view-only frame presentation checks.
 *
 * This is NOT an E2E authentication/authorization mechanism. The native
 * producer does not exist yet. Until G0 admission, no production path can
 * instantiate a verified view session or deliver bytes to this guard.
 *
 * A future native, independently verified E2E media pipeline must first
 * establish the peer identity and view capability. This object only
 * rejects malformed, mismatched, oversized and replayed *presentation*
 * frames before they can reach the canvas.
 */
export const MAX_FRAME_WIDTH = 1920;
export const MAX_FRAME_HEIGHT = 1080;
export const MAX_FRAME_BYTES = MAX_FRAME_WIDTH * MAX_FRAME_HEIGHT * 4;

export interface ViewContext {
  readonly requestId: string;
  readonly senderId: string;
  readonly viewerId: string;
}

export interface RenderedFrame {
  readonly width: number;
  readonly height: number;
  readonly sequence: number;
  readonly rgba: Uint8ClampedArray;
}

export interface ViewFrameGuard {
  accept(frame: unknown): RenderedFrame | null;
  close(): void;
}

const REQUEST_ID = /^[0-9a-f]{64}$/;
const DEVICE_ID = /^[1-9][0-9]{8}$/;

function fields(value: unknown): Record<string, unknown> | null {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return null;
  return value as Record<string, unknown>;
}

/** Presentation validation only. Native E2E permission is a prerequisite. */
export function createFrameGuard(context: ViewContext): ViewFrameGuard {
  if (!REQUEST_ID.test(context.requestId)
    || !DEVICE_ID.test(context.senderId)
    || !DEVICE_ID.test(context.viewerId)
    || context.senderId === context.viewerId) {
    throw new Error("Invalid expected view-only session context");
  }

  let lastSequence = 0;
  let closed = false;
  return {
    accept(input: unknown): RenderedFrame | null {
      if (closed) return null;
      const frame = fields(input);
      if (frame === null) return null;
      if (frame.requestId !== context.requestId
        || frame.senderId !== context.senderId
        || frame.viewerId !== context.viewerId) return null;

      const { width, height, sequence, rgba } = frame;
      if (!Number.isSafeInteger(sequence) || typeof sequence !== "number"
        || sequence <= lastSequence || sequence <= 0) return null;
      if (!Number.isInteger(width) || !Number.isInteger(height)
        || typeof width !== "number" || typeof height !== "number"
        || width < 1 || height < 1
        || width > MAX_FRAME_WIDTH || height > MAX_FRAME_HEIGHT) return null;

      const expectedBytes = width * height * 4;
      if (expectedBytes > MAX_FRAME_BYTES
        || !(rgba instanceof Uint8Array)
        || rgba.byteLength !== expectedBytes) return null;

      // Don't retain a sender-owned mutable buffer across asynchronous UI
      // painting. Clone only after all dimensions/identity/bounds checks.
      const pixels = new Uint8ClampedArray(expectedBytes);
      pixels.set(rgba);
      lastSequence = sequence;
      return { width, height, sequence, rgba: pixels };
    },
    close(): void {
      closed = true;
      lastSequence = 0;
    },
  };
}
