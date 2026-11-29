/** Physical-key scan codes for Windows SendInput and resolution-neutral
 * CSS-pointer mapping. No constant is tied to the remote screen resolution.
 * The caller supplies the actual canvas bitmap dimensions from DXGI.
 */
export interface RemotePoint {
  x:number; y:number; screenWidth:number; screenHeight:number;
}
export interface RemoteInput extends RemotePoint {
  kind:number; code:number; flags:number; value:number;
  monitorId:number;
}
export function mapCanvasPoint(canvas:HTMLCanvasElement,clientX:number,clientY:number,
  clamp=false):RemotePoint|null{
  const r=canvas.getBoundingClientRect();
  if (!r.width || !r.height || canvas.width<2 || canvas.height<2 ||
      !Number.isFinite(clientX) || !Number.isFinite(clientY)) return null;
  if (!clamp && (clientX<r.left || clientX>=r.right ||
                  clientY<r.top || clientY>=r.bottom)) return null;
  const x=Math.max(0,Math.min(canvas.width-1,
    Math.floor((clientX-r.left)*canvas.width/r.width)));
  const y=Math.max(0,Math.min(canvas.height-1,
    Math.floor((clientY-r.top)*canvas.height/r.height)));
  return {x,y,screenWidth:canvas.width,screenHeight:canvas.height};
}

// Set-1 physical scancodes, with E0 extended prefix where applicable.
// The remote Windows keyboard layout determines resulting characters.
const SCAN:Record<string,number> = {
  Escape:0x01,Digit1:0x02,Digit2:0x03,Digit3:0x04,Digit4:0x05,
  Digit5:0x06,Digit6:0x07,Digit7:0x08,Digit8:0x09,Digit9:0x0a,
  Digit0:0x0b,Minus:0x0c,Equal:0x0d,Backspace:0x0e,
  Tab:0x0f,KeyQ:0x10,KeyW:0x11,KeyE:0x12,KeyR:0x13,KeyT:0x14,
  KeyY:0x15,KeyU:0x16,KeyI:0x17,KeyO:0x18,KeyP:0x19,
  BracketLeft:0x1a,BracketRight:0x1b,Enter:0x1c,ControlLeft:0x1d,
  KeyA:0x1e,KeyS:0x1f,KeyD:0x20,KeyF:0x21,KeyG:0x22,KeyH:0x23,
  KeyJ:0x24,KeyK:0x25,KeyL:0x26,Semicolon:0x27,Quote:0x28,
  Backquote:0x29,ShiftLeft:0x2a,Backslash:0x2b,KeyZ:0x2c,
  KeyX:0x2d,KeyC:0x2e,KeyV:0x2f,KeyB:0x30,KeyN:0x31,
  KeyM:0x32,Comma:0x33,Period:0x34,Slash:0x35,ShiftRight:0x36,
  NumpadMultiply:0x37,AltLeft:0x38,Space:0x39,CapsLock:0x3a,
  F1:0x3b,F2:0x3c,F3:0x3d,F4:0x3e,F5:0x3f,F6:0x40,
  F7:0x41,F8:0x42,F9:0x43,F10:0x44,NumLock:0x45,
  ScrollLock:0x46,Numpad7:0x47,Numpad8:0x48,Numpad9:0x49,
  NumpadSubtract:0x4a,Numpad4:0x4b,Numpad5:0x4c,Numpad6:0x4d,
  NumpadAdd:0x4e,Numpad1:0x4f,Numpad2:0x50,Numpad3:0x51,
  Numpad0:0x52,NumpadDecimal:0x53,F11:0x57,F12:0x58,
  NumpadEnter:0x1c,ControlRight:0x1d,NumpadDivide:0x35,
  AltRight:0x38,Home:0x47,ArrowUp:0x48,PageUp:0x49,
  ArrowLeft:0x4b,ArrowRight:0x4d,End:0x4f,ArrowDown:0x50,
  PageDown:0x51,Insert:0x52,Delete:0x53,MetaLeft:0x5b,MetaRight:0x5c,
};
const EXTENDED=new Set([
  "ControlRight","AltRight","NumpadEnter","NumpadDivide",
  "Home","ArrowUp","PageUp","ArrowLeft","ArrowRight","End",
  "ArrowDown","PageDown","Insert","Delete","MetaLeft","MetaRight",
]);
export function scanCode(code:string):{code:number,extended:boolean}|null{
  const scan=SCAN[code];
  return scan===undefined?null:{code:scan,extended:EXTENDED.has(code)};
}
export function wheelDelta(delta:number,mode:number):number {
  const multiplier=mode===1?40:mode===2?600:1.2;
  const amount=Math.round(-delta*multiplier);
  return Math.max(-32768,Math.min(32767,amount));
}
