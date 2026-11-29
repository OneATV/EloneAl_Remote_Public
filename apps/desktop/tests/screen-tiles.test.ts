import test from "node:test";
import assert from "node:assert/strict";
import { ScreenTileGuard } from "../src/media/screen-tiles.ts";

function packet(seq:number, reset=false, x=0, y=0, monitorId=1): Uint8Array {
  const bytes=new Uint8Array(39+12);
  const v=new DataView(bytes.buffer);
  v.setUint32(0,0x45525333);
  v.setBigUint64(4,BigInt(seq));
  v.setBigUint64(12,BigInt(seq)*1000n);
  v.setUint16(20,3840);
  v.setUint16(22,2160);
  v.setUint16(24,x);
  v.setUint16(26,y);
  v.setUint16(28,256);
  v.setUint16(30,256);
  v.setUint8(32,reset?1:0);
  v.setUint16(33,monitorId);
  v.setUint32(35,12);
  bytes.set([82,73,70,70,4,0,0,0,87,69,66,80],39);
  return bytes;
}
test("WebP tiles require first reset, ordered updates and UHD bounds",()=>{
  const guard=new ScreenTileGuard();
  assert.equal(guard.accept(packet(1)),null);
  assert.ok(guard.accept(packet(1,true)));
  assert.ok(guard.accept(packet(2,false,256,0)));
  assert.equal(guard.accept(packet(4)),null);
  assert.equal(guard.accept(packet(5)),null);
  assert.ok(guard.accept(packet(6,true)));
  // Same-resolution monitor changes require a new full-screen reset tile.
  assert.equal(guard.accept(packet(7,false,0,0,2)),null);
  assert.ok(guard.accept(packet(8,true,0,0,2)));
  assert.ok(guard.accept(packet(9,false,256,0,2)));
  const bad=packet(10,false,3800,0,2);
  assert.equal(guard.accept(bad),null);
  guard.close();
  assert.equal(guard.accept(packet(11)),null);
});
