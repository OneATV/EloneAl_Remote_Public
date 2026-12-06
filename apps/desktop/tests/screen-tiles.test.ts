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

test("JPEG ERS4 tiles are accepted, malformed codecs and sequences are rejected",()=>{
  const jpeg=(seq:number,reset:boolean):Uint8Array=>{
    const packet=Uint8Array.from([
      0xff,0xd8,0xff,0xe0,0x00,0x10,0x4a,0x46,0x49,0x46,0x00,0xff,0xd9,
    ]);
    const result=new Uint8Array(39+packet.length);
    const v=new DataView(result.buffer);
    v.setUint32(0,0x45525334); // ERS4 means JPEG
    v.setBigUint64(4,BigInt(seq));
    v.setBigUint64(12,BigInt(seq)*1000n);
    v.setUint16(20,3840);v.setUint16(22,2160);
    v.setUint16(28,256);v.setUint16(30,256);
    v.setUint8(32,reset?1:0);
    v.setUint16(33,1);v.setUint32(35,packet.length);
    result.set(packet,39);
    return result;
  };
  const guard=new ScreenTileGuard();
  assert.equal(guard.accept(jpeg(1,false)),null);
  const first=guard.accept(jpeg(1,true));
  assert.ok(first);assert.equal(first.mimeType,"image/jpeg");
  assert.ok(guard.accept(jpeg(2,false)));
  assert.equal(guard.accept(jpeg(4,false)),null);
  const corrupt=jpeg(4,true);corrupt[39]=0;
  assert.equal(guard.accept(corrupt),null);
  assert.ok(guard.accept(jpeg(4,true)));
  const wrongMarker=jpeg(5,false);wrongMarker[3]=0x35;
  assert.equal(guard.accept(wrongMarker),null);
});
