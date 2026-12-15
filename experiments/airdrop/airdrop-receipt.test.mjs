import { test } from "node:test";
import assert from "node:assert/strict";
import { checkClaimReceipt, receiptRoot } from "./airdrop-receipt.mjs";

const id = n => n.toString(16).padStart(2, "0").repeat(32);
const bytes = hex => Buffer.from(hex, "hex");
function fixture() {
  const c = { program: id(1), distributor: id(2), ticket: id(3), recipient: id(4), artifactSha256: id(5), admin: id(6) };
  const d = { address: c.distributor, owner: c.program, executable: false, data: Buffer.concat([bytes(c.admin), bytes(receiptRoot(c))]) };
  const t = { address: c.ticket, owner: c.program, executable: false, data: Buffer.concat([bytes(c.distributor), bytes(c.recipient), Buffer.alloc(16)]) };
  t.data.writeBigUInt64LE(1n, 72);
  return [c, d, t];
}
test("accepts the pinned zero-payout claimed receipt", () => assert.equal(checkClaimReceipt(...fixture()), true));
for (const [name, edit] of [
  ["wrong ticket address", ([, , t]) => t.address = id(9)],
  ["wrong owner", ([, , t]) => t.owner = id(9)],
  ["wrong admin", ([, d]) => d.data[0] ^= 1],
  ["wrong root", ([, d]) => d.data[32] ^= 1],
  ["unclaimed", ([, , t]) => t.data.writeBigUInt64LE(0n, 72)],
  ["nonzero payout", ([, , t]) => t.data.writeBigUInt64LE(1n, 64)],
  ["wrong distributor", ([, , t]) => t.data[0] ^= 1],
  ["wrong recipient", ([, , t]) => t.data[32] ^= 1],
  ["artifact substitution", ([c]) => c.artifactSha256 = id(9)],
  ["trailing bytes", ([, , t]) => t.data = Buffer.concat([t.data, Buffer.alloc(1)])],
]) {
  test("rejects " + name, () => {
    const f = fixture();
    edit(f);
    assert.equal(checkClaimReceipt(...f), false);
  });
}
