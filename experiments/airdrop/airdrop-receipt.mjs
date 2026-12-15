// Offline research fixture. Call only with finalized accounts from a trusted RPC
// and a trusted, externally authenticated campaign configuration (not user input).
import { createHash } from "node:crypto";

const hash = bytes => createHash("sha256").update(bytes).digest();
const DOMAIN = Buffer.from("clawd/airdrop-receipt/v1\0");

function key(value) {
  if (typeof value !== "string" || !/^[0-9a-f]{64}$/.test(value))
    throw new TypeError("expected canonical 32-byte lowercase hex");
  return Buffer.from(value, "hex");
}

// Single-receipt campaign: the manifest commitment is the one-leaf root.
// The legacy program stores but does not enforce this application-level binding.
export function receiptRoot({ program, distributor, ticket, recipient, artifactSha256 }) {
  return hash(Buffer.concat([DOMAIN, ...[program, distributor, ticket, recipient, artifactSha256].map(key)])).toString("hex");
}

export function checkClaimReceipt(campaign, distributor, ticket) {
  const { program, admin, recipient } = campaign;
  const accounts = [[distributor, campaign.distributor, 64], [ticket, campaign.ticket, 80]];
  for (const [account, expected, length] of accounts) {
    if (!account || account.address !== expected || account.owner !== program ||
        account.executable !== false || !Buffer.isBuffer(account.data) || account.data.length !== length)
      return false;
  }
  if (new Set([campaign.distributor, campaign.ticket, recipient]).size !== 3) return false;
  if (!distributor.data.subarray(0, 32).equals(key(admin))) return false;
  if (!distributor.data.subarray(32, 64).equals(key(receiptRoot(campaign)))) return false;
  if (!ticket.data.subarray(0, 32).equals(key(campaign.distributor))) return false;
  if (!ticket.data.subarray(32, 64).equals(key(recipient))) return false;
  return ticket.data.readBigUInt64LE(64) === 0n && ticket.data.readBigUInt64LE(72) === 1n;
}
