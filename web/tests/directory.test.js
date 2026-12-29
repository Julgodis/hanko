import assert from "node:assert/strict";
import test from "node:test";
import { accountFields, directorySearch, invitationStatus } from "../src/lib/directory.ts";

test("directory search matches all words across fields with canonical Unicode equivalence", () => {
  const fields = accountFields({
    display_name: "A\u030Asa Lind", username: "asa", email: null,
    invitation_label: "Workshop", groups: ["team-blue", "writers"],
  });
  assert.ok(directorySearch("   ÅSA  Blue\tshop ")(fields));
  assert.ok(directorySearch("   ")(fields));
  assert.ok(directorySearch("Rene\u0301")(["René"]));
  assert.ok(directorySearch("[trial]")(["Group [trial]"]));
  assert.ok(!directorySearch("åsa red")(fields));
  assert.ok(!directorySearch("null")(fields));
});

test("invitation status distinguishes reserved slots, completed uses and expiration", () => {
  const link = { revoked: false, expires_at: 300, max_uses: 3, use_count: 1, pending_count: 1 };
  assert.equal(invitationStatus(link, 299), "Active");
  assert.equal(invitationStatus({ ...link, pending_count: 2 }, 299), "In progress");
  assert.equal(invitationStatus({ ...link, use_count: 3, pending_count: 0 }, 299), "Limit reached");
  assert.equal(invitationStatus({ ...link, pending_count: 2 }, 300), "Expired");
  assert.equal(invitationStatus({ ...link, revoked: true }, 300), "Revoked");
});
