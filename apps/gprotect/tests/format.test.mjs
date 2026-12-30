import assert from "node:assert/strict";
import { test } from "node:test";
import { bytes, duration } from "../ui/format.js";

test("durations", () => {
  assert.equal(duration(0), "0:00:00");
  assert.equal(duration(3725.9), "1:02:05");
  assert.equal(duration(-3), "0:00:00");
  assert.equal(duration(360000), "100:00:00");
});

test("sizes", () => {
  assert.equal(bytes(0), "0 B");
  assert.equal(bytes(999), "999 B");
  assert.equal(bytes(1500), "1.5 KB");
  assert.equal(bytes(2_340_000_000), "2.3 GB");
});
