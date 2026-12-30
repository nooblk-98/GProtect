import assert from "node:assert/strict";
import { test } from "node:test";
import { Traffic } from "../ui/traffic.js";

test("speeds come from the totals and the time between them", () => {
  const traffic = new Traffic();
  assert.deepEqual(traffic.latest, { down: 0, up: 0 });
  traffic.add(0, 5000, 100);
  traffic.add(2000, 25_000, 1100);
  // Too soon after the last one.
  traffic.add(2100, 25_000, 1100);
  assert.deepEqual(traffic.speeds, [{ down: 10_000, up: 500 }]);
  // A new tunnel counts from zero.
  traffic.add(4000, 0, 0);
  assert.deepEqual(traffic.latest, { down: 0, up: 0 });
});

test("the graph keeps a minute and fits its box", () => {
  const traffic = new Traffic();
  assert.equal(traffic.line("down", 100, 40), "");
  for (let index = 0; index <= 50; index += 1) traffic.add(index * 2000, index * index * 50_000, 0);
  assert.equal(traffic.speeds.length, 30);
  assert.match(traffic.line("down", 100, 40), /^M0\.0 .*L100\.0 0\.0$/);
  assert.match(traffic.line("up", 100, 40), /^M0\.0 40\.0.*L100\.0 40\.0$/);
});
