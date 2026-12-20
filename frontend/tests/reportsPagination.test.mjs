import test from "node:test";
import assert from "node:assert/strict";
import {
  createPageRequestCoordinator,
  reportsPageRange,
  reportsPageUrl,
} from "../src/reportPagination.js";

test("builds server pagination requests and displays the total range", () => {
  assert.equal(reportsPageUrl(12, 12), "/reports?offset=12&limit=12");
  assert.equal(reportsPageRange(12, 12, 25), "13-24 of 25");
  assert.equal(reportsPageRange(24, 12, 25), "25-25 of 25");
  assert.equal(reportsPageRange(0, 12, 0), "0 reports");
});

test("deduplicates page requests and marks stale responses as obsolete", async () => {
  const coordinator = createPageRequestCoordinator();
  let firstCalls = 0;
  let secondCalls = 0;
  let resolveFirst;
  let resolveSecond;

  const first = coordinator.request(0, () => {
    firstCalls += 1;
    return new Promise((resolve) => {
      resolveFirst = resolve;
    });
  });
  await Promise.resolve();

  const second = coordinator.request(12, () => {
    secondCalls += 1;
    return new Promise((resolve) => {
      resolveSecond = resolve;
    });
  });
  await Promise.resolve();

  assert.equal(coordinator.isLatest(first.requestId), false);
  assert.equal(coordinator.isLatest(second.requestId), true);

  resolveFirst("stale");
  const firstResult = await first.promise;
  assert.equal(coordinator.isLatest(firstResult.requestId), false);

  const duplicateSecond = coordinator.request(12, () => {
    secondCalls += 1;
    return Promise.resolve("duplicate");
  });
  assert.equal(duplicateSecond, second);
  assert.equal(secondCalls, 1);
  assert.equal(coordinator.isLatest(second.requestId), true);

  resolveSecond("current");
  const secondResult = await second.promise;
  assert.equal(secondResult.value, "current");
  assert.equal(coordinator.isLatest(secondResult.requestId), true);
  assert.equal(firstCalls, 1);
});
