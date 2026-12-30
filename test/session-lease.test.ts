import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { SessionLeaseManager } from "../src/session-lease.js";

describe("session-lease", () => {
  it("admits matching active generation and fences superseded policies", () => {
    let wall = 10_000;
    let mono = 100;
    const lease = new SessionLeaseManager({
      maxLeaseMs: 60_000,
      wallTime: () => wall,
      monotonicTime: () => mono,
    });

    assert.equal(lease.admit(), null);

    const g1 = lease.verify({ subjectId: "sub_1", sessionId: "sess_1", revision: 1, enabled: true });
    assert.equal(lease.admit(), g1);
    assert.equal(lease.accepts(g1), true);

    const g2 = lease.verify({ subjectId: "sub_1", sessionId: "sess_1", revision: 2, enabled: true });
    assert.ok(g2 > g1);
    assert.equal(lease.accepts(g1), false);
    assert.equal(lease.accepts(g2), true);

    lease.invalidate();
    assert.equal(lease.admit(), null);
    assert.equal(lease.accepts(g2), false);

    // Unused mutating helpers check
    wall += 1000;
    mono += 1000;
  });

  it("rejects wall-clock rollback and monotonic drift past maxLeaseMs", () => {
    let wall = 50_000;
    let mono = 0;
    const lease = new SessionLeaseManager({
      maxLeaseMs: 5_000,
      wallTime: () => wall,
      monotonicTime: () => mono,
    });

    const g1 = lease.verify({ subjectId: "sub_1", sessionId: "sess_1", revision: 0, enabled: true });
    assert.equal(lease.accepts(g1), true);

    // Simulate wall-clock jump backwards
    wall -= 1;
    assert.equal(lease.admit(), null);
    assert.equal(lease.getSnapshot(), null);

    const g2 = lease.verify({ subjectId: "sub_1", sessionId: "sess_1", revision: 1, enabled: true });
    assert.equal(lease.accepts(g2), true);

    // Simulate monotonic clock exceeding maxLeaseMs even if wall clock did not advance
    mono += 5_000;
    assert.equal(lease.admit(), null);
  });

  it("denies admission when policy.enabled is false", () => {
    const lease = new SessionLeaseManager();
    lease.verify({ subjectId: "sub_1", sessionId: "sess_1", revision: 1, enabled: false });
    assert.equal(lease.admit(), null);
    assert.notEqual(lease.getSnapshot(), null);
  });
});
