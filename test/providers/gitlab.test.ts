import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { gitlabProvider } from "../../src/providers/gitlab.js";

describe("GitLab webhook provider", () => {
  const secret = "test_gitlab_secret";
  const now = 1_750_000_000;

  it("signs and verifies every fixture with GitLab delivery headers", () => {
    for (const fixture of gitlabProvider.fixtures) {
      const body = JSON.stringify(fixture.buildPayload({ eventId: "evt_1", timestamp: now }));
      const signed = gitlabProvider.sign({
        body,
        secret,
        timestamp: now,
        event: fixture.name,
        eventId: "delivery-1",
      });

      assert.equal(signed.headers["X-Gitlab-Token"], secret);
      assert.equal(signed.headers["X-Gitlab-Event"], fixture.headerEvent);
      assert.equal(signed.headers["X-Gitlab-Event-UUID"], "delivery-1");
      assert.ok(signed.headers["X-Gitlab-Instance"]);

      const result = gitlabProvider.verify({
        body: signed.body,
        headers: signed.headers,
        secret,
        now,
      });
      assert.equal(result.valid, true, result.reason);
    }
  });

  it("looks up the token header case-insensitively", () => {
    const signed = gitlabProvider.sign({ body: '{"object_kind":"push"}', secret, timestamp: now });
    const result = gitlabProvider.verify({
      body: signed.body,
      headers: { "x-gitlab-token": secret },
      secret,
      now,
    });
    assert.equal(result.valid, true);
  });

  it("rejects a wrong token and a missing token", () => {
    const signed = gitlabProvider.sign({ body: '{"ok":true}', secret, timestamp: now });
    assert.equal(
      gitlabProvider.verify({ body: signed.body, headers: signed.headers, secret: "wrong", now }).code,
      "SIGNATURE_MISMATCH",
    );

    const headers = { ...signed.headers };
    delete headers["X-Gitlab-Token"];
    assert.equal(
      gitlabProvider.verify({ body: signed.body, headers, secret, now }).code,
      "MISSING_SIGNATURE",
    );
  });

  it("does not claim body integrity because GitLab only sends a shared token", () => {
    const signed = gitlabProvider.sign({ body: '{"ok":true}', secret, timestamp: now });
    const result = gitlabProvider.verify({
      body: '{"ok":false}',
      headers: signed.headers,
      secret,
      now,
    });
    assert.equal(result.valid, true);
  });
});
