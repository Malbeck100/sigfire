import crypto from "node:crypto";
import { getHeader, nowSeconds, safeEqualString, toBuffer } from "../crypto.js";
import type {
  EventFixture,
  SignedWebhook,
  SignInput,
  VerifyInput,
  VerifyResult,
  WebhookProvider,
} from "../types.js";

const SIGNATURE_HEADER = "X-Gitlab-Token";
const INSTANCE_URL = "https://gitlab.example.com";

const fixtures: readonly EventFixture[] = [
  {
    name: "push",
    description: "One or more commits were pushed to a project repository",
    headerEvent: "Push Hook",
    buildPayload: ({ eventId }) => ({
      object_kind: "push",
      event_name: "push",
      ref: "refs/heads/main",
      before: "0000000000000000000000000000000000000000",
      after: eventId,
      user_username: "octocat",
      project: {
        id: 10042,
        path_with_namespace: "acme/demo-app",
        web_url: `${INSTANCE_URL}/acme/demo-app`,
      },
      commits: [
        {
          id: eventId,
          message: "fix: validate GitLab webhook tokens",
        },
      ],
    }),
  },
  {
    name: "merge_request",
    description: "A merge request was opened or updated",
    headerEvent: "Merge Request Hook",
    buildPayload: ({ eventId }) => ({
      object_kind: "merge_request",
      event_type: "merge_request",
      user: { username: "octocat" },
      project: { id: 10042, path_with_namespace: "acme/demo-app" },
      object_attributes: {
        iid: 42,
        title: "Add webhook verification middleware",
        state: "opened",
        action: "open",
        url: `${INSTANCE_URL}/acme/demo-app/-/merge_requests/42`,
        last_commit: { id: eventId },
      },
    }),
  },
  {
    name: "pipeline",
    description: "A CI/CD pipeline changed state",
    headerEvent: "Pipeline Hook",
    buildPayload: ({ eventId, timestamp }) => ({
      object_kind: "pipeline",
      object_attributes: {
        id: 9001,
        ref: "main",
        status: "success",
        detailed_status: "passed",
        created_at: new Date(timestamp * 1000).toISOString(),
        url: `${INSTANCE_URL}/acme/demo-app/-/pipelines/9001`,
      },
      project: { id: 10042, path_with_namespace: "acme/demo-app" },
      commit: { id: eventId, message: "test: cover GitLab webhook provider" },
    }),
  },
  {
    name: "issue",
    description: "A project issue was opened or updated",
    headerEvent: "Issue Hook",
    buildPayload: ({ timestamp }) => ({
      object_kind: "issue",
      user: { username: "octocat" },
      project: { id: 10042, path_with_namespace: "acme/demo-app" },
      object_attributes: {
        iid: 101,
        title: "Webhook handler rejects valid secret token",
        state: "opened",
        action: "open",
        created_at: new Date(timestamp * 1000).toISOString(),
        url: `${INSTANCE_URL}/acme/demo-app/-/issues/101`,
      },
    }),
  },
];

export const gitlabProvider: WebhookProvider = {
  id: "gitlab",
  name: "GitLab",
  docsUrl: "https://docs.gitlab.com/user/project/integrations/webhooks/#validate-payloads-by-using-a-secret-token",
  algorithm: "Constant-time comparison of the shared secret in `X-Gitlab-Token`",
  signatureHeader: SIGNATURE_HEADER,
  supportsTimestamp: false,
  defaultEvent: "push",
  fixtures,

  sign(input: SignInput): SignedWebhook {
    const timestamp = input.timestamp ?? nowSeconds();
    const eventId = input.eventId ?? crypto.randomUUID();
    const event = input.event ?? this.defaultEvent;
    const fixture = this.fixtures.find((item) => item.name === event);
    const headerEvent = fixture?.headerEvent ?? "Push Hook";
    const body = toBuffer(input.body).toString("utf8");

    return {
      provider: this.id,
      event,
      body,
      timestamp,
      eventId,
      signatureHeader: this.signatureHeader,
      headers: {
        "Content-Type": "application/json",
        [SIGNATURE_HEADER]: input.secret,
        "X-Gitlab-Event": headerEvent,
        "X-Gitlab-Event-UUID": eventId,
        "X-Gitlab-Instance": INSTANCE_URL,
      },
    };
  },

  verify(input: VerifyInput): VerifyResult {
    const header = getHeader(input.headers, this.signatureHeader);
    if (!header) {
      return {
        valid: false,
        code: "MISSING_SIGNATURE",
        reason: `Missing ${this.signatureHeader} header.`,
      };
    }

    if (!safeEqualString(header, input.secret)) {
      return {
        valid: false,
        code: "SIGNATURE_MISMATCH",
        reason: "GitLab secret token does not match X-Gitlab-Token.",
      };
    }

    return {
      valid: true,
      code: "OK",
    };
  },
};
