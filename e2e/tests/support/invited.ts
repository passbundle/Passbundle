// People let in by invitation, on a server set up as the hosted one is
// (support/family-week.ts): invite-only, sending email, with the admin page
// on. The operator invites from the admin page, an organization's owner from
// its Members page, and each person makes their account with what the email's
// link carries, over the API (tests/mail/invitations.spec.ts) or in the web
// vault (tests/business-week.spec.ts).
import { type APIRequestContext, expect, request as apiRequest } from "@playwright/test";

import { mailHttpPort } from "../../paths.mjs";
import { type Account, Api, encString, publicKey, standInKemKeys } from "../api/support";
import { inviteParams, type Message, waitForMessage } from "../mail/mailbox";

import { FamilyWeekServer, familyWeekServer } from "./family-week";

/** The organization and membership ids in every invitation from a server's operator. */
export const OPERATOR_ID = "00000000-0000-0000-0000-000000000000";

export const ROLES = { owner: 0, admin: 1, user: 2, manager: 3 } as const;

/** What a person needs to make their account with an invitation. */
export type Invitation = { mail: Message; token: string; memberId: string };

/** The signed token in an invitation's link, whichever link it is. */
export const tokenIn = (mail: Message) => /[?&]token=([^&\s]+)/.exec(mail.text)![1];

/** The address in an email's text: its one link. */
export const linkIn = (mail: Message) => /https?:\/\/\S+/.exec(mail.text)![0];

/** Everything the mail catcher holds for an address. */
export async function messagesTo(address: string): Promise<Message[]> {
  const response = await fetch(`http://127.0.0.1:${mailHttpPort}/messages?to=${encodeURIComponent(address)}`);
  return response.json();
}

export class InviteOnly {
  readonly server = new FamilyWeekServer();
  http!: APIRequestContext;
  api!: Api;
  /** The operator, signed in to the admin page. */
  operator!: APIRequestContext;

  async start() {
    await this.server.start("closed");
    const settings = { baseURL: familyWeekServer, ignoreHTTPSErrors: true };
    this.http = await apiRequest.newContext(settings);
    this.operator = await apiRequest.newContext(settings);
    this.api = new Api(this.http);
    expect((await this.operator.post("/admin", { form: { token: this.server.adminToken } })).status()).toBe(200);
  }

  async end() {
    await this.http?.dispose();
    await this.operator?.dispose();
    await this.server.remove();
  }

  /** The operator invites an address from the admin page, and the email it gets. */
  async operatorInvites(email: string): Promise<Message> {
    const invited = await this.operator.post("/admin/invite", { data: { email } });
    expect(invited.status(), await invited.text()).toBe(200);
    return waitForMessage(email, /./);
  }

  /** The admin page's id for an address. */
  async userId(email: string): Promise<string> {
    const users: { id: string; email: string }[] = await (await this.operator.get("/admin/users")).json();
    return users.find((user) => user.email === email)!.id;
  }

  /** What the web vault's last step sends for an invitation, before anything `extra`. */
  finishing(email: string, invitation: { token: string; memberId: string }) {
    return {
      email,
      orgInviteToken: invitation.token,
      organizationUserId: invitation.memberId,
      masterPasswordHash: Buffer.from(`hash-${email}`).toString("base64"),
      masterPasswordHint: null,
      userSymmetricKey: encString(`user-key-${email}`),
      userAsymmetricKeys: { publicKey: publicKey(email), encryptedPrivateKey: encString(`private-${email}`) },
      ...standInKemKeys(),
      kdf: 0,
      kdfIterations: 600000,
    };
  }

  /** Makes the account an invitation is for, and signs in. */
  async signUp(
    email: string,
    invitation: { token: string; memberId: string },
    extra: Record<string, unknown> = {},
  ): Promise<Account> {
    const data = { ...this.finishing(email, invitation), ...extra };
    const made = await this.http.post("/identity/accounts/register/finish", { data });
    expect(made.status(), await made.text()).toBe(200);
    const token = await this.api.logIn(email, data.masterPasswordHash);
    const profile = await this.api.call({ token }, "GET", "/api/accounts/profile");
    expect(profile.status).toBe(200);
    return {
      email,
      password: data.masterPasswordHash,
      token,
      userId: profile.body.id,
      kemPublicKey: data.keykeeperKemPublicKey,
    };
  }

  /** A person with an account of their own, let in by the operator. */
  async person(email: string, extra: Record<string, unknown> = {}): Promise<Account> {
    const mail = await this.operatorInvites(email);
    return this.signUp(email, { token: tokenIn(mail), memberId: OPERATOR_ID }, extra);
  }

  /** A business, whose account recovery enrolls everyone who joins, or doesn't. */
  async business(owner: Account, name: string, enrolls = true): Promise<string> {
    await this.api.giveAuthenticator(owner);
    const orgId = await this.api.organization(owner, name);
    if (enrolls) {
      const on = await this.api.call(owner, "PUT", `/api/organizations/${orgId}/policies/8`, {
        policy: { enabled: true, data: { autoEnrollEnabled: true } },
      });
      expect(on.status, JSON.stringify(on.body)).toBe(200);
    }
    return orgId;
  }

  /**
   * Someone already in, such as the owner who made it, joins an organization's
   * account recovery, as their app does at its next unlock (DESIGN.md,
   * "Enrolling at unlock").
   */
  async enrolls(member: Account, orgId: string) {
    const enrolled = await this.api.call(
      member,
      "PUT",
      `/api/organizations/${orgId}/users/${member.userId}/reset-password-enrollment`,
      { resetPasswordKey: await this.api.recoveryKeyFor(member, orgId) },
    );
    expect(enrolled.status, JSON.stringify(enrolled.body)).toBe(200);
  }

  /** An owner invites an address to their organization. */
  async invites(owner: Account, orgId: string, email: string, role: keyof typeof ROLES): Promise<Invitation> {
    const invited = await this.api.call(owner, "POST", `/api/organizations/${orgId}/users/invite`, {
      emails: [email],
      type: ROLES[role],
      collections: [],
      groups: [],
      permissions: {},
    });
    expect(invited.status, JSON.stringify(invited.body)).toBe(200);
    const mail = await waitForMessage(email, /^Join /);
    const link = inviteParams(mail);
    return { mail, token: link.get("token")!, memberId: link.get("organizationUserId")! };
  }

  /** A signed-in person takes an organization's invitation, enrolling in its account recovery. */
  async accepts(owner: Account, orgId: string, member: Account, invitation: Invitation) {
    const accepted = await this.api.call(
      member,
      "POST",
      `/api/organizations/${orgId}/users/${invitation.memberId}/accept`,
      { token: invitation.token, resetPasswordKey: await this.api.recoveryKeyFor(owner, orgId) },
    );
    expect(accepted.status, JSON.stringify(accepted.body)).toBe(200);
  }

  /** An owner lets them in. */
  async letsIn(owner: Account, orgId: string, member: Account, invitation: Invitation) {
    const confirmed = await this.api.call(
      owner,
      "POST",
      `/api/organizations/${orgId}/users/${invitation.memberId}/confirm`,
      { key: await this.api.orgKeyFor(owner, member) },
    );
    expect(confirmed.status, JSON.stringify(confirmed.body)).toBe(200);
  }
}
