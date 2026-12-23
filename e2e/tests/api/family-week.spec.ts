// A family's first week, the server's side (DESIGN.md, "Sign-in history and
// This wasn't me"): what went wrong for the Rivera family in a walk through
// their first week on the builds of December 21, 2026, written as what should
// happen. The branch that walked it (family-week-tests) has the rest.
import { randomUUID } from "node:crypto";

import { expect, test } from "@playwright/test";

import { Api } from "./support";

/** A sign-in from one device, as an app makes it: its tokens. */
async function signInOn(
  api: Api,
  who: { email: string; password: string },
  device: { id: string; type: string; name: string },
): Promise<{ access: string; refresh: string }> {
  const answer = await api.signIn(who.email, who.password, {
    deviceIdentifier: device.id,
    deviceType: device.type,
    deviceName: device.name,
  });
  expect(answer.status, JSON.stringify(answer.body)).toBe(200);
  return { access: answer.body.access_token, refresh: answer.body.refresh_token };
}

test("Sofia loses her phone: from her laptop she signs the phone out, and only the phone", async ({ request }) => {
  const api = new Api(request);
  const sofia = await api.account("Sofia");
  const phone = { id: randomUUID(), type: "0", name: "Pixel" };
  const laptop = { id: randomUUID(), type: "9", name: "chrome" };
  const onPhone = await signInOn(api, sofia, phone);
  const onLaptop = await signInOn(api, sofia, laptop);

  // Her sign-ins list the phone (DESIGN.md, "Sign-in history and This wasn't me").
  const history = await api.call({ token: onLaptop.access }, "GET", "/api/keykeeper/sign-ins");
  expect(history.status, JSON.stringify(history.body)).toBe(200);
  expect(JSON.stringify(history.body)).toContain(phone.id);

  // "Sign out this device", for the phone.
  const signedOut = await api.call({ token: onLaptop.access }, "POST", `/api/keykeeper/sign-ins/${phone.id}/sign-out`);
  expect(signedOut.status, JSON.stringify(signedOut.body)).toBe(200);

  const refresh = (token: string) =>
    request.post("/identity/connect/token", {
      form: { grant_type: "refresh_token", client_id: "web", refresh_token: token },
    });
  // The phone's session is over; the laptop's goes on.
  expect((await refresh(onPhone.refresh)).status()).not.toBe(200);
  expect((await refresh(onLaptop.refresh)).status()).toBe(200);
});
