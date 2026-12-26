// The server's notices to open apps (DESIGN.md, "Joining", "Told when someone
// joins"): an app that has only just opened misses none.
import { expect, test } from "@playwright/test";

import { port } from "../../paths.mjs";
import { HELLO_ANSWER, noticeOfType, openNotices, type Notices } from "../support/notices";

import { Api } from "./support";

test("a notice sent while an app is still opening its connection comes after the server's answer to its hello", async ({
  request,
}) => {
  const api = new Api(request);
  const ana = await api.account("ana");
  // Two open apps of hers, one of them a moment ago: it hasn't said hello.
  const opened = await openNotices(port, `/notifications/hub?access_token=${ana.token}`);
  expect(typeof opened).not.toBe("number");
  const notices = opened as Notices;
  const other = await api.logIn(ana.email, ana.password);
  try {
    // The server has sent its notice by the time it answers this.
    const changed = await api.call({ token: other }, "POST", "/api/settings/domains", {
      excludedGlobalEquivalentDomains: [],
      equivalentDomains: [],
    });
    expect(changed.status, JSON.stringify(changed.body)).toBe(200);
    notices.hello();
    await expect.poll(() => notices.messages.length, { timeout: 10_000 }).toBeGreaterThanOrEqual(2);
    expect(notices.messages[0]).toEqual(HELLO_ANSWER);
    expect(notices.messages[1].includes(noticeOfType(10))).toBe(true);
  } finally {
    notices.close();
  }
});
