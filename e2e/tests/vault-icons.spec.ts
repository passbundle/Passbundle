// Icons people pick for a login (DESIGN.md, "Website icons for a local vault,
// and icons people pick (D44)"): the apps keep one in the login itself, in a
// hidden field named keykeeper.icon. Imported as our own .json export has it,
// the web vault shows it on the login's tile, in the list and on the item: a
// symbol as a flat tile in its tone, a picture on the white tile from its own
// bytes. It never shows as a custom field, and a field under that name that
// isn't one of its two forms shows nothing of it.
import { expect, test, type Page } from "@playwright/test";

import { signUp, webUserFor } from "./support/web";

/** A 1 by 1 PNG, as the apps' core draws one. */
const ONE_PIXEL =
  "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==";

/** A login with a keykeeper.icon field holding `icon`, as the apps write it. */
const login = (name: string, icon: string) => ({
  type: 1,
  name,
  login: {
    username: "ana@example.test",
    password: "Fake-password-1",
    uris: [{ uri: `https://${name.toLowerCase().replace(/ /g, "-")}.example.test`, match: null }],
  },
  fields: [{ name: "keykeeper.icon", value: icon, type: 1, linkedId: null }],
});

/** Imports items as Bitwarden (json), as a person pastes our own export. */
async function importItems(page: Page, items: object[]) {
  await page.goto("/#/tools/import");
  await page.getByRole("combobox", { name: /File format/ }).click();
  await page.getByRole("option", { name: "Bitwarden (json)" }).click();
  await page
    .getByRole("textbox", { name: /copy\/paste the import file contents/ })
    .fill(JSON.stringify({ encrypted: false, folders: [], items }));
  await page.getByRole("button", { name: "Import", exact: true }).click();
  await page.getByRole("dialog", { name: "Data successfully imported" }).getByRole("button", { name: "Ok" }).click();
}

const row = (page: Page, name: string) => page.getByRole("row").filter({ hasText: name });

test("a login's picked icon shows on its tile in the web vault's list and on the item, and never as a field", async ({
  page,
}, testInfo) => {
  test.setTimeout(90_000);
  await signUp(page, webUserFor("picked-icons", testInfo.repeatEachIndex));
  await importItems(page, [
    login("Northwind Bank", JSON.stringify({ v: 1, symbol: "bank", tone: "emerald" })),
    login("Contoso Mail", JSON.stringify({ v: 1, png: ONE_PIXEL })),
    login("Fabrikam VPN", JSON.stringify({ v: 9, symbol: "bank", tone: "emerald" })),
  ]);
  await page.goto("/#/vault");

  // A symbol: the flat tile, in its tone (emerald, #0E7A47).
  const bank = row(page, "Northwind Bank");
  await expect(bank.locator('[data-tile="picked-symbol"]')).toBeVisible();
  await expect(bank.locator("[data-jewel]")).toHaveAttribute("style", /--pb-jewel:\s*#0E7A47/i);

  // A picture: its own bytes on the white tile, with nothing asked of the server.
  await expect(row(page, "Contoso Mail").locator('[data-tile="picked-picture"] img')).toHaveAttribute(
    "src",
    `data:image/png;base64,${ONE_PIXEL}`,
  );

  // A field under that name that isn't one: the login's letter (or its site's icon).
  const vpn = row(page, "Fabrikam VPN");
  await expect(vpn.locator('[data-tile="letter"], [data-tile="site-icon"]')).toBeVisible();
  await expect(vpn.locator('[data-tile^="picked"]')).toHaveCount(0);

  // On the item itself, and never as one of its custom fields.
  await page.getByText("Northwind Bank").first().click();
  const view = page.getByRole("dialog", { name: "View Login" });
  await expect(view.locator('[data-tile="picked-symbol"]').first()).toBeVisible();
  await expect(view.getByText("keykeeper.icon")).toHaveCount(0);
});
