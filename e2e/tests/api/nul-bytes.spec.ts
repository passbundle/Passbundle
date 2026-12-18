// A NUL byte in what an app sends about its items gets a plain refusal,
// never a 500 (upstream's 2c9b7c06, #7989; DESIGN.md, "Keeping up with
// upstream"). PostgreSQL refuses a NUL byte in text, and moving items used to
// hand the ids in its body straight to a query that panicked on that refusal.
// The checks that matter most run on the PostgreSQL job (KK_DATABASE_URL);
// SQLite stores a NUL byte like any other.
import { expect, test } from "@playwright/test";

import { Api, encString } from "./support";

const onPostgresql = !!process.env.KK_DATABASE_URL;

const message = (body: any): string => body?.message ?? JSON.stringify(body);

test("moving items with a NUL byte in an id is refused with 400, and nothing moves", async ({ request }) => {
  const api = new Api(request);
  const owner = await api.account("nul-move");
  const itemId = await api.personalItem(owner);
  const folder = await api.call(owner, "POST", "/api/folders", { name: encString("nul-move-folder") });
  expect(folder.status, JSON.stringify(folder.body)).toBe(200);

  // A good id beside the bad one: the whole request is refused before
  // either reaches the database.
  for (const method of ["POST", "PUT"] as const) {
    const moved = await api.call(owner, method, "/api/ciphers/move", {
      ids: [itemId, `${itemId}\u0000`],
      folderId: folder.body.id,
    });
    expect(moved.status, `${method}: ${JSON.stringify(moved.body)}`).toBe(400);
    expect(message(moved.body)).toMatch(/Invalid cipher ID/);
  }
  const unmoved = await api.call(owner, "GET", `/api/ciphers/${itemId}`);
  expect(unmoved.status, JSON.stringify(unmoved.body)).toBe(200);
  expect(unmoved.body.folderId ?? null).toBeNull();

  // The server answers as before, and a good move still works.
  const moved = await api.call(owner, "POST", "/api/ciphers/move", { ids: [itemId], folderId: folder.body.id });
  expect(moved.status, JSON.stringify(moved.body)).toBe(200);
  expect((await api.call(owner, "GET", `/api/ciphers/${itemId}`)).body.folderId).toBe(folder.body.id);
});

test("a NUL byte in a file's encrypted name or key never answers 500, and PostgreSQL's refusal is a 400", async ({
  request,
}) => {
  const api = new Api(request);
  const owner = await api.account("nul-file");
  const itemId = await api.personalItem(owner);
  const withNul = `${encString("nul-file")}\u0000`;

  // The same request without the NUL byte, on another item, is taken: the
  // refusals below are the NUL byte's.
  const control = await api.call(owner, "POST", `/api/ciphers/${await api.personalItem(owner)}/attachment/v2`, {
    fileName: encString("nul-file-name"),
    key: encString("nul-file-key"),
    fileSize: 10,
  });
  expect(control.status, JSON.stringify(control.body)).toBe(200);

  const answers = [
    {
      what: "a new file's name",
      result: await api.call(owner, "POST", `/api/ciphers/${itemId}/attachment/v2`, {
        fileName: withNul,
        key: encString("nul-file-key"),
        fileSize: 10,
      }),
    },
    {
      what: "a new file's key",
      result: await api.call(owner, "POST", `/api/ciphers/${itemId}/attachment/v2`, {
        fileName: encString("nul-file-name"),
        key: withNul,
        fileSize: 10,
      }),
    },
    {
      what: "a file's key in the one-request upload",
      result: await api.upload(owner, `/api/ciphers/${itemId}/attachment`, {
        key: withNul,
        data: { name: encString("nul-file-name"), mimeType: "application/octet-stream", buffer: Buffer.alloc(10, 1) },
      }),
    },
  ];
  for (const { what, result } of answers) {
    expect(result.status, `${what}: ${JSON.stringify(result.body)}`).toBeLessThan(500);
    if (onPostgresql) {
      expect(result.status, `${what}: ${JSON.stringify(result.body)}`).toBe(400);
    }
  }

  // On PostgreSQL nothing was saved, and the server answers as before.
  const item = await api.call(owner, "GET", `/api/ciphers/${itemId}`);
  expect(item.status, JSON.stringify(item.body)).toBe(200);
  if (onPostgresql) {
    expect(item.body.attachments ?? []).toEqual([]);
  }
});
