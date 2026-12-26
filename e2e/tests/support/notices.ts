// A connection to the server's notices, as an open app has one: a WebSocket
// whose first message is the client's hello. The server answers that first,
// then sends the notices, MessagePack maps that say what changed.
import { randomBytes } from "node:crypto";
import https from "node:https";
import type { Duplex } from "node:stream";

/** What an open app says first, and what the server answers. */
const HELLO = Buffer.from('{"protocol":"messagepack","version":1}\x1e');
export const HELLO_ANSWER = Buffer.from("{}\x1e");

/** The bytes of a notice of this `Type`: 5 the vault, 6 organization keys, 10 settings, 16 an answered sign-in request. */
export const noticeOfType = (type: number) => Buffer.from([0xa4, 0x54, 0x79, 0x70, 0x65, type]);

export type Notices = {
  /** Every message so far, in the order they came. */
  messages: Buffer[];
  /** Whether the server has closed the connection. */
  closed: () => boolean;
  hello: () => void;
  close: () => void;
};

/** Opens `path` without saying hello, or gives the status it was refused with. */
export async function openNotices(port: string, path: string): Promise<Notices | number> {
  const socket = await new Promise<Duplex | number>((resolve, reject) => {
    const request = https.request({
      host: "127.0.0.1",
      port,
      path,
      rejectUnauthorized: false,
      headers: {
        Connection: "Upgrade",
        Upgrade: "websocket",
        "Sec-WebSocket-Version": "13",
        "Sec-WebSocket-Key": randomBytes(16).toString("base64"),
      },
    });
    request.on("upgrade", (_response, upgraded, head) => {
      upgraded.unshift(head);
      resolve(upgraded);
    });
    request.on("response", (response) => {
      response.resume();
      resolve(response.statusCode ?? 0);
    });
    request.on("error", reject);
    request.end();
  });
  if (typeof socket === "number") {
    return socket;
  }
  const messages: Buffer[] = [];
  let closed = false;
  let waiting = Buffer.alloc(0);
  socket.on("error", () => {});
  socket.on("close", () => (closed = true));
  socket.on("end", () => (closed = true));
  socket.on("data", (chunk: Buffer) => {
    waiting = Buffer.concat([waiting, chunk]);
    // The server's frames aren't masked: a byte of flags and kind, a length
    // (7 bits, or 16 or 64 after a marker), and the payload.
    for (;;) {
      if (waiting.length < 2) {
        return;
      }
      let length = waiting[1] & 0x7f;
      let start = 2;
      if (length === 126) {
        if (waiting.length < 4) {
          return;
        }
        length = waiting.readUInt16BE(2);
        start = 4;
      } else if (length === 127) {
        if (waiting.length < 10) {
          return;
        }
        length = Number(waiting.readBigUInt64BE(2));
        start = 10;
      }
      if (waiting.length < start + length) {
        return;
      }
      // Kind 2 is a message; the rest are pings and the like.
      if ((waiting[0] & 0x0f) === 2) {
        messages.push(Buffer.from(waiting.subarray(start, start + length)));
      }
      waiting = waiting.subarray(start + length);
    }
  });
  return {
    messages,
    closed: () => closed,
    close: () => socket.destroy(),
    // A client's frames are masked: one whole text message, its length, the mask, and the payload under it.
    hello: () => {
      const mask = randomBytes(4);
      socket.write(Buffer.concat([Buffer.from([0x81, 0x80 | HELLO.length]), mask, HELLO.map((byte, i) => byte ^ mask[i % 4])]));
    },
  };
}

/** An account's notices, open as an app has them: hello said and answered. */
export async function listenForNotices(port: string, token: string): Promise<Notices> {
  const notices = await openNotices(port, `/notifications/hub?access_token=${token}`);
  if (typeof notices === "number") {
    throw new Error(`No notices: ${notices}`);
  }
  notices.hello();
  while (notices.messages.length === 0) {
    if (notices.closed()) {
      throw new Error("The server closed the connection without answering hello");
    }
    await new Promise((resolve) => setTimeout(resolve, 20));
  }
  return notices;
}
