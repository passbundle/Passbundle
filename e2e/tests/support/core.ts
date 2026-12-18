// The core's interop tool (passbundle-apps core/examples/interop.rs), which
// tier 1 builds from the linked passbundle-apps branch (KK_CORE_INTEROP): it
// signs in to the test server as an account, prints what it opens, and saves
// an item or does a passkey action through the app's own calls.
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import tls from "node:tls";

import { port } from "../../paths.mjs";

export const coreTool = process.env.KK_CORE_INTEROP;

export type CoreRead = {
  items: {
    name: string;
    username: string | null;
    password: string | null;
    notes: string | null;
    uris: string[];
    organizationId: string | null;
    fields: { name: string; value: string; hidden: boolean }[];
    /** Each attachment's name, and its size on the server (encrypted). */
    attachments: { id: string; name: string; size: number | null }[];
    passkey: {
      rpId: string;
      userName: string | null;
      credentialId: string | null;
      counter: number;
      discoverable: boolean;
      usable: boolean;
    } | null;
  }[];
  saved?: boolean;
  passkey?: Record<string, string>;
  /**
   * What the app noted about an item for its organization's event log
   * (DESIGN.md, "Activity from the apps"): the item's id, whether each step
   * was noted, how many waited, and how many it sent, or why not.
   */
  activity?: { id: string; noted: boolean[]; waiting?: number; sent?: number; refused?: string };
  /**
   * An attachment action (docs/core.md, "Attachments"): one attached (`id`,
   * `synced`), opened (`name`, `contents` in base64), or deleted (`synced`),
   * or what the app refused, in its words.
   */
  attachment?: { id?: string; synced?: boolean; name?: string; contents?: string; refused?: string };
  /** Sign-in requests (docs/core.md, "Approving a sign-in"), and one answered or refused. */
  signIn?: {
    requests: {
      id: string;
      device: string;
      ip: string;
      fingerprint: string;
      ageSeconds: number;
      secondsLeft: number;
    }[];
    answered?: string;
    refused?: string;
  };
  /**
   * A Send action (DESIGN.md, "Send in the apps"): one made, of a text or a
   * file (`id`, `link`), or the account's Sends as the app opens them, or what
   * the app refused.
   */
  send?:
    | { id: string; link: string }
    | {
        name: string;
        kind: string;
        text: string | null;
        fileName: string | null;
        hidden: boolean;
        hasPassword: boolean;
        opens: boolean;
      }[]
    | { refused: string };
  /**
   * The browser extension inventory (DESIGN.md, "Browser extension
   * management"), from `{"action": "extensionInventory", home, managed,
   * computer}`: which organizations see the computer's extensions, whether
   * the core sent its report, and whether it reported every profile (a
   * computer the install command set up) or work profiles only.
   */
  extensions?: { seenBy: string[]; sent: boolean; everyProfile: boolean };
};

/** The test server's certificate, for the core to trust (its usual trust is the OS's). */
export async function serverCertificate(dir: string): Promise<string> {
  const der = await new Promise<Buffer>((resolve, reject) => {
    const socket = tls.connect({ host: "127.0.0.1", port: Number(port), rejectUnauthorized: false }, () => {
      resolve(socket.getPeerCertificate(true).raw);
      socket.end();
    });
    socket.on("error", reject);
  });
  const file = path.join(dir, "server.pem");
  fs.writeFileSync(
    file,
    `-----BEGIN CERTIFICATE-----\n${der.toString("base64").match(/.{1,64}/g)!.join("\n")}\n-----END CERTIFICATE-----\n`,
  );
  return file;
}

/** Runs the core: signs in, reads every item, and saves the draft or does the action, if any. */
export function core(dir: string, cert: string, user: { email: string; password: string }, draft?: object): CoreRead {
  const args = [`https://127.0.0.1:${port}`, cert, user.email, user.password];
  if (draft) {
    const file = path.join(dir, `draft-${Date.now()}.json`);
    fs.writeFileSync(file, JSON.stringify(draft));
    args.push(file);
  }
  return JSON.parse(execFileSync(coreTool!, args, { encoding: "utf8", timeout: 60_000 }));
}

/**
 * Runs the core's browser extension inventory as the app does after a sync:
 * it reads the made-up browser profiles in `home` (laid out as this computer
 * lays out a home folder, inside `<home>/home`), and sends the report as
 * `user`'s account, from a computer named `computer` that the install command
 * set up (`managed`) or not.
 */
export function coreExtensionInventory(
  dir: string,
  cert: string,
  user: { email: string; password: string },
  home: string,
  computer: string,
  managed = true,
): CoreRead {
  return core(dir, cert, user, { action: "extensionInventory", home, managed, computer });
}
