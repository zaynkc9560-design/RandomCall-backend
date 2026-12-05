
const PROJECT_ID = "randomcall-3d0fc";
const KEY_URL =
  "https://www.googleapis.com/service_accounts/v1/jwk/securetoken@system.gserviceaccount.com";

let cachedKeys = null;
let keysExpiry = 0;

export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (request.method === "OPTIONS") {
      return new Response(null, { headers: corsHeaders() });
    }

    if (url.pathname === "/") {
      return json({ status: "RandomCall Backend is running" });
    }

    if (url.pathname !== "/match" || request.method !== "POST") {
      return json({ error: "Not found" }, 404);
    }

    try {
      const auth = request.headers.get("Authorization") || "";
      const token = auth.startsWith("Bearer ") ? auth.slice(7) : "";

      if (!token) return json({ error: "Login required" }, 401);

      const uid = await verifyFirebaseToken(token);
      if (!uid) return json({ error: "Invalid login token" }, 401);

      const body = await request.json();

      if (!["join", "status", "leave"].includes(body.action)) {
        return json({ error: "Invalid action" }, 400);
      }

      const id = env.ROOMS.idFromName("global-matchmaker");
      const room = env.ROOMS.get(id);

      return room.fetch("https://internal/match", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-User-ID": uid
        },
        body: JSON.stringify(body)
      });
    } catch (error) {
      return json({ error: "Request failed" }, 400);
    }
  }
};

async function verifyFirebaseToken(token) {
  try {
    const parts = token.split(".");
    if (parts.length !== 3) return null;

    const decode = value => {
      const normalized = value.replace(/-/g, "+").replace(/_/g, "/");
      return JSON.parse(atob(normalized));
    };

    const header = decode(parts[0]);
    const claims = decode(parts[1]);
    const now = Math.floor(Date.now() / 1000);

    if (
      header.alg !== "RS256" ||
      !header.kid ||
      claims.aud !== PROJECT_ID ||
      claims.iss !== `https://securetoken.google.com/${PROJECT_ID}` ||
      !claims.sub ||
      claims.sub.length > 128 ||
      claims.exp <= now ||
      claims.iat > now ||
      claims.auth_time > now
    ) return null;

    if (!cachedKeys || Date.now() > keysExpiry) {
      const response = await fetch(KEY_URL);
      if (!response.ok) return null;
      cachedKeys = await response.json();
      keysExpiry = Date.now() + 3600000;
    }

    const jwk = cachedKeys.keys.find(key => key.kid === header.kid);
    if (!jwk) return null;

    const publicKey = await crypto.subtle.importKey(
      "jwk",
      jwk,
      { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
      false,
      ["verify"]
    );

    const data = new TextEncoder().encode(parts[0] + "." + parts[1]);
    const signaturePart = parts[2].replace(/-/g, "+").replace(/_/g, "/");
    const signature = Uint8Array.from(
      atob(signaturePart),
      char => char.charCodeAt(0)
    );

    const valid = await crypto.subtle.verify(
      "RSASSA-PKCS1-v1_5",
      publicKey,
      signature,
      data
    );

    return valid ? claims.sub : null;
  } catch {
    return null;
  }
}

export class RandomCallRoom {
  constructor(ctx, env) {
    this.ctx = ctx;
    this.env = env;
  }

  async fetch(request) {
    const uid = request.headers.get("X-User-ID");
    if (!uid) return json({ error: "Unauthorized" }, 401);

    const body = await request.json();
    const now = Date.now();
    let result = { status: "waiting", matched: false };

    await this.ctx.storage.transaction(async txn => {
      let queue = await txn.get("queue") || [];
      const ownMatch = await txn.get(`match:${uid}`);

      if (body.action === "status") {
        if (ownMatch && ownMatch.expiresAt > now) {
          result = {
            status: "matched",
            matched: true,
            roomId: ownMatch.roomId,
            peerUid: ownMatch.peerUid
          };
        } else {
          result = { status: "waiting", matched: false };
        }
        return;
      }

      if (body.action === "leave") {
        queue = queue.filter(item => item.uid !== uid);
        await txn.put("queue", queue);

        if (ownMatch) {
          const peerMatch = await txn.get(`match:${ownMatch.peerUid}`);
          if (peerMatch && peerMatch.roomId === ownMatch.roomId) {
            await txn.delete(`match:${ownMatch.peerUid}`);
          }
          await txn.delete(`match:${uid}`);
        }

        result = { status: "left_queue" };
        return;
      }

      if (ownMatch && ownMatch.expiresAt > now) {
        result = {
          status: "matched",
          matched: true,
          roomId: ownMatch.roomId,
          peerUid: ownMatch.peerUid
        };
        return;
      }

      queue = queue.filter(item =>
        item.uid !== uid && now - item.time < 30000
      );

      const partner = queue.shift();

      if (partner) {
        const roomId = crypto.randomUUID();
        const expiresAt = now + 300000;

        await txn.put(`match:${uid}`, {
          roomId,
          peerUid: partner.uid,
          expiresAt
        });

        await txn.put(`match:${partner.uid}`, {
          roomId,
          peerUid: uid,
          expiresAt
        });

        result = {
          status: "matched",
          matched: true,
          roomId,
          peerUid: partner.uid
        };
      } else {
        queue.push({ uid, time: now });
        result = { status: "waiting", matched: false };
      }

      await txn.put("queue", queue);
    });

    return json(result);
  }
}

function corsHeaders() {
  return {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
    "Access-Control-Allow-Headers": "Content-Type, Authorization"
  };
}

function json(data, status = 200) {
  return new Response(JSON.stringify(data), {
    status,
    headers: {
      ...corsHeaders(),
      "Content-Type": "application/json"
    }
  });
}
