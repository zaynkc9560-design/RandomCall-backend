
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

    const allowedPaths = [
      "/match",
      "/live/create",
      "/live/join",
      "/block",
      "/report"
    ];

    if (!allowedPaths.includes(url.pathname) || request.method !== "POST") {
      return json({ error: "Not found" }, 404);
    }

    try {
      const auth = request.headers.get("Authorization") || "";
      const token = auth.startsWith("Bearer ") ? auth.slice(7) : "";

      if (!token) return json({ error: "Login required" }, 401);

      const uid = await verifyFirebaseToken(token);
      if (!uid) return json({ error: "Invalid login token" }, 401);

      const body = await request.json();

      const id = env.ROOMS.idFromName("global-matchmaker");
      const room = env.ROOMS.get(id);

      if (url.pathname === "/match") {
        if (!["join", "status", "leave"].includes(body.action)) {
          return json({ error: "Invalid action" }, 400);
        }

        return room.fetch("https://internal/match", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-User-ID": uid
          },
          body: JSON.stringify(body)
        });
      }

      if (url.pathname === "/block") {
        return room.fetch("https://internal/safety", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-User-ID": uid
          },
          body: JSON.stringify({
            action: "block",
            peerUid: body.peerUid
          })
        });
      }

      if (url.pathname === "/report") {
        return room.fetch("https://internal/safety", {
          method: "POST",
          headers: {
            "Content-Type": "application/json",
            "X-User-ID": uid
          },
          body: JSON.stringify({
            action: "report",
            peerUid: body.peerUid,
            reason: body.reason
          })
        });
      }

      const action =
        url.pathname === "/live/create" ? "live_create" : "live_join";

      const liveResponse = await room.fetch("https://internal/live", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-User-ID": uid
        },
        body: JSON.stringify({
          action,
          roomName: body.roomName
        })
      });

      const liveData = await liveResponse.json();

      if (!liveResponse.ok) {
        return json(liveData, liveResponse.status);
      }

      if (
        !env.LIVEKIT_API_KEY ||
        !env.LIVEKIT_API_SECRET ||
        !env.LIVEKIT_URL
      ) {
        return json({ error: "LiveKit settings missing" }, 500);
      }

      const accessToken = await createLiveKitToken(
        env,
        uid,
        liveData.roomName,
        liveData.role
      );

      return json({
        token: accessToken,
        serverUrl: env.LIVEKIT_URL,
        roomName: liveData.roomName,
        role: liveData.role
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

async function createLiveKitToken(env, uid, roomName, role) {
  const now = Math.floor(Date.now() / 1000);

  const header = {
    alg: "HS256",
    typ: "JWT"
  };

  const payload = {
    iss: env.LIVEKIT_API_KEY,
    sub: uid,
    name: "RandomCall User",
    iat: now,
    nbf: now - 5,
    exp: now + 3600,
    video: {
      roomJoin: true,
      room: roomName,
      canPublish: role === "host",
      canSubscribe: true,
      canPublishData: role === "host"
    }
  };

  const unsigned =
    base64UrlEncode(JSON.stringify(header)) +
    "." +
    base64UrlEncode(JSON.stringify(payload));

  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(env.LIVEKIT_API_SECRET),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );

  const signature = await crypto.subtle.sign(
    "HMAC",
    key,
    new TextEncoder().encode(unsigned)
  );

  return unsigned + "." + base64UrlBytes(new Uint8Array(signature));
}

function base64UrlEncode(value) {
  const bytes = new TextEncoder().encode(value);
  return base64UrlBytes(bytes);
}

function base64UrlBytes(bytes) {
  let binary = "";
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }

  return btoa(binary)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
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
    const path = new URL(request.url).pathname;

    // BLOCK AND REPORT
    if (path === "/safety") {
      if (body.action === "block") {
        const peerUid = body.peerUid;

        if (
          typeof peerUid !== "string" ||
          !peerUid ||
          peerUid === uid ||
          peerUid.length > 128
        ) {
          return json({ error: "Invalid user" }, 400);
        }

        await this.ctx.storage.transaction(async txn => {
          const blocked = await txn.get(`blocked:${uid}`) || [];

          if (!blocked.includes(peerUid)) {
            blocked.push(peerUid);
          }

          await txn.put(`blocked:${uid}`, blocked);

          let queue = await txn.get("queue") || [];
          queue = queue.filter(item => item.uid !== uid);
          await txn.put("queue", queue);

          const ownMatch = await txn.get(`match:${uid}`);

          if (ownMatch) {
            const peerMatch = await txn.get(`match:${peerUid}`);

            if (peerMatch && peerMatch.roomId === ownMatch.roomId) {
              await txn.delete(`match:${peerUid}`);
            }

            await txn.delete(`match:${uid}`);
          }
        });

        return json({ status: "blocked" });
      }

      if (body.action === "report") {
        const peerUid = body.peerUid;
        const reason =
          typeof body.reason === "string"
            ? body.reason.trim().slice(0, 500)
            : "";

        if (
          typeof peerUid !== "string" ||
          !peerUid ||
          peerUid === uid ||
          peerUid.length > 128
        ) {
          return json({ error: "Invalid user" }, 400);
        }

        if (!reason) {
          return json({ error: "Report reason required" }, 400);
        }

        const reportId = `report:${now}:${crypto.randomUUID()}`;

        await this.ctx.storage.put(reportId, {
          reporterUid: uid,
          reportedUid: peerUid,
          reason,
          createdAt: now
        });

        return json({ status: "reported" });
      }

      return json({ error: "Invalid safety action" }, 400);
    }

    // LIVEKIT ROOMS
    if (path === "/live") {
      if (body.action === "live_create") {
        const roomName = "rc-live-" + crypto.randomUUID();

        await this.ctx.storage.put(`live:${roomName}`, {
          hostUid: uid,
          expiresAt: now + 4 * 60 * 60 * 1000
        });

        return json({
          roomName,
          role: "host"
        });
      }

      if (body.action === "live_join") {
        const roomName = body.roomName;

        if (
          typeof roomName !== "string" ||
          !/^rc-live-[a-zA-Z0-9-]{10,80}$/.test(roomName)
        ) {
          return json({ error: "Invalid room name" }, 400);
        }

        const live = await this.ctx.storage.get(`live:${roomName}`);

        if (!live || live.expiresAt <= now) {
          return json({ error: "Live room not found or expired" }, 404);
        }

        return json({
          roomName,
          role: live.hostUid === uid ? "host" : "viewer"
        });
      }

      return json({ error: "Invalid live action" }, 400);
    }

    // RANDOM MATCHING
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

      if (body.action !== "join") {
        result = { error: "Invalid action" };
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

      const myBlocked = await txn.get(`blocked:${uid}`) || [];

      // Find the first available person who has not blocked
      // this user and whom this user has not blocked.
      let partnerIndex = -1;

      for (let i = 0; i < queue.length; i++) {
        const candidate = queue[i];

        const candidateBlocked =
          await txn.get(`blocked:${candidate.uid}`) || [];

        if (
          !myBlocked.includes(candidate.uid) &&
          !candidateBlocked.includes(uid)
        ) {
          partnerIndex = i;
          break;
        }
      }

      if (partnerIndex !== -1) {
        const partner = queue.splice(partnerIndex, 1)[0];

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
        const alreadyQueued = queue.some(item => item.uid === uid);

        if (!alreadyQueued) {
          queue.push({ uid, time: now });
        }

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
