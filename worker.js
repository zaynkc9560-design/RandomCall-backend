export default {
  async fetch(request, env) {
    const url = new URL(request.url);

    if (request.method === "OPTIONS") {
      return new Response(null, {
        headers: corsHeaders()
      });
    }

    if (url.pathname === "/") {
      return json({ status: "RandomCall Backend is running" });
    }

    if (url.pathname.startsWith("/room/")) {
      const roomId = url.pathname.split("/")[2];

      if (!roomId || !/^[a-zA-Z0-9_-]{1,100}$/.test(roomId)) {
        return json({ error: "Invalid room ID" }, 400);
      }

      const id = env.ROOMS.idFromName(roomId);
      const room = env.ROOMS.get(id);
      return room.fetch(request);
    }

    return json({ error: "Not found" }, 404);
  }
};

export class RandomCallRoom {
  constructor(ctx, env) {
    this.ctx = ctx;
    this.env = env;
  }

  async fetch(request) {
    return json({
      status: "Room is ready",
      message: "RandomCall room endpoint is working"
    });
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
