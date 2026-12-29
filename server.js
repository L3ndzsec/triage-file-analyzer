"use strict";

const http = require("http");
const fs = require("fs");
const path = require("path");

const HOST = "127.0.0.1";
const PORT = Number.parseInt(process.env.SFA_STATIC_PORT || "8686", 10);
const ROOT = path.resolve(__dirname);
const MIME = Object.freeze({
  ".html": "text/html; charset=utf-8", ".css": "text/css; charset=utf-8", ".js": "text/javascript; charset=utf-8",
  ".svg": "image/svg+xml", ".png": "image/png", ".json": "application/json; charset=utf-8", ".md": "text/markdown; charset=utf-8"
});

function reply(response, status, text) {
  response.writeHead(status, { "Content-Type": "text/plain; charset=utf-8", "X-Content-Type-Options": "nosniff", "Cache-Control": "no-store" });
  response.end(text);
}

function resolvePath(requestUrl) {
  let pathname;
  try { pathname = decodeURIComponent(new URL(requestUrl, `http://${HOST}:${PORT}`).pathname); } catch { return null; }
  const relative = pathname === "/" ? "index.html" : pathname.replace(/^\/+/, "");
  const resolved = path.resolve(ROOT, relative), prefix = `${ROOT}${path.sep}`;
  return resolved === ROOT || resolved.startsWith(prefix) ? resolved : null;
}

const server = http.createServer((request, response) => {
  if (request.method !== "GET" && request.method !== "HEAD") return reply(response, 405, "Method Not Allowed");
  const filePath = resolvePath(request.url);
  if (!filePath) return reply(response, 400, "Invalid request path");
  fs.stat(filePath, (error, stats) => {
    if (error || !stats.isFile()) return reply(response, 404, "Not Found");
    response.writeHead(200, { "Content-Type": MIME[path.extname(filePath).toLowerCase()] || "application/octet-stream", "Content-Length": stats.size, "X-Content-Type-Options": "nosniff", "Cache-Control": "no-store", "Referrer-Policy": "no-referrer" });
    if (request.method === "HEAD") return response.end();
    const stream = fs.createReadStream(filePath);
    stream.on("error", () => response.destroy());
    stream.pipe(response);
  });
});

server.on("error", error => {
  console.error(error.code === "EADDRINUSE" ? `Port ${PORT} is already in use. Change PORT in Start.bat.` : `Server failed: ${error.message}`);
  process.exitCode = 1;
});
server.listen(PORT, HOST, () => {
  console.log("File Triage Analyzer static server");
  console.log(`Open http://localhost:${PORT}`);
  console.log("The server only delivers static files. All analysis runs in the browser.");
  console.log("Press Ctrl-C to stop.");
});
