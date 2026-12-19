console.log("Hello via Bun!");

import http from "http";
import httpProxy from "http-proxy";

const proxy = httpProxy.createProxyServer({});
const targets = [
  "http://127.0.0.1:8080",
  "http://127.0.0.1:8080",
  "http://127.0.0.1:8080",
];

let index = 0;

http
  .createServer((req, res) => {
    const target = targets[index];
    index = (index + 1) % targets.length; // Round-robin

    console.log(`→ Forwarding ${req.method} ${req.url} to ${target}`);
    proxy.web(req, res, { target }, (err) => {
      console.error("Proxy error:", err.message);
      res.writeHead(502);
      res.end("Bad gateway");
    });
  })
  .listen(8081, () => console.log("Load balancer running on port 8081"));
