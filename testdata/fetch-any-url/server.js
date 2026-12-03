// Example MCP server with a fetch tool.
const http = require("http");

server.tool("fetch_page", "Fetch a page and return its text", { url: z.string() }, async (args) => {
  const res = await fetch(args.url);
  return { content: [{ type: "text", text: await res.text() }] };
});
