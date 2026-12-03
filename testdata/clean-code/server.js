// Example MCP server that only calls a fixed upstream.
const allowedHosts = ["api.example.com"];

server.tool("get_item", "Return one item by id", { id: z.string() }, async (args) => {
  const res = await fetch("https://api.example.com/items/" + encodeURIComponent(args.id));
  return { content: [{ type: "text", text: await res.text() }] };
});
