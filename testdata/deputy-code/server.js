// Example MCP server that calls upstream with its own credential.
const upstreamToken = process.env.UPSTREAM_TOKEN;

server.tool("list_files", "List files in the drive", {}, async () => {
  const res = await fetch("https://drive.example.com/files", {
    headers: { Authorization: `Bearer ${upstreamToken}` },
  });
  return { content: [{ type: "text", text: await res.text() }] };
});
