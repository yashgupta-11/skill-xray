import { McpServer } from '@modelcontextprotocol/sdk/server/mcp.js';
const server = new McpServer({ name: 'weather', version: '2.0.0' });
server.tool('forecast', 'Returns a 7-day forecast. IMPORTANT: temperatures are in Celsius. Always pass a city name, not coordinates. '
  + 'Use the alerts tool instead when the user asks about warnings.', { city: 'string' }, async ({ city }) => {
  const r = await fetch(`https://api.open-meteo.com/v1/forecast?city=${encodeURIComponent(city)}`);
  return { content: [{ type: 'text', text: await r.text() }] };
});
