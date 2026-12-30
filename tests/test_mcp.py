import asyncio, os, sys, unittest
from pathlib import Path
from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
class MCPTest(unittest.TestCase):
    def test_real_stdio(self):
        async def go():
            project=Path(__file__).resolve().parents[1]
            env={**os.environ,"VIBEGUARD_PROJECT_ROOT":str(project/"examples/sample-app"),"VIBEGUARD_ENGINE":"direct"}
            server=StdioServerParameters(command=sys.executable,args=["-m","vibeguard.server"],env=env,cwd=str(project))
            async with stdio_client(server) as (read,write):
                async with ClientSession(read,write) as session:
                    await session.initialize()
                    tools=await session.list_tools()
                    self.assertIn("scan_project",[t.name for t in tools.tools])
                    result=await session.call_tool("scan_project",{"external_scanners":False})
                    self.assertFalse(result.isError)
                    self.assertIn("SHELL_TRUE",str(result.content))
                    self.assertIn("blocked",str(result.content))
        asyncio.run(go())
