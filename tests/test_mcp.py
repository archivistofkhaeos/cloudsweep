import asyncio

from fastmcp import Client

from cloudsweep.mcp_server import mcp


def test_mcp_server_registers_tools_and_enforces_gate():
    async def _run():
        async with Client(mcp) as client:
            tools = await client.list_tools()
            tool_names = {t.name for t in tools}
            assert {"scan_aws_waste", "demo_aws_waste", "get_iam_policy"}.issubset(tool_names)

            free_res = await client.call_tool("demo_aws_waste", {"pro_preview": False})
            free_text = str(free_res)
            assert "214.6" in free_text
            assert "vol-0a8f****" in free_text
            assert "LOCKED" in free_text

            pro_res = await client.call_tool("demo_aws_waste", {"pro_preview": True})
            pro_text = str(pro_res)
            assert "vol-0a8f92e14b7c3d102" in pro_text
            assert "aws ec2 delete-volume" in pro_text

    asyncio.run(_run())
