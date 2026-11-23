import asyncio
import logging
from framework.execution_engine import ExecutionEngine

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

async def test_cmdi_integration():
    print("Testing CMDi adapter resolution...")
    
    ee = ExecutionEngine()
    
    adapter = ee.resolve("command_injection_detection")
    if adapter is None:
        print("❌ ERROR: CommandInjectionAdapter not resolved by ExecutionEngine")
        return False
    
    print(f"✅ SUCCESS: Resolved adapter: {type(adapter).__name__}")
    
    # Test a dummy run
    result = adapter.run("http://example.com/?cmd=id")
    print(f"✅ Adapter execution completed. Result success: {result.success}")
    return True

if __name__ == "__main__":
    asyncio.run(test_cmdi_integration())
