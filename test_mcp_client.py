import json
import subprocess
import time

# 启动 MCP 服务器
proc = subprocess.Popen(
    ['python', 'evidence_stamp/mcp_server.py'],
    stdin=subprocess.PIPE,
    stdout=subprocess.PIPE,
    stderr=subprocess.PIPE,
    text=True
)

# 发送 initialize 请求
init_req = {
    'jsonrpc': '2.0',
    'id': 1,
    'method': 'initialize',
    'params': {'protocolVersion': '2024-11-05', 'capabilities': {}, 'clientInfo': {'name': 'test', 'version': '1.0'}}
}
proc.stdin.write(json.dumps(init_req) + '\n')
proc.stdin.flush()

# 读取响应（带超时）
time.sleep(0.5)
response = proc.stdout.readline()
if response:
    result = json.loads(response)
    print('✅ MCP initialize:', result.get('method') or result.get('id'))
    if result.get('method') == 'initialize' or 'protocolVersion' in result.get('result', {}):
        print('✅ Server responsive')

# 清理
proc.terminate()
