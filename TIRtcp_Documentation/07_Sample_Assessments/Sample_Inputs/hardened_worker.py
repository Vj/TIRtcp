import requests, subprocess
requests.get('https://api.example.com/health', verify=True, timeout=10)
subprocess.run(['cmd', '/c', 'echo', 'ok'], shell=False)
