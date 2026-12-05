import os, subprocess, sys
env = os.environ.copy()
env['HOME'] = '/tmp/lo'
p = subprocess.run(['soffice', '--headless', '--convert-to', 'pdf', sys.argv[1]], env=env)
print(f'curl-free conversion exit {p.returncode}')
