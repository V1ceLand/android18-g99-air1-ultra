import subprocess
import pathlib
import shlex

BASE = pathlib.Path(r'D:\Android18-GSI\diagnostics')

def root(command, name=None, timeout=30):
    result = subprocess.run(['adb', 'exec-out', '/debug_ramdisk/su -c ' + shlex.quote(command)], capture_output=True, timeout=timeout)
    data = result.stdout + result.stderr
    if name:
        (BASE / name).write_bytes(data)
    return data

if __name__ == '__main__':
    import sys
    print(root(sys.argv[1], sys.argv[2] if len(sys.argv)>2 else None).decode(errors='replace'))
