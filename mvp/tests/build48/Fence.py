"""Static gate on the exact extracted shell inputs, before any execution."""
import re
import sys
from pathlib import Path

TOOLS = 'netstat route ifconfig launchctl kill killall pkill ps pgrep networksetup scutil dscacheutil sudo osascript dscl pfctl'.split()
NAMES = '|'.join(TOOLS)
RAW = re.compile(r'(?:/(?:usr/)?(?:s?bin)/|(?:^|[;&|(\x60]|\b(?:then|do|if|else|command|exec|builtin|env)\s)\s*(?:!\s*)?)(?:' + NAMES + r')(?=$|[^a-zA-Z0-9_])', re.M)
def check(text):
    if not text.strip():
        raise ValueError('empty extraction')
    for line in text.splitlines():
        if line.lstrip().startswith('#'):
            continue
        if RAW.search(line) or '/sbin/' in line:
            raise ValueError('unmocked tool in fixture: ' + line[:80])

def selftest():
    for name in TOOLS:
        for prefix in ('', '  ', '/sbin/', '/usr/bin/', 'command ', 'x=$(', 'if ! ', 'true; '):
            try:
                check(prefix + name + ' sentinel')
            except ValueError:
                continue
            raise AssertionError(name)
    check('fake_route test\nfake_netstat test')

if __name__ == '__main__':
    selftest()
    for path in sys.argv[1:]:
        check(Path(path).read_text())
    print('offline fence passed', len(TOOLS)*8, 'negative checks;', len(sys.argv)-1, 'fragments')
