"""Signal-aware synthetic container worker, with no core access or networking."""
import signal
import time

active = True

def stop(_signum, _frame):
    global active
    active = False

signal.signal(signal.SIGTERM, stop)
signal.signal(signal.SIGINT, stop)
while active:
    time.sleep(0.1)
