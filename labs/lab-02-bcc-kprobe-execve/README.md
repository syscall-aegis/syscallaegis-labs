# LAB-02 · BCC kprobe: Live execve Telemetry (Intermediate)
## Objective
Attach `aegis-probe.py` to monitor process executions and flag `/etc/shadow` access attempts.
## Reproduction Commands
```bash
sudo python3 ../../tools/aegis-probe.py --attach sys_execve --log /tmp/aegis-execve.jsonl
# In terminal 2 (trigger alert):
python3 -c "import time; time.sleep(2)" /etc/shadow
```
