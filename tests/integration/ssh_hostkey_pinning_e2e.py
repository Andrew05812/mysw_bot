#!/usr/bin/env python3
"""ФА-3 e2e: закреплённые host keys против реального sshd (запуск ВНУТРИ образа mybot).

K1 правильный pin            -> host_run выполняет команду
K2 неизвестный host key      -> отказ, side-effect НЕ исполнен
K3 изменённый host key       -> отказ, side-effect НЕ исполнен
K4 VpsOps встроенный pin     -> реальный read-only status() на VPS
K5 VpsOps pin без записи     -> transport-ошибка, до соединения не доходим

Запуск (.pre-deploy или post-deploy):
  docker run --rm --network host --user 1000:1000 --cap-drop=ALL \
    --security-opt=no-new-privileges=true --env-file $ENV_FILE \
    -e DOCKER_HOST=tcp://127.0.0.1:2375 \
    -v /home/adelf/.ssh/mybot_botkey:/run/secrets/mybot_ssh_key:ro \
    -v /home/adelf/.ssh/swbot_ops:/run/secrets/swbot_ops_key:ro \
    -v <repo>:/repo:ro <image> python3 /repo/tests/integration/ssh_hostkey_pinning_e2e.py
Маркеры side-effect: /tmp/fa3_k2_<pid>, /tmp/fa3_k3_<pid> на GMKtec (уникальны,
создаются ТОЛЬКО при поломке проверки — останутся как доказательство).
"""
import json
import os
import sys
import tempfile

sys.path.insert(0, "/app")
import bot
import access_center as ac

results = {}

def check(name, cond, detail=""):
    results[name] = {"pass": bool(cond), "detail": str(detail)[:300]}

# K1
out = bot.host_run("echo FA3_K1_OK", timeout=15)
check("K1_correct_pin", out.strip() == "FA3_K1_OK", out)

# K2: pin без записи [172.17.0.1]:2222 -> unknown host key
lines = open("/app/ssh_known_hosts", encoding="utf-8").readlines()
tmp = tempfile.NamedTemporaryFile("w", suffix=".kh", delete=False)
for line in lines:
    if not line.startswith("[172.17.0.1]"):
        tmp.write(line)
tmp.close()
orig = bot.SSH_KNOWN_HOSTS
marker2 = "/tmp/fa3_k2_%d" % os.getpid()
bot.SSH_KNOWN_HOSTS = tmp.name
try:
    out = bot.host_run("touch " + marker2, timeout=15)
    check("K2_unknown_key_rejected",
          "Host key verification failed" in out or out.startswith("\u274c"), out)
finally:
    bot.SSH_KNOWN_HOSTS = orig
os.unlink(tmp.name)
out = bot.host_run("test -e " + marker2 + " && echo EXISTS || echo ABSENT", timeout=10)
check("K2_no_side_effect", "ABSENT" in out, out)

# K3: pin с ЧУЖИМ валидным ключом на [172.17.0.1]:2222 -> changed host key
vps_line = None
for line in lines:
    if line.startswith("100.116.216.113 ssh-ed25519"):
        vps_line = "[172.17.0.1]:2222 " + line.split(" ", 1)[1]
        break
if not vps_line:
    raise SystemExit("FAIL: нет VPS ed25519 строки в /app/ssh_known_hosts")
tmp = tempfile.NamedTemporaryFile("w", suffix=".kh", delete=False)
tmp.write(vps_line + "\n")
tmp.close()
marker3 = "/tmp/fa3_k3_%d" % os.getpid()
bot.SSH_KNOWN_HOSTS = tmp.name
try:
    out = bot.host_run("touch " + marker3, timeout=15)
    check("K3_changed_key_rejected",
          "Host key verification failed" in out
          or "IDENTIFICATION HAS CHANGED" in out
          or out.startswith("\u274c"), out)
finally:
    bot.SSH_KNOWN_HOSTS = orig
os.unlink(tmp.name)
out = bot.host_run("test -e " + marker3 + " && echo EXISTS || echo ABSENT", timeout=10)
check("K3_no_side_effect", "ABSENT" in out, out)

# K4: VpsOps с встроенным pin -> реальный read-only status на VPS
ops = ac.VpsOps(
    os.environ.get("SWBOT_OPS_HOST", "100.116.216.113"),
    os.environ.get("SWBOT_OPS_USER", "adelf"),
    os.environ.get("SWBOT_OPS_KEY", "/run/secrets/swbot_ops_key"),
)
res = ops.status()
check("K4_vpsops_real", res.get("ok") is True, json.dumps(res, ensure_ascii=False))

# K5: VpsOps с pin без записи -> transport-ошибка
tmp = tempfile.NamedTemporaryFile("w", suffix=".kh", delete=False)
tmp.write("# empty pin\n")
tmp.close()
saved = ac.KNOWN_HOSTS_PATH
ac.KNOWN_HOSTS_PATH = tmp.name
try:
    res = ops.status()
    check("K5_vpsops_wrong_pin",
          res.get("ok") is False and str(res.get("error", "")).startswith("transport:"),
          json.dumps(res, ensure_ascii=False))
finally:
    ac.KNOWN_HOSTS_PATH = saved
os.unlink(tmp.name)

print("FA3_E2E " + json.dumps(results, ensure_ascii=False))
fails = [k for k, v in results.items() if not v["pass"]]
if fails:
    print("FA3_E2E_FAILS " + ",".join(fails))
sys.exit(1 if fails else 0)
