FROM python:3.11-slim
WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    iproute2 procps sudo util-linux openssh-client \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN python3 -m pip install --no-cache-dir -r requirements.txt

# --chmod=644: checkout on the server runs under UMask=0077 (mybot-deploy.service);
# without this, COPY would bake unreadable 600/root files into the image.
COPY --chmod=644 *.py ./
# ФА-3: закреплённые host keys для host_run/VpsOps (StrictHostKeyChecking=yes)
COPY --chmod=644 ssh_known_hosts ./ssh_known_hosts


CMD ["python3", "bot.py"]
