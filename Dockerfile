# 必须用 bookworm：它带 nftables 1.0.6，与 fnOS 宿主机版本一致。
# trixie 的 nft 1.1.3 生成的 socket cgroupv2 规则在本内核上不计数（实测）。
FROM python:3.12-slim-bookworm

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    MALLOC_ARENA_MAX=2 \
    MALLOC_MMAP_THRESHOLD_=131072 \
    MALLOC_TRIM_THRESHOLD_=131072

RUN apt-get update \
 && apt-get install -y --no-install-recommends nftables nethogs ca-certificates \
 && rm -rf /var/lib/apt/lists/*

RUN pip install --no-cache-dir -i https://pypi.tuna.tsinghua.edu.cn/simple flask==3.0.3

WORKDIR /app
COPY app /app

EXPOSE 9877
CMD ["python", "main.py"]
