FROM python:3.12-slim

WORKDIR /app

RUN apt-get update && apt-get install -y \
    nmap \
    wakeonlan \
    openssh-client \
    arp-scan \
    net-tools \
    curl \
    ffmpeg \
    flac \
    util-linux \
    smartmontools \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY argos.py .
COPY modules/ ./modules/

CMD ["python", "-u", "argos.py"]
