FROM python:3.14-slim
WORKDIR /app
RUN apt-get update && apt-get install -y --no-install-recommends nftables && rm -rf /var/lib/apt/lists/*
COPY pyproject.toml ./
RUN python -c 'import tomllib, subprocess, sys; deps = tomllib.load(open("pyproject.toml", "rb"))["project"]["dependencies"]; subprocess.check_call([sys.executable, "-m", "pip", "install", "--no-cache-dir", *deps])'
COPY guard.py detector.py control.py tgbot.py secret_config.py ./
ENTRYPOINT ["python", "-u", "guard.py"]
