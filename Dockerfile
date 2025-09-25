FROM python:3.12-slim

WORKDIR /app

COPY requirements.txt /app/requirements.txt
COPY portable_secret_cli.py /bin/portable_secret_cli.py

RUN pip install -r /app/requirements.txt

ENTRYPOINT ["/bin/portable_secret_cli.py"]
