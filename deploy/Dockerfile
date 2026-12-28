# Linux amd64/arm64 image. Build from the repository root:
#   docker build -f deploy/Dockerfile -t vulnsniper .
FROM python:3.11-slim-bookworm

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl git unzip tar \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /opt/vulnsniper
COPY . .
RUN python deploy/install.py --no-venv \
    && useradd --create-home --shell /usr/sbin/nologin vulnsniper \
    && mkdir -p output targets sourcemap_output \
    && chown -R vulnsniper:vulnsniper /opt/vulnsniper

USER vulnsniper
ENV PYTHONUNBUFFERED=1
EXPOSE 8788

# Override the command. Examples:
#   python main.py /src --client
#   python batch_scanner.py -i in_scope_domains.txt -o out_scope_domains.txt
#   python -m dashboard
ENTRYPOINT ["python"]
CMD ["main.py", "--help"]
