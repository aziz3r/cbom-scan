FROM python:3.12-slim AS build
WORKDIR /build
COPY pyproject.toml README.md ./
COPY src ./src
RUN pip wheel --no-cache-dir --wheel-dir /wheels .

FROM python:3.12-slim
# La commande openssl sert uniquement à lire le groupe TLS négocié.
RUN apt-get update \
 && apt-get install -y --no-install-recommends openssl \
 && rm -rf /var/lib/apt/lists/*
COPY --from=build /wheels /wheels
RUN pip install --no-cache-dir --no-index --find-links /wheels cbom-scan && rm -rf /wheels \
 && useradd --create-home --uid 10001 scanner
USER scanner
WORKDIR /home/scanner
ENTRYPOINT ["cbom-scan"]
CMD ["--help"]
