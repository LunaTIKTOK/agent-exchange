# agent-exchange — stdlib-only Python, no build step.
# cryptography is the vendored ed25519 module's documented prod path
# (real Ed25519 via the library instead of the pure-python fallback);
# it is a $0 wheel install, no compiler needed.
FROM python:3.12-slim
WORKDIR /app
COPY . /app
RUN pip install --no-cache-dir cryptography \
    && chmod +x deploy/start.sh
EXPOSE 8471
CMD ["./deploy/start.sh"]
