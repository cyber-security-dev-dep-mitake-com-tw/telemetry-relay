FROM python:3.12-slim
WORKDIR /app
RUN groupadd -g 10001 relay && useradd -u 10001 -g 10001 relay && mkdir /state && chown 10001:10001 /state
COPY relay /app/relay
COPY config/policy.json /app/config/policy.json
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1 RELAY_LEDGER=/state/usage.sqlite3
USER 10001:10001
EXPOSE 8080
ENTRYPOINT ["python","-m","relay"]
CMD ["serve","--host","0.0.0.0"]
