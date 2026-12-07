FROM python:3.13-slim
WORKDIR /app
COPY porchlight/ /app/porchlight/
RUN mkdir -p /data
VOLUME ["/data"]
# The compose file picks the module per service (porchlight.site or
# porchlight.collector) and the uid.
CMD ["python", "-m", "porchlight.site"]
