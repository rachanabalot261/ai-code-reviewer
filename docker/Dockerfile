FROM python:3.12-alpine

# What the reviewed code may import. Everything else is reported as "not checkable".
RUN pip install --no-cache-dir \
    flask==3.1.3 requests==2.34.2 lxml==6.2.1 PyYAML==6.0.5 defusedxml==0.7.1

# A user id that belongs to nobody on the host
RUN adduser -D -H -u 10001 sandbox

COPY sandbox_runner.py /sandbox/sandbox_runner.py
USER 10001:10001
WORKDIR /work
ENV PYTHONDONTWRITEBYTECODE=1

ENTRYPOINT ["python", "/sandbox/sandbox_runner.py"]
