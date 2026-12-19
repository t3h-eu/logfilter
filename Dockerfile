FROM python:3.12-slim@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    LOGFILTER_BASE=/srv/logfilter

RUN apt-get update \
    && apt-get install -y --no-install-recommends openssh-client xz-utils \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd -r -g 1000 logfilter \
    && useradd -r -u 1000 -g logfilter -d /opt/logfilter -s /usr/sbin/nologin logfilter

WORKDIR /opt/logfilter

COPY requirements.lock /opt/logfilter/
RUN pip install --no-cache-dir --require-hashes -r requirements.lock

COPY logfilter/ /opt/logfilter/logfilter/
COPY scripts/ /usr/local/sbin/
RUN chmod 0755 /usr/local/sbin/logfilter-* \
    && ln -sf /usr/local/sbin/logfilter-stats /usr/local/bin/logfilter-stats \
    && mkdir -p /srv/logfilter/audit /srv/logfilter/features /srv/logfilter/models \
       /srv/logfilter/out/archive /srv/logfilter/out/poc-sink/syslog \
       /srv/logfilter/out/ready/incidents /srv/logfilter/out/spool/incidents \
       /srv/logfilter/replay /srv/logfilter/state/jobs \
       /srv/logfilter/in/done /srv/logfilter/in/incoming /srv/logfilter/in/json \
       /etc/logfilter/tls /var/lib/logfilter \
    && chown -R logfilter:logfilter /srv/logfilter /var/lib/logfilter \
    && chown -R root:logfilter /opt/logfilter /etc/logfilter \
    && find /opt/logfilter /etc/logfilter -type d -exec chmod 0750 {} + \
    && find /opt/logfilter /etc/logfilter -type f -exec chmod 0640 {} +

USER logfilter
EXPOSE 8443 9600
