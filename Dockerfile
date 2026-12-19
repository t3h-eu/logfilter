FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    LOGFILTER_BASE=/srv/logfilter

RUN apt-get update \
    && apt-get install -y --no-install-recommends openssh-client xz-utils \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd -r -g 1000 logfilter \
    && useradd -r -u 1000 -g logfilter -d /opt/logfilter -s /usr/sbin/nologin logfilter

WORKDIR /opt/logfilter

COPY requirements.txt /opt/logfilter/
RUN pip install --no-cache-dir -r requirements.txt

COPY logfilter/ /opt/logfilter/logfilter/
COPY scripts/ /usr/local/sbin/
RUN chmod 0755 /usr/local/sbin/logfilter-* \
    && ln -sf /usr/local/sbin/logfilter-stats /usr/local/bin/logfilter-stats \
    && mkdir -p /srv/logfilter/audit /srv/logfilter/features /srv/logfilter/models \
       /srv/logfilter/out/archive /srv/logfilter/out/poc-sink/syslog \
       /srv/logfilter/out/ready/incidents /srv/logfilter/out/spool/incidents \
       /srv/logfilter/replay /srv/logfilter/state/jobs \
       /srv/logfilter/in/done /srv/logfilter/in/incoming /srv/logfilter/in/json \
       /etc/logfilter/tls \
    && chown -R logfilter:logfilter /srv/logfilter /opt/logfilter /etc/logfilter

USER logfilter
EXPOSE 8443 9600
