# Egress allowlist for assurance containers (docs/ASSURANCE.md). Containers on the internal
# Docker network `sentinel-assure` have no route out; this proxy, attached to that network and
# to the default bridge, forwards only to the hosts in allowlist.txt and logs every request.
FROM alpine:3.21
RUN apk add --no-cache tinyproxy
COPY tinyproxy.conf /etc/tinyproxy/tinyproxy.conf
COPY allowlist.txt /etc/tinyproxy/allowlist.txt
EXPOSE 8888
CMD ["tinyproxy", "-d", "-c", "/etc/tinyproxy/tinyproxy.conf"]
