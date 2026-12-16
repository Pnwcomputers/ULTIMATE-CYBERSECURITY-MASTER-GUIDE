# Archived runtime for benign offline lab inputs only.
FROM ubuntu@sha256:2cdbdced2e493da98397988c0b9d4da21e8d4e4294a9bda51ee17d2df95e246a
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update -qq && apt-get install -y --no-install-recommends ca-certificates software-properties-common python3 python3-venv \
    && add-apt-repository -y ppa:oisf/suricata-stable && apt-get update -qq \
    && mapfile -t versions < <(apt-cache madison suricata | awk -F '|' '$3 ~ /ppa\.launchpad(content)?\.net\/oisf\/suricata-stable\/ubuntu/ {gsub(/^[ \t]+|[ \t]+$/, "", $2); v=$2; sub(/^[0-9]+:/, "", v); if (v == "8.0.9" || index(v, "8.0.9-") == 1) print $2}' | sort -u) \
    && test "${#versions[@]}" -eq 1 \
    && echo 'wireshark-common wireshark-common/install-setuid boolean false' | debconf-set-selections \
    && apt-get install -y --no-install-recommends "suricata=${versions[0]}" tshark sleuthkit \
    && suricata -V | grep -F "version 8.0.9 " \
    && mkdir -p /opt/evidence && dpkg-query -W > /opt/evidence/dpkg.tsv
COPY requirements-lab.txt /opt/evidence/requirements-lab.txt
RUN python3 -m venv /opt/venv \
    && /opt/venv/bin/python -m pip download --only-binary=:all: --dest /opt/evidence/wheels -r /opt/evidence/requirements-lab.txt pySigma-backend-sqlite==2.1.1 volatility3==2.28.2 \
    && (cd /opt/evidence/wheels && sha256sum -- *.whl > ../wheel-sha256.txt) \
    && /opt/venv/bin/python -m pip install --no-index --find-links=/opt/evidence/wheels -r /opt/evidence/requirements-lab.txt pySigma-backend-sqlite==2.1.1 volatility3==2.28.2 \
    && /opt/venv/bin/python -m pip check \
    && /opt/venv/bin/python -m pip freeze > /opt/evidence/python-freeze.txt
ENV PATH="/opt/venv/bin:${PATH}"
WORKDIR /work
