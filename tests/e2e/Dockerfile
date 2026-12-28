# For the test of the installed service in tests/e2e/systemd: the service, and a scripted peer over a veth pair
FROM debian:trixie
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      python3 python3-gi dbus dbus-daemon bluez fuse3 iproute2 procps ca-certificates sudo \
    && rm -rf /var/lib/apt/lists/*
RUN useradd -m -u 1000 tester
