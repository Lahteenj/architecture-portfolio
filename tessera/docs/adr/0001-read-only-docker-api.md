# ADR-0001: Read the Docker API through a read-only socket proxy

**Status:** Accepted

**Context.** An inventory needs the Docker Engine API. Access to `docker.sock` is equivalent to root on the host: anything that can talk to it can start a privileged container. A security tool that holds that power becomes the most attractive target on the platform.

**Decision.** Tessera never mounts `docker.sock`. A socket proxy (`tecnativa/docker-socket-proxy`) mounts it and allows only `GET` on containers, networks and events (`POST=0`, every other API section off). The proxy sits on `tessera-ctl`, an `internal` network with Tessera as its only other member.

**Consequences.** A compromised Tessera can list containers but cannot start, stop, exec or pull. The proxy itself still holds the socket: it is a small, single-purpose component, pinned by tag, read-only root filesystem, `no-new-privileges`. Container inspect output includes environment variables: anything secret passed as env is readable by Tessera. That is one more reason secrets should be files, not env (see jari-stack ADR-0007).
