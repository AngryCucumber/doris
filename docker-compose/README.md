# MassDB SQL Docker Compose Deployment

The image contains the complete root-build output, and these Compose files run
FE and BE on either `linux/amd64` or `linux/arm64` (using the host architecture
by default, or `DOCKER_DEFAULT_PLATFORM` when emulating). From the repository
root, load the image archive on every target server, then enter this directory:

```bash
docker load -i output/massdb-sql-2.0.5.tar
cd docker-compose
```

## Mounted configuration

Edit `conf/fe/fe.conf` and `conf/be/be.conf` on the host. Compose mounts these
directories read-only; the entrypoint copies their contents into the container
before startup, so certificates or other configuration files can also be added
there. Apply changes with `docker compose ... restart`.

`PRIORITY_NETWORKS` has the highest priority. If it is unset, an active
`priority_networks` value in the mounted configuration is preserved; otherwise
the entrypoint derives a `/24` network from `FE_IP` or `BE_IP`.

## Same server (default bridge network)

`docker-compose.yml` and `docker-compose.override.yml` are loaded automatically
by `docker compose`. Use profiles to control the services independently:

```bash
# FE only
docker compose --profile fe up -d
# BE only (start after FE is available)
docker compose --profile be up -d
# FE and BE together
docker compose --profile all up -d
```

Override the default bridge subnet/IPs or host ports with environment variables
(`MASSDB_SUBNET`, `MASSDB_FE_IP`, `MASSDB_BE_IP`, `MASSDB_FE_HTTPS_PORT`,
`MASSDB_BE_ARROW_PORT`, etc.) if they conflict with the host network. BE Arrow
Flight SQL defaults to `8051` (`conf/be/be.conf`) so it does not collide with
FE's default HTTPS port `8050`.

## Different servers (host networking)

Pair `docker-compose.yml` with `docker-compose.host.yml` so FE and BE advertise
routable host addresses. On the FE server:

```bash
FE_IP=10.0.0.10 \
  docker compose -f docker-compose.yml -f docker-compose.host.yml --profile fe up -d
```

On the BE server:

```bash
FE_HOST=10.0.0.10 BE_IP=10.0.0.11 \
  docker compose -f docker-compose.yml -f docker-compose.host.yml --profile be up -d
```

Allow FE ports `8030`, `8050` (HTTPS), `8070`, `9010`, `9020`, and `9030`, and
BE ports `8040`, `8051`, `8060`, `9050`, and `9060` through host firewalls. If
the advertised address is not IPv4 or the network is not `/24`, set
`PRIORITY_NETWORKS` explicitly (for example, `10.0.0.0/16`). Set `DATA_ROOT` to
choose persistent storage paths for cross-server deployment.

## Copyright notices and release materials

Open `/legal-notices` on the FE HTTP/HTTPS service, including before sign-in.
Full license and attribution texts are bundled under the UI's `legal/`
directory. The FE installation also contains `legal/FE-SOURCE-ACCESS.txt` and
the matching MariaDB source archive under `legal/sources/`; these source
archives are not served by the FE page.

Image maintainers must check the actual image filesystem and retain these
files when copying build output. The Compose image tag alone does not verify
its contents or source version. BE source and relinking material delivery,
base-image dependency review, and final image validation remain release tasks
in the [copyright implementation plan](../docs/massdb-sql-copyright-productization-plan.md).
