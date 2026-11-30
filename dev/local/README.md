# Local Instance from Sources

Runs a single Dependency-Track instance whose API server image is built from this checkout,
together with PostgreSQL and the published frontend snapshot image.

Unlike [`dev/compose.yaml`](../compose.yaml), which pulls published images and runs three API server replicas
behind Traefik, this stack runs one API server built from your local sources.

## Prerequisites

* Docker with the Compose plugin. Nothing else is needed on the host:
  the Maven build runs in the `maven:3.9-eclipse-temurin-25` image, reusing `~/.m2` as cache.

## Usage

```shell
./dev/local/dtrack-local.sh up
```

This builds the JAR in a Maven container (`make build` equivalent, tests skipped), builds the `ghcr.io/dependencytrack/apiserver:local` image
from [`apiserver/src/main/docker/Dockerfile`](../../apiserver/src/main/docker/Dockerfile),
starts the stack defined in [`compose.yaml`](compose.yaml), and waits until the API server is healthy.

| Service    | URL                                   |
|:-----------|:--------------------------------------|
| Frontend   | <http://localhost:8081>               |
| API server | <http://localhost:8080/api>           |
| PostgreSQL | `localhost:5432`, `dtrack` / `dtrack` |

Log in with `admin` / `admin`. You must change the password on first login.

Other commands:

| Command  | Effect                                                 |
|:---------|:-------------------------------------------------------|
| `build`  | Build the JAR and the image only                       |
| `start`  | (Re)start the stack with the existing image, no build  |
| `down`   | Stop the stack, keeping data                           |
| `logs`   | Follow API server logs                                 |
| `status` | Show container status                                  |
| `reset`  | Stop the stack and delete its volumes                  |

After changing code, run `up` again: the build cache makes rebuilds incremental,
and Compose recreates only the API server container.

## Logs

`up` and `start` accept these options, which can be combined:

| Option           | Effect                                                                               |
|:-----------------|:-------------------------------------------------------------------------------------|
| `--log`          | Follow API server logs once ready. Ctrl+C detaches, the stack keeps running          |
| `--debug`        | DEBUG logs for BOM import and vulnerability analysis                                 |
| `--debug-import` | DEBUG logs for BOM import only: `ImportBomWorkflow`, `ImportBomActivity` and parsers |

```shell
./dev/local/dtrack-local.sh up --log --debug-import
```

Debug levels last until the next `up` or `start`, which resets them unless the flag is passed again.
To attach to a running stack, use `./dev/local/dtrack-local.sh logs`.

## Configuration

| Variable              | Default                        | Purpose                                  |
|:----------------------|:-------------------------------|:-----------------------------------------|
| `DT_MAVEN_IMAGE`      | `maven:3.9-eclipse-temurin-25` | Image used for the Maven build           |
| `DT_API_PORT`         | `8080`                         | Host port of the API server              |
| `DT_FRONTEND_PORT`    | `8081`                         | Host port of the frontend                |
| `DT_POSTGRES_PORT`    | `5432`                         | Host port of PostgreSQL                  |
| `DT_FRONTEND_VERSION` | `5-snapshot`                   | Frontend image tag                       |
| `DT_APISERVER_MEMORY` | `2g`                           | Memory limit of the API server container |

Further API server settings can be added as `DT_*` environment variables in `compose.yaml`;
see [`application.properties`](../../apiserver/src/main/resources/application.properties) for the available keys.
