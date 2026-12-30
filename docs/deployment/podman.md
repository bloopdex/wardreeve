# Podman

Everything here that is written for Docker is Compose, and Podman runs it. It needs no service in the background and no administrator on Linux; on Windows and macOS it
runs in a small virtual machine.

| | Command | Tested |
|---|---|---|
| The image | `podman run --rm ghcr.io/bloopdex/wardreeve:1.0.0-beta.3 version` | On Linux, without root |
| [A whole application to try](../testing/local-full-stack-environment.md) | `podman compose up --detach` in its folder | On Linux, without root, in its own pipeline: start, tests, stop, reset, cleanup |
| [Development](docker.md#development), [one server](docker.md#one-server) | The commands there, with `podman compose` | With Docker only |

`podman compose` hands the file to a Compose program. Podman Desktop brings one; on Linux, `pip install podman-compose` or the plugin of Docker Compose.

## Set it up

**Linux:** `sudo apt install podman podman-compose`, or the package of your distribution. Version 4.9 and newer.

**Windows:** needs WSL 2.

```powershell
winget install RedHat.Podman
podman machine init --memory 2048 --cpus 2     # 2 GB are enough for everything here
podman machine start
```

`podman machine stop` gives the memory back. Podman Desktop is not needed.

## Try the server

```sh
podman run --rm ghcr.io/bloopdex/wardreeve:1.0.0-beta.3 version
podman run --rm ghcr.io/bloopdex/wardreeve:1.0.0-beta.3 genkey      # a key for WARDREEVE_MASTER_KEYS
```

## What is different from Docker

| | |
|---|---|
| Ports below 1024 | Not without root. Use 8080 and 8443, or a proxy |
| Files that containers write | Belong to a mapped user on your machine. The files here use named volumes, which do not have the problem |
| SELinux (Fedora, RHEL) | A directory that is mounted needs `:Z` |
| Starting with the machine | `systemctl --user enable podman-restart`, and `loginctl enable-linger` |
| Short image names | Podman asks which registry. The files here write `docker.io/library/postgres` in full |

## Clean up without touching other things

```sh
podman compose down                  # containers and network of this project
podman compose down --volumes        # its data too
podman ps --all; podman volume ls; podman image ls
podman image rm ghcr.io/bloopdex/wardreeve:1.0.0-beta.3
```

**Do not use `podman system prune`**: it removes things of other projects. `podman machine rm` deletes the virtual machine with the containers and volumes of *all* projects.

## Without containers

The program needs only PostgreSQL. [By hand](README.md#by-hand) on a server; for a look on your own machine, [the program alone](../getting-started/README.md#start-a-server). The local
environment of this project runs without containers by default.
