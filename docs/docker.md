# Docker

One image contains the Python proxy and the TypeScript setup wizard. The container uses host networking because `frostgate start` refuses non-loopback bind addresses.

## Install Docker once

Arch Linux:

```sh
sudo pacman -S docker docker-compose
sudo systemctl enable --now docker
sudo usermod -aG docker "$USER"
newgrp docker
```

Debian, Ubuntu, or another distribution:

```sh
curl -fsSL https://get.docker.com | sudo sh
sudo systemctl enable --now docker
sudo usermod -aG docker "$USER"
newgrp docker
```

If the distribution package is preferred, install Docker Engine and the Compose v2 plugin from its repositories; package names differ between releases.

## Build, configure, run

Run the wrapper from the project you want Frostgate to protect, using an absolute path to the script:

```sh
cd /path/to/your/project
/path/to/Frostgate/docker/frostgate build
/path/to/Frostgate/docker/frostgate setup
/path/to/Frostgate/docker/frostgate up -d
```

`setup` writes `~/.frostgate/config.yaml` with `project_root` set to the current directory. The proxy mounts `~/.frostgate` and that project at the same absolute paths, so the saved configuration remains valid. The wrapper also detects agent binaries on the host and passes the list to the container, so the wizard preselects an installed agent.

Export the provider key before starting the proxy:

```sh
export FROSTGATE_OPENROUTER_API_KEY="..."
/path/to/Frostgate/docker/frostgate up -d
```

The wrapper passes `FROSTGATE_OPENAI_API_KEY`, `FROSTGATE_OPENROUTER_API_KEY`, `FROSTGATE_GROQ_API_KEY`, `FROSTGATE_GOOGLE_API_KEY`, `FROSTGATE_CEREBRAS_API_KEY`, and `FROSTGATE_LITELLM_API_KEY` from the host. A custom provider key needs a matching entry under `environment` in `compose.yaml`.

Logs and shutdown:

```sh
/path/to/Frostgate/docker/frostgate logs -f proxy
/path/to/Frostgate/docker/frostgate down
```

## Limits

- Linux host networking is required. `ports:` is intentionally unused; publishing a port would need a non-loopback bind that the service refuses.
- The OS keyring is unavailable inside the container. Use provider environment variables.
- The image installs the `protocols` extra, so MCP and A2A are available without a rebuild.
- The wrapper runs the container as your UID/GID, so `~/.frostgate` files stay owned by you.
