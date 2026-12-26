# Netwatch

Self-hosted internet monitoring for home and travel. See whether your connection works, where it breaks, and how fast it is.

- **Outages:** tells router, ISP and internet problems apart
- **Speed tests:** hourly download, upload and ping under load
- **Login pages:** detects Wi-Fi that wants you to sign in, as on trains and in hotels
- **Network comparison:** results grouped by provider

## Getting started

Requires Docker Compose. Run the following to get started:

```sh
mkdir -p storage/grafana storage/prometheus
docker compose up -d
```

Open <http://localhost:3000> and log in with `admin` and password `admin`. Consider changing the default password afterwards.

## Force a speed test run

```sh
docker compose kill -s USR1 netprobe
```

## Set custom settings

Copy `.env.example` to `.env`, edit it, then run `docker compose up -d`.

| Setting | Default | Meaning |
| --- | --- | --- |
| `SPEEDTEST_INTERVAL_MINUTES` | `60` | Time between speed tests; `0` turns off automatic tests |
| `SPEEDTEST_MAX_MB` | `100` | Approximate data limit per direction, per test |
| `SPEEDTEST_ONLY_ISP` | any | Only test automatically on this provider (part of its name) |
| `LOCAL_UID`, `LOCAL_GID` | `1000` | Your user and group ID |

On mobile data, you probably want to set `SPEEDTEST_ONLY_ISP` to your home provider to avoid using up a lot of data. (usually around 70-200 MB)

You can define custom ping targets in `monitor/smokeping.yml`.
