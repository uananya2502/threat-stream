# Run Threat Stream on macOS or Windows

Use this setup on your own computer. Each installation keeps its own Kafka events, Spark checkpoints, and scores in local Docker volumes. The dashboard and Kafka host ports bind to loopback. Docker Desktop is free for personal and educational use. [Docker Desktop licensing](https://docs.docker.com/subscription/desktop-license/)

## Install the prerequisites

- Install Git and Python 3.13. Python runs the device sensor on the computer you want to monitor.
- Install and start [Docker Desktop for Mac](https://docs.docker.com/desktop/setup/install/mac-install/) or [Docker Desktop for Windows](https://docs.docker.com/desktop/setup/install/windows-install/). On Windows, enable the WSL 2 backend and use Linux containers.
- Make sure `docker info` and `docker compose version` work in your terminal. The containers provide Java, Kafka and Spark.

## Clone and start the pipeline

These commands work in macOS Terminal and Windows PowerShell.

```sh
git clone https://github.com/uananya2502/threat-stream.git
cd threat-stream
docker compose up -d --build --wait
```

The first build downloads Kafka, Java, and PySpark and trains a model on synthetic data. Spark downloads its version-matched Kafka connector on its first start. Run `docker compose logs -f spark` to watch progress. A `Batch` line confirms Spark is polling Kafka.

Open [your local dashboard](http://127.0.0.1:8000/). Use **Run safe test alert** to send a simulated XProtect verdict through Kafka and Spark. The dashboard waits for the score, then shows a **Critical** alert under **SYNTHETIC-ALERT-TEST**. Allow a few minutes for scoring. This test needs only the Compose stack, and the input is a single synthetic log record sent to local Kafka. Start the collector below to see your own computer's activity.

## Start the network sensor

Open a second terminal in the cloned folder. The sensor runs directly on your computer so it can see that computer's sockets.

### macOS Terminal

```sh
python3.13 -m venv .venv
.venv/bin/python -m pip install -r requirements-sensor.txt
.venv/bin/python -m threat_stream collect-network --host my-mac
```

macOS samples connected TCP and UDP sockets and reports byte deltas between samples when available. To also report selected Gatekeeper, XProtect and authentication verdicts, run `.venv/bin/python -m threat_stream collect-macos --host my-mac` in another terminal.

### Windows PowerShell

```powershell
py -3.13 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements-sensor.txt
.\.venv\Scripts\python.exe -m threat_stream collect-network --host my-windows-pc
```

Windows samples established TCP connections and reports the owning app when PowerShell can resolve it. The dashboard leaves bytes blank for Windows samples. The existing Winlogbeat input supports Windows Security process events when you configure that log source separately.

On either OS, select your label under **Computer**. Recent connection samples appear as Spark consumes them. The scoring worker uses UTC 60-second windows and allows 90 seconds for late events. Fresh samples can appear before the first completed score. Brief connections can fall between samples. The collector reports metadata and checks remote endpoints against known indicators. Packet contents stay on the device.

## Stop or troubleshoot

- Press **Ctrl+C** in the sensor terminal to stop collecting. Run `docker compose down` from the cloned project to stop Kafka, Spark and the dashboard. Their volumes persist across restarts.
- If Docker reports a port conflict, stop the earlier Threat Stream stack or other service using local ports **8000** or **9092**, then retry.
- If the page is empty, check that the sensor prints a sent count and `docker compose logs --tail 40 spark` shows accepted events. Use the correct device label in the dashboard.

## Share a hosted demo at no cost

The [public Threat Stream demo](https://threat-stream-demo.dewymound128.chatgpt.site/) showcases an exported synthetic snapshot. The [Cloud Run deployment guide](DEPLOY.md) covers the original optional container-hosted demo. Your live Kafka/Spark installation and private dashboard can run on your own computer without renting a server.

To host your own copy of the synthetic showcase on a static host, activate a Python 3.13 virtual environment, install the project dependencies, and export the site.

```sh
python -m pip install -r requirements.txt
python -m tools.export_static_demo
python -m http.server 8081 --directory .local/public-demo
```

Preview it at [localhost port 8081](http://127.0.0.1:8081/). Publish the contents of `.local/public-demo` to your static site. [GitHub Pages supports public repositories on GitHub Free](https://docs.github.com/en/pages/getting-started-with-github-pages/what-is-github-pages). The exporter generates a fresh synthetic snapshot and accepts only an output location, so it has no access path for a live database.
