# Packet Analyzer

**Java 17 · Django · Scapy · XGBoost · SQLite**

Inspect an Ethernet capture or watch a rolling window of local IPv4 traffic. The dashboard shows which services a flow may belong to, what evidence supports the label, and which traffic patterns deserve a closer look.

![Packet Analyzer overview with synthetic network flows](docs/images/overview.png)

## VPN indicators

The engine checks the declared UDP length before matching tunnel headers. WireGuard and NAT-T sequence checks track each direction separately and restart when the session identifier changes. Invalid local model dimensions disable model estimates without suppressing header matches.

Open **Live capture → Start replay** and watch **VPN indicators** under the last 15 seconds. For a repeatable example, open `captures/vpn.pcap` and choose **Show matching flows**. The synthetic example contains 15 packets. Five matching flows account for 14 packets. One ordinary UDP packet uses port 51820 and stays unclassified.

The Java engine looks for WireGuard message headers and transport counters, selected OpenVPN resets over UDP or length-prefixed TCP, IKEv2 headers, IPv4 ESP and possible ESP over UDP 4500. The report lists up to five examples. Open an individual flow for the evidence and, when the handshake supports it, a likely server address. The full JSON includes all flows.

These hints cannot establish that the tunnel succeeded, reveal the inner applications, or identify a specific provider. ESP can also occur outside VPN tunnels. Matching applies to the whole observed flow. Truncated captures, obfuscation, wrapped or split control messages and missing handshakes may prevent matches. XGBoost skips protocol matches because the outer flow combines unrelated activities. Outliers still describe the observed outer traffic. [Optional traffic classifier](docs/guide.md#optional-traffic-model) training requires independently labeled data.

## Capture totals and controls

- **Live totals** cover the whole capture session. The application and protocol tables each count every accepted packet once, even when analysis windows overlap.
- **Pause and stop** preserve the latest analysis. Switching adapters after stopping keeps your selection. Pause, resume and stop requests made during a background refresh are queued.
- **Saved reports** show unparsed frames alongside the packet breakdown. For example, `sample.pcap` contains 37 TCP packets, 48 UDP packets and one unparsed frame, for a total of 86.
- **Bandwidth** shows Mbps on the vertical axis and elapsed seconds on the horizontal axis. Hover or tap a point to read both directions.

## Explore the workspace

**Live capture** shows two independent breakdowns of all accepted frames. Each adds up to Total packets captured. Counts and the highest sampled upload or download rate survive pause and stop. A new session resets them. Application labels reflect the evidence available when each packet was first processed. The rolling 15-second window still drives flow counts, evidence and model outputs. PCAP export includes only buffered frames.

Packets still being processed appear as Awaiting analysis. Unparsed frames, frames missed before analysis and failed batches have explicit categories. Percentages use largest-remainder rounding to one decimal place.

- **Overview** opens the most recent saved capture. When there are no reports, it displays a labeled, offline example generated from `captures/overview.pcap`. No adapter capture starts on page load.
- **When flows started** groups flows by their start time, measured from the first observed flow. Switch to bytes to sum each flow’s full size in its start interval. The Live capture chart shows bandwidth in Mbps over elapsed seconds since the first sample in the current page. Hover or tap to see both rates. Pauses and long polling gaps break the lines.
- **Flow details** compares unusual flows against median packet count, size and duration in the same file. This is a descriptive comparison. TreeSHAP explains the classifier separately.
- **Apps and services** ranks services by packet count. Select a name to filter the table, then open a row to see how Packet Analyzer identified the service.
- **Flows** searches and sorts the full report. Select a row to see endpoints, hostname evidence, matching rules and available model explanations.
- **Flagged flows** starts with outliers and high-scoring review candidates. Select a class to inspect all its predictions, including uncertain ones. A flagged outlier can still have a benign prediction.
- **Reports** lists the latest ten saved reports. Open a report to download JSON. **Models** compares class metrics and confusion matrices.
- Use the top bar to switch themes or open the menu on small screens. Only your theme preference is stored locally by the theme switcher.

## Run locally

Install Python 3.12 and a full JDK 17 or newer. Make sure `java`, `javac` and `jar` are on PATH. Open a terminal in the folder containing this README.

```sh
python scripts/run_local.py
```

The launcher creates a virtual environment, installs dependencies, builds the engine, migrates SQLite and starts [the dashboard](http://127.0.0.1:8000/). First setup needs internet access. Press Ctrl+C to stop. The engine now writes UTF-8 JSON directly, so Windows users can leave Java's global encoding settings unchanged.

### Three ways to try it

1. **Replay** — Open **Live capture**, choose **Synthetic replay** and click **Start replay**. Wait a few seconds for the first window. No capture driver is required.
2. **Inspect a file** — Click **Open PCAP**, choose a file from `captures/` and click **Analyze file**. Select a flow to see the largest contributions to a prediction.
3. **Monitor your own adapter** — Install [Npcap](https://npcap.com/#download) on Windows. Refresh adapters, select your authorized IPv4 interface, confirm permission and choose **Start capture**. Start before opening a new site so the handshake is in the capture. Leave Chrome at its default settings.

| Synthetic file | Expected result |
| --- | --- |
| `overview.pcap` | 4,560 packets and 628 synthetic flows |
| `sample.pcap` | 86 frames, 85 parsed packets and 26 flows |
| `identification.pcap` | Two direct YouTube packets and one DNS estimate |
| `quic-identification.pcap` | Two YouTube packets, one each from QUIC v1 and v2 |
| `applications.pcap` | Excluding YouTube keeps four of six packets |

![Live monitor running the bundled synthetic replay](docs/images/replay.png)

![Uploaded identification capture](docs/images/report.png)

To regenerate the offline example after building the engine, run `python scripts/overview_demo.py` with the project environment active. The example uses reserved documentation addresses. Its model results do not indicate real incidents.

## Architecture

```mermaid
flowchart TD
    A[Uploaded PCAP] --> C[Java packet parser]
    B[Scapy or replay] --> W[Rolling capture window]
    W --> C
    C --> D[Dispatchers and flow workers]
    D --> E[Hostname evidence and flow statistics]
    E --> F[Rule matching and ordered PCAP export]
    E --> G[Python DNS correlation and flow memory]
    G --> H[XGBoost and Isolation Forest]
    H --> I[Django dashboard and JSON API]
    I -->|Saved reports| J[(SQLite)]
```

The engine routes both directions of a connection to the same worker. Export rules apply to complete flows and preserve capture order. Excluding an application changes the exported file only. Model scores never block network traffic.

## Model evaluation

Both models used 79,481 training rows and 20,485 held-out rows sampled from CICIDS2017. Identical feature vectors stayed in the same split.

| Model | Accuracy | Macro F1 | Bot recall |
| --- | ---: | ---: | ---: |
| Random Forest baseline | 96.44% | 93.63% | 63.85% |
| XGBoost deployed model | 96.52% | 93.75% | 64.14% |

XGBoost missed 123 of 343 bot flows. Related sessions can appear on both sides of the split. Performance on a new network or future day remains unmeasured. See the [evaluation data](models/evaluation.json) and [training procedure](docs/guide.md#training-and-data-provenance).

- **XGBoost** scores six classes using 11 flow features. TreeSHAP explains how individual features change the winning class margin.
- **Isolation Forest** looks for unusual behavior within a capture of at least 20 flows.
- **Triage** marks flows with fewer than three packets or zero duration as insufficient observations. Treat scores as uncalibrated. A prediction alone cannot establish an attack.

<details>
<summary>View the evaluation dashboard</summary>

![Held-out model evaluation and class metrics](docs/images/evaluation.png)

</details>

## Scope and privacy

Keep the server on localhost. It has no user authentication. Inspect only traffic you are authorized to capture. The dashboard stores report metadata, including IPs, domains and filenames, in local SQLite. Keep exported captures and JSON reports private.

Offline input supports classic Ethernet PCAP up to 32 MiB and 100,000 frames. IPv6 and PCAPNG are unsupported. The engine can read visible HTTP Host and TLS server names, including supported QUIC Initial packets. Encrypted ClientHello, missing handshakes and fragmented QUIC data can limit identification. Application payloads remain encrypted.

## Development

The 72 automated tests include 45 engine and integration tests and 27 Django tests. A synthetic 4,820-packet session checks both tables against known counts, including an unparsed frame. Replay tests run without a physical adapter. Windows hardware capture requires a separate check with Npcap.

In a fresh Python environment, run the following from the project root.

```sh
python -m pip install -r requirements-test.txt
python scripts/build_engine.py
python -m unittest discover -s tests
python backend/manage.py test analyzer
```

For Java-only analysis after building, run `java -jar engine/target/dpi-engine.jar captures/sample.pcap`.

| Path | Contents |
| --- | --- |
| [engine](engine/src/main/java/dpi/) | Packet parsing, flow tables, service identification and filtering |
| [backend](backend/analyzer/) | Django views, live capture, feature extraction and inference |
| [scripts](scripts/) | Setup, sample generation, benchmarks, training and validation |
| [models](models/) | XGBoost model and recorded evaluation |
| [tests](tests/) | Engine and integration tests |

See the [analysis guide](docs/guide.md) for filtering, API usage, live limits and retraining. The project was inspired by [Packet_analyzer](https://github.com/perryvegehan/Packet_analyzer). Dataset credit goes to the [Canadian Institute for Cybersecurity](https://www.unb.ca/cic/datasets/ids-2017.html).
