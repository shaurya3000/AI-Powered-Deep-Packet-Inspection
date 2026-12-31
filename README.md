# AI-Powered Deep Packet Inspection

**Java 17 · Django · Scapy · XGBoost · SQLite** &nbsp; | &nbsp; v0.6.1

Inspect an Ethernet capture or watch a rolling window of local IPv4 traffic. The dashboard shows which services a flow may belong to, what evidence supports the label, and which traffic patterns deserve a closer look.

## Live Wi-Fi capture on Windows

![Windows Wi-Fi dashboard showing 21 flows and packet counts for YouTube, WhatsApp and Google](live-wifi.webp)

The dashboard recorded **6.207 Mbps received** and **21 flows** in the latest analysis window. It attributed 261 packets to YouTube, 19 to WhatsApp and 11 to Google. The YouTube label came from a hostname seen earlier on the same flow.

The monitor retained all 5,997 captured frames in its buffer at this point. The application counts cover only the rolling window. The nine outliers are prompts for review. This capture demonstrates application identification and does not measure intrusion detection accuracy.

## Synthetic example

![Synthetic capture showing two packets identified as YouTube, two DNS packets and one tentative match](docs/images/report.png)

The example illustrates why the source of a label matters. The engine reconstructed a TLS hostname across two TCP segments. A separate UDP flow reached an address returned by a recent DNS lookup. Only the first flow has direct hostname evidence. A DNS estimate never triggers an application export rule.

## Run locally

Install Python 3.12 and a full JDK 17 or newer. Make sure `java`, `javac` and `jar` are on PATH. Open a terminal in the folder containing this README.

```sh
python scripts/run_local.py
```

The launcher creates a virtual environment, installs dependencies, builds the engine, migrates SQLite and starts [the dashboard](http://127.0.0.1:8000/). First setup needs internet access. Press Ctrl+C to stop. The engine now writes UTF-8 JSON directly, so Windows users can leave Java's global encoding settings unchanged.

### Three ways to try it

1. **Replay** — Choose **Synthetic replay** and click **Start replay**. Wait a few seconds for the first window. No capture driver is required.
2. **Inspect a file** — Upload a file from `captures/` and click **Analyze capture**. Expand **Why?** to see the largest contributions to a prediction.
3. **Monitor your own adapter** — Install [Npcap](https://npcap.com/#download) on Windows. Refresh adapters, select your authorized IPv4 interface, confirm permission and choose **Start capture**. Start before opening a new site so the handshake is in the capture. Leave Chrome at its default settings.

| Synthetic file | Expected result |
| --- | --- |
| `sample.pcap` | 86 frames, 85 parsed packets and 26 flows |
| `identification.pcap` | Two direct YouTube packets and one DNS estimate |
| `quic-identification.pcap` | Two YouTube packets, one each from QUIC v1 and v2 |
| `applications.pcap` | Excluding YouTube keeps four of six packets |

![Live monitor running the bundled synthetic replay](docs/images/replay.png)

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
