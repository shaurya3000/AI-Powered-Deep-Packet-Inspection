# AI-Powered Deep Packet Inspection Engine

## What is Deep Packet Inspection?

When you play a video, your laptop sends requests and receives pieces of the video in small units called **packets**. A packet’s network and transport headers tell you where it came from, where it’s going and which ports it uses. But if YouTube and Instagram both use port 443, how can you tell their traffic apart?

**Deep Packet Inspection (DPI)** looks beyond those basic headers for clues in the protocols that applications use. For example, when your browser sets up an encrypted connection, it may send a visible server name. If the analyzer sees `r1.googlevideo.com`, it can associate that connection with YouTube. The video itself stays encrypted, and the analyzer can’t tell which video you watched.

## Why I built Packet Analyzer

I wanted to understand how a network monitor turns thousands of individual packets into a useful picture of what’s happening on my laptop. I was particularly interested in two questions. How much can I learn about an encrypted connection from the information it exposes? And when a model flags traffic as unusual, how can I check what led to that result?

I built a multithreaded **Java** engine to read packets and group both directions of a conversation into a **network flow**. A **Django** dashboard lets me inspect those flows, monitor bandwidth and compare the evidence for each application label. Python runs the machine learning models and explains their predictions.

You can use the dashboard with a saved packet capture (PCAP), try the built-in replay or monitor your own network adapter. The analysis runs on your computer.

[Quick start](#quick-start) · [Sample captures](#sample-captures) · [Architecture](#architecture) · [Model evaluation](#model-evaluation) · [Benchmarks](#benchmarks) · [Analysis guide](docs/guide.md)

![Packet Analyzer showing packet counts, application usage and protocol distribution for synthetic traffic](docs/images/overview.png)

## Quick start

Install **Python 3.12** and a **JDK 17 or newer**. Check that `java`, `javac` and `jar` are on your PATH. From the extracted project folder, double-click **Start-Java.bat** on Windows or run the following command.

```sh
python scripts/run_local.py
```

The launcher creates a virtual environment, installs dependencies, builds the Java engine, prepares SQLite and starts [the local dashboard](http://127.0.0.1:8000/). First setup needs internet access. Press Ctrl+C in the terminal to stop the server.

### Follow a YouTube connection through the dashboard

1. Click **Open PCAP**, choose [identification.pcap](captures/identification.pcap) and select **Analyze file**.
2. Open **Flows**. You should see five packets grouped into three flows. Look at how the application labels differ.

| Packets | What happened | How to read the result |
| ---: | --- | --- |
| 2 | A DNS request and reply for `www.youtube.com` | The computer looked up an address. A lookup alone doesn’t show that anyone watched a video. |
| 2 | A TLS handshake split across two TCP packets | Java put the pieces together and found `r1.googlevideo.com`. The hostname supports a direct YouTube label. |
| 1 | A QUIC packet went to the address from the lookup | The dashboard displays **YouTube (DNS estimate)**. The packet itself didn’t expose a matching name. |

This distinction matters when you filter a capture. If you exclude YouTube, the analyzer can use the direct hostname match. It leaves the DNS estimate alone because other services could share the same address.

### Try a VPN capture without installing a VPN

1. Click **Open PCAP**, select [vpn.pcap](captures/vpn.pcap) and choose **Analyze file**.
2. Find **VPN indicators** and click **Show matching flows**. Five flows account for 14 of the 15 packets.
3. Open a matching flow to inspect its protocol evidence. Clear the filter to find the remaining UDP packet on port 51820.

That last packet is a deliberate control. It uses a port commonly associated with WireGuard, but its contents do not match the expected message structure. The analyzer leaves it unclassified. This is why a port number alone is weak evidence.

## Sample captures

All examples use synthetic traffic. You can run them without an adapter or capture permissions.

| Open this file | What to check |
| --- | --- |
| [overview.pcap](captures/overview.pcap) | Browse 4,560 packets grouped into 628 flows. Sort by bytes to find the largest conversations. |
| [sample.pcap](captures/sample.pcap) | Reconcile the total of 86 frames with 37 TCP, 48 UDP and one unparsed frame. The 85 parsed packets form 26 flows. |
| [identification.pcap](captures/identification.pcap) | Compare two packets identified as YouTube from a reassembled TLS handshake with one packet attributed through DNS. |
| [quic-identification.pcap](captures/quic-identification.pcap) | Inspect two YouTube packets, one using QUIC v1 and the other v2. |
| [applications.pcap](captures/applications.pcap) | Enter `YouTube` under **Exclude applications**. Four of six packets remain eligible for export. |

![Identification report showing the evidence available for individual connections](docs/images/report.png)

## Live monitoring

Choose **Live capture → Start replay** to watch the charts update using the bundled examples. For a real capture on Windows, install [Npcap](https://npcap.com/#download), refresh the adapter list, select an authorized interface and start capture before opening a new site. On other systems, Scapy needs a supported capture backend and permission to read the adapter.

![Live replay with incoming and outgoing bandwidth over time](docs/images/replay.png)

The live dashboard answers three different questions.

| Question | Measurement |
| --- | --- |
| How busy is the connection right now? | Incoming and outgoing Mbps from the last second. Hover or tap the chart for values at a particular elapsed time. |
| What is active recently? | Flows, VPN indicators and model estimates from up to 15 seconds of buffered traffic. |
| How much has the session seen? | The application and protocol tables each account for the session total independently. Overlapping analysis windows count new packets only. |

For a session with **4,820 captured packets**, the application rows should add up to 4,820 and the protocol rows should independently add up to 4,820. Include pending, missed and unparsed categories where shown. Adding the two tables together would count the same traffic twice.

**Save PCAP** writes the retained buffer. It holds up to 12,000 frames or the selected memory limit, whichever comes first. The default is 8 MiB. Older packets can leave the buffer while remaining in the session totals. Save within five minutes of stopping and before starting another capture. See [live limits](docs/guide.md#live-capture-limits).

## How application identification works

A flow represents packets exchanged between two endpoints over the same protocol. The analyzer records the first observed direction as forward and the return traffic as reverse. For TCP and UDP, the endpoint pair includes both IP addresses and both ports.

| Evidence | What the label means |
| --- | --- |
| HTTP Host or TLS SNI | The connection exposed a hostname that matched a known service domain. |
| Reassembled hostname | Java recovered the hostname across multiple TCP segments. It stops at gaps or conflicting bytes. |
| QUIC Initial | A supported v1 or v2 client Initial packet supplied enough handshake data to recover a server name. UDP port 443 alone gives only a hint. |
| Earlier hostname | The same live flow previously exposed a name. Session memory expires after 90 seconds of inactivity. |
| DNS estimate | A recent plaintext DNS exchange linked this client and server to a name. Ambiguous mappings stay generic. |
| Port hint | The port suggests a protocol. The specific application remains unknown. |

**Why might WhatsApp or YouTube be missing from the chart?** If you start capturing after the app connects, you may miss the handshake that carried its name. Encrypted DNS, encrypted ClientHello and shared server addresses can also leave too little evidence. Try starting capture before opening the app. When the evidence is still ambiguous, the dashboard may show a protocol such as TLS or QUIC instead of an application name.

### What a VPN indicator means

The [tunnel detector](engine/src/main/java/dpi/Tunnels.java) examines visible outer headers. It checks WireGuard message layouts and transport counters, selected OpenVPN reset messages over UDP or TCP, IKEv2 headers, IPv4 ESP and possible ESP over UDP 4500. It validates UDP lengths and tracks directional counters separately when applicable.

A matching flow can suggest a tunnel protocol and sometimes a likely server endpoint. It cannot establish that a tunnel succeeded, identify the VPN provider or reveal the application inside. ESP also has other uses. **No supported tunnel headers found** means the observed packets supplied insufficient evidence.

The traffic classifier skips recognized tunnel flows because one outer connection can carry many unrelated activities. Isolation Forest can still flag unusual outer traffic. The [optional VPN traffic model](docs/guide.md#optional-traffic-model) requires separately labelled training data.

## Architecture

```mermaid
flowchart TD
    A[Uploaded Ethernet PCAP] --> C[Java engine]
    B[Scapy capture or synthetic replay] --> W[Rolling PCAP snapshot]
    W --> C
    C --> D[Parallel packet parsing]
    D --> E[Bidirectional flow workers]
    E --> F[Hostname and tunnel evidence]
    F --> G[Flow selection and ordered PCAP export]
    F --> H[JSON flow statistics]
    H --> I[Python analysis and DNS correlation]
    I --> J[Django dashboard and local API]
    J --> K[(SQLite saved reports)]
```

### Why split the work between Java and Python?

Java handles binary parsing, packet ordering and flow ownership. Python handles capture orchestration, DNS correlation, inference and the web application. Django starts the Java process for each analysis and reads its JSON output. You can run the engine independently without starting the dashboard. The process boundary also adds JVM startup and serialization overhead to each analysis.

### Keeping both directions in order

1. [Main.java](engine/src/main/java/dpi/Main.java) reads the classic PCAP and validates packet boundaries. Unsupported or malformed frames contribute to the skipped count.
2. [Pipeline.java](engine/src/main/java/dpi/Pipeline.java) divides batches of up to 2,048 frames into contiguous ranges. Dispatchers parse those ranges concurrently.
3. Sorting the two endpoints into a consistent key gives a request and its reply the same hash. One worker owns that flow, so workers can update independent tables without competing to write the same entry.
4. The pipeline joins ranges in capture order and waits for workers at each batch boundary. A separate writer preserves original packet order when exporting selected flows.

The queues are bounded, but the complete input still resides in memory. The parser supports up to 16 dispatchers and 32 flow workers. More workers can add overhead on small captures.

## Where machine learning helps

Imagine downloading a large file while the rest of your traffic consists of short web requests. The download may stand out simply because it transfers much more data. That makes it worth a look, even if there’s nothing wrong.

**Isolation Forest** looks for flows that differ from others in the same capture. It needs at least 20 flows. **XGBoost** answers a different question. It compares eligible TCP and UDP flows with patterns it learned from labelled examples. That’s why the same download could appear as an outlier and still get a benign prediction.

Application labels such as YouTube come from protocol evidence. The models assess traffic behaviour separately.

## Model evaluation

The supervised classes are **Benign, Bot, Brute force, DDoS, DoS and Port scan**. The model uses 11 features derived from timing, packet counts, direction and payload sizes. It receives no IP addresses, port numbers or hostnames.

| Model | Accuracy | Macro precision | Macro recall | Macro F1 | Bot recall |
| --- | ---: | ---: | ---: | ---: | ---: |
| Random Forest baseline | 96.44% | 96.55% | 91.83% | 93.63% | 63.85% |
| XGBoost | 96.52% | 96.50% | 92.09% | 93.75% | 64.14% |

These results come from a sampled **CICIDS2017** split with 79,481 training rows and 20,485 held-out rows. Identical feature vectors stayed together. Related sessions could still occur in both sets, and the sampled class mix differs from everyday network traffic.

**Why report bot recall?** XGBoost correctly identified 220 of 343 bot flows and missed 123. It also misclassified 386 of 9,864 benign flows. Overall accuracy hides those errors. The evaluation does not measure performance on a new network or a future day.

![Model evaluation dashboard with per-class results and confusion matrices](docs/images/evaluation.png)

### Reviewing a prediction

Open **Flagged flows** and inspect the packet count and duration first. A flow with fewer than three packets or zero duration gets an insufficient-observation label. For longer flows, a non-benign prediction needs a score of at least 0.90 to qualify for classifier review. Scores are uncalibrated.

For the 25 largest scored flows by bytes, TreeSHAP explains which features raised or lowered the winning class margin. The dashboard shows the three strongest effects. The JSON export includes the remaining contributions. These values describe how the model arrived at a prediction. Verify the activity against independent evidence before drawing conclusions.

<details>
<summary>See the flagged-flow review screen</summary>

![Flagged flows and review controls](docs/images/review.png)

</details>

[Evaluation results](models/evaluation.json) · [Feature extraction](backend/analyzer/features.py) · [Training procedure](docs/guide.md#training-and-data-provenance) · [Independent validation](docs/guide.md#independent-validation)

## Filtering and automation

After building the engine, run this from the project root to inspect a file and write the selected packets to a new capture.

```sh
java -jar engine/target/dpi-engine.jar captures/applications.pcap --block-app YouTube --export filtered.pcap --lbs 2 --fps 4
```

The command uses two dispatchers and four flow workers. It writes four packets to `filtered.pcap`. Exclusion takes precedence over keep filters and applies to both directions, including packets that arrived before the hostname became visible. DNS estimates and model predictions never trigger export rules. Filtering changes only the exported file.

For local automation, send a multipart `POST` to `/api/analyze/` with the file in `capture`. First fetch `/` and return its CSRF cookie and token. The API returns JSON without saving a report. The dashboard's **Analyze file** action saves a report in SQLite. See [API details](docs/guide.md#api) and [filter options](docs/guide.md#offline-application-filtering).

## Benchmarks

### Java engine on the bundled example

```sh
python scripts/benchmark.py captures/overview.pcap --runs 5
```

These medians came from five fresh JVM runs per configuration on Linux x86-64 with OpenJDK 21, using the same 4,560-frame synthetic capture. The script measures Java analysis separately from the elapsed time to launch the process and collect its output. Neither column includes Django or Python inference.

| Flow workers | Engine time | Process wall time |
| ---: | ---: | ---: |
| 1 | 716.95 ms | 987.98 ms |
| 2 | 677.58 ms | 914.24 ms |
| 4 | 483.11 ms | 851.99 ms |

Four workers had the lowest median in this run. Hardware, JVM startup and flow distribution affect the result. This short test does not measure sustained live throughput.

### Earlier comparison with the original C++ analyzer

A separate experiment repeated the synthetic application frames and timed complete processes including PCAP export. The table uses the median of three runs per engine with one dispatcher and one worker. Both engines reproduced the input byte for byte in these runs.

| Frames | Original C++ | Earlier Java build |
| ---: | ---: | ---: |
| 10,000 | 545.3 ms | 510.5 ms |
| 100,000 | 931.7 ms | 1,342.6 ms |

Java finished sooner on the smaller input and C++ on the larger one. The historical log does not identify the exact Java build, so these figures cannot establish a speed advantage for the current engine. The two benchmark tables use different workloads and timings.

## Troubleshooting

| What you see | What to check |
| --- | --- |
| The launcher can’t find `javac` or `jar` | Install a full JDK and reopen your terminal. Run `java -version`, `javac -version` and `jar --version`. |
| The adapter list is empty | Try synthetic replay first. If that works, check the capture driver and permissions, then refresh the adapter list. |
| A capture won’t open | Check that the file uses classic Ethernet PCAP. Renaming a PCAPNG file won’t convert it. |
| No outliers appear in a small capture | Check the flow count. The five-packet identification example contains only three flows. Try `sample.pcap` for 26 flows. |
| The exported file contains fewer packets than the session total | Check the buffer limit and whether older frames were evicted. The total includes packets seen before eviction. |

## Tests

In a fresh Python environment, run the following commands from the project root.

```sh
python -m pip install -r requirements-test.txt
python scripts/build_engine.py
python -m unittest discover -s tests
python backend/manage.py test analyzer
```

The suite contains 45 engine and integration tests and 27 Django tests. It covers parsing, export order, application identification, VPN evidence, model triage and live packet accounting. Synthetic replay exercises the live workflow without an adapter. Physical Windows capture requires a separate Npcap check.

## Scope and privacy

- Use only traffic you have permission to inspect. Keep the dashboard on localhost. It has no user authentication.
- Offline input accepts classic Ethernet PCAP up to 32 MiB and 100,000 frames. IPv6 and PCAPNG are unsupported.
- Live monitoring observes untagged Ethernet IPv4 traffic involving the selected adapter's addresses. It cannot see every device on a Wi-Fi network.
- Saved reports include IP addresses, domains and filenames. Delete reports when no longer needed. Exported PCAP files may contain sensitive plaintext.
- The analyzer observes traffic and suggests flows to investigate. It cannot automatically block attacks or read encrypted application content.

## Reading the source

| If you want to understand… | Start here |
| --- | --- |
| How the engine reads a frame and assigns it to a worker | [Main.java](engine/src/main/java/dpi/Main.java) and [Pipeline.java](engine/src/main/java/dpi/Pipeline.java) |
| How a domain becomes an application label | [Applications.java](engine/src/main/java/dpi/Applications.java) and [identity.py](backend/analyzer/identity.py) |
| How live sessions count packets and keep a rolling buffer | [live.py](backend/analyzer/live.py) |
| How Django calls Java and scores the resulting flows | [analysis.py](backend/analyzer/analysis.py) and [ids.py](backend/analyzer/ids.py) |
| How the training data was split and the models compared | [train_ids.py](scripts/train_ids.py) and [evaluation.json](models/evaluation.json) |
