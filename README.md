# AI-Powered Deep Packet Inspection

**Java 17 · Django · Scapy · XGBoost · SQLite** &nbsp; | &nbsp; v0.6.1

A browser opens a video over HTTPS. What can a packet capture tell us about the service, the connection and its behavior when the video itself is encrypted?

This project answers those questions in three steps. A multithreaded Java engine groups packets into conversations and looks for visible hostnames. A Python layer adds DNS context and scores traffic patterns. A local Django dashboard shows the evidence behind each label and lets you export selected flows.

[Quick start](#quick-start) · [Packet walkthrough](#follow-five-packets) · [Architecture](#architecture) · [Live monitoring](#live-monitoring) · [Filtering](#filtering-and-export) · [Machine learning](#machine-learning) · [API](#local-api) · [Development](#development)

## Live Wi-Fi capture on Windows

![Windows Wi-Fi dashboard showing 21 flows and packet counts for YouTube, WhatsApp and Google](live-wifi.webp)

The dashboard recorded **6.207 Mbps received** and **21 flows** in the latest analysis window. It attributed 261 packets to YouTube, 19 to WhatsApp and 11 to Google. The YouTube label came from a hostname seen earlier on the same flow.

The monitor retained all 5,997 captured frames in its buffer at this point. The application counts cover only the rolling window. The nine outliers are prompts for review. This capture demonstrates application identification and does not measure intrusion detection accuracy.

## Quick start

Clone the repository or extract its ZIP. Install Python 3.12 and a full JDK 17 or newer. Make sure `java`, `javac` and `jar` are on PATH. Open a terminal in the folder containing this README.

```sh
python scripts/run_local.py
```

<details>
<summary>Clone from GitHub and check prerequisites</summary>

```sh
git clone https://github.com/shaurya3000/AI-Powered-Deep-Packet-Inspection.git
cd AI-Powered-Deep-Packet-Inspection
python --version
java -version
javac -version
jar --version
```

If your system uses `python3`, substitute it for `python`. A Java runtime alone lacks the build tools.

</details>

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

## Follow five packets

Open `captures/identification.pcap` in the dashboard. The file contains just five frames. Two demonstrate direct identification, and the next three illustrate a DNS estimate.

![Application evidence in the five-frame identification report](docs/images/report.png)

### 1. Read the frame

A classic PCAP stores a global header followed by timestamped records. Each record has a captured length and an original wire length. A capture tool can save only part of a frame, so the parser checks that the bytes it needs are present before reading them.

| Layer | What the engine reads | Why it matters |
| --- | --- | --- |
| Ethernet | EtherType and up to two VLAN tags | Finds the IPv4 header even with tags present |
| IPv4 | Header length, total length, addresses, protocol and fragmentation flags | Locates the transport header and bounds the payload |
| TCP | Ports, sequence number, flags and data offset | Orders the beginning of the stream |
| UDP | Ports and datagram length | Bounds DNS or QUIC inspection |
| Application | HTTP Host, TLS server name or DNS name when visible | Supplies evidence for a service label |

An IPv4 fragment is skipped. A TCP segment can still contribute to hostname reconstruction. IP fragmentation splits a datagram, while TCP segmentation divides a byte stream into independently numbered pieces.

### 2. Group packets into flows

A **five-tuple** contains the source IP, source port, destination IP, destination port and transport protocol. The engine sorts the two endpoints when building its lookup key. A reply therefore reaches the same flow as its request.

The engine also remembers which direction appeared first. That direction becomes *forward* for the model. A capture that starts halfway through a connection can therefore have a different orientation from a capture that starts at the handshake.

| Frames | Conversation | What changes |
| --- | --- | --- |
| 1–2 | TCP `192.0.2.10:50000` → `203.0.113.8:443` | Two segments complete a TLS ClientHello |
| 3–4 | UDP `192.0.2.10:41000` ↔ `198.51.100.53:53` | The DNS reply maps `www.youtube.com` to `203.0.113.8` |
| 5 | UDP `192.0.2.10:51000` → `203.0.113.8:443` | A QUIC Initial header is visible, but this fixture supplies no usable hostname in that packet |

### 3. Recover a hostname

Server Name Indication (SNI) is a TLS extension that can tell the server which hostname the client wants. In this example the first segment carries 23 payload bytes at sequence number 1. The second starts at 24. Joining them in sequence reveals `r1.googlevideo.com`.

The service catalog checks progressively shorter domain suffixes. It finds `googlevideo.com` and assigns **YouTube** to both packets. Matching at a domain boundary prevents `fakegooglevideo.com` from inheriting the same label.

The reconstruction budget is 48 payload segments per direction and 32 KiB of contiguous data, with a 16 KiB HTTP header limit. Identical retransmissions are tolerated. Gaps or conflicting overlap can prevent a match.

### 4. Compare Java with Django

Run the same capture through the Java engine after setup.

```sh
java -jar engine/target/dpi-engine.jar captures/identification.pcap --lbs 2 --fps 4
```

Selected fields from the resulting JSON are shown below.

```json
{
  "total_packets": 5,
  "flow_count": 3,
  "dispatcher_frames": [3, 2],
  "worker_packets": [0, 0, 1, 4],
  "applications": {
    "DNS (port)": 2,
    "QUIC v1 (Initial)": 1,
    "YouTube": 2
  }
}
```

The dashboard adds one more piece of evidence. The same client received a DNS answer for the server address before frame 5 arrived. Django therefore displays **YouTube (DNS estimate)** for that frame. The estimate stays separate from the two direct matches.

Try `--app YouTube` on this capture. The engine selects **two** packets. The DNS estimate is added after Java has decided which frames to export.

## Architecture

```mermaid
flowchart TB
    A[Uploaded PCAP] --> C[Java PCAP reader]
    B[Scapy or replay] --> W[Rolling capture window]
    W --> C
    C --> D[Dispatchers parse frame ranges]
    D --> E[Flow workers update counters]
    E --> K[Hostname reconstruction and classification]
    K --> F[Rules and ordered PCAP export]
    K --> G[Flow statistics and service evidence]
    G --> H[Python DNS correlation and ML scoring]
    H --> I[Django dashboard and JSON API]
    I -->|Saved reports| J[(SQLite)]
```

The engine routes both directions of a connection to the same worker. Export rules apply to complete flows and preserve capture order. Excluding an application changes the exported file only. Model scores never block network traffic.

### How multiple workers preserve order

The challenge is keeping the two directions of a conversation together while decoding unrelated packets concurrently. [Pipeline.java](engine/src/main/java/dpi/Pipeline.java) separates parsing from updates to flow state.

1. **Partition.** Each batch contains up to 2,048 frames. Dispatchers receive contiguous ranges. In the example above, two dispatchers received three frames and two frames.
2. **Route.** Each dispatcher parses its range and groups packets by the worker that owns the flow. The same normalized key always selects the same worker for a fixed worker count.
3. **Merge.** The coordinator joins dispatcher results in input order. A dispatcher finishing early cannot move its packets ahead of an earlier range.
4. **Update.** Each worker updates its own map. The coordinator waits for the current batch before starting another.
5. **Export.** After classification, the writer walks frames in original order and retains the selected ones. A hostname discovered in a later segment can determine the fate of the first segment.

Each dispatcher calculates the worker index from the normalized key.

```java
String key = p.key();
int shard = Math.floorMod(key.hashCode(), workers);
```

In the example, the four workers received 0, 0, 1 and 4 packets. That uneven distribution is expected with only three flows. A single busy flow stays on one worker. Adding workers helps only when there is enough independent work to distribute. Bounded queues limit pending work, while the capture itself still occupies memory.

## Live monitoring

The dashboard polls Django once a second. Scapy collects frames from the selected local IPv4 adapter. The monitor periodically writes a temporary snapshot of recent frames for the same Java engine used by offline uploads.

| Dashboard value | Time or storage boundary |
| --- | --- |
| Received and sent Mbps | Captured frame bytes over the last second |
| Applications and flow counts | Up to 15 seconds of retained traffic |
| Captured and buffered | Session count and frames still available for download |
| Evicted | Frames removed from the application buffer when either limit is reached |
| Earlier hostname | A previous observation for the same flow, retained for up to 90 seconds of inactivity |

Choose 4, 8, 16 or 24 MiB. The default is 8 MiB and the ceiling is 12,000 frames. Increasing capacity may preserve more frames for download. It does not extend the 15-second analysis window. Zero evictions cannot rule out loss at the capture driver.

**Why can YouTube remain after closing a tab?** The previous window still includes recent frames. Another connection may also continue carrying traffic. A remembered name appears only for a flow observed in the window. A service label cannot identify a specific browser tab, account or video.

### How to interpret a service label

| Evidence | Interpretation |
| --- | --- |
| HTTP Host or TLS SNI | A visible hostname on this flow matched the service catalog |
| QUIC v1/v2 Initial with TLS SNI | A supported client Initial supplied a readable server name |
| Earlier hostname | The monitor previously observed a name for this flow |
| DNS estimate | A prior matching DNS answer links this client and address to a candidate name |
| QUIC Initial header or port hint | Protocol-level evidence only |

The DNS correlator examines up to 4,096 eligible datagrams per analysis. It follows CNAME aliases and caps the lifetime of an IPv4 mapping at 120 seconds. Ambiguous mappings stay generic. Encrypted DNS, cached answers, shared hosting and missed handshakes all reduce coverage.

The [service catalog](engine/src/main/java/dpi/Applications.java) contains 19 labels. To add a service, register its known domains, add matching and misleading suffix examples to the tests, rebuild the engine and rerun the suite.

### Why a label can change

```mermaid
flowchart TB
    A[New traffic in the current window] --> B{Recognized hostname visible?}
    B -->|Yes| C[Direct service match]
    B -->|No| D{Earlier name on this live flow?}
    D -->|Yes| E[Remembered service]
    D -->|No| F{Unambiguous recent DNS mapping?}
    F -->|Yes| G[Tentative DNS estimate]
    F -->|No| H[Protocol or port hint]
```

This diagram describes the evidence shown to a reader. A remembered name and a DNS estimate are display context. Java evaluates export rules from the current capture.

## Filtering and export

Suppose you want a copy of a capture with YouTube flows removed. In the dashboard, choose `applications.pcap`, enter **YouTube** in **Exclude applications**, and select **Export filtered PCAP**. The equivalent CLI workflow is below.

```sh
java -jar engine/target/dpi-engine.jar captures/applications.pcap --block-app YouTube --export filtered.pcap
java -jar engine/target/dpi-engine.jar filtered.pcap
```

The source has six packets in four flows. The first command excludes two packets from one flow. Reopening the export gives four packets across three flows. Choose a fresh output path on each run.

| Option | How it matches |
| --- | --- |
| `--ip 192.0.2.10` | Either IPv4 endpoint |
| `--protocol TCP` | Transport or network protocol |
| `--domain example.test` | Exact domain or a subdomain |
| `--app GitHub` | Service name or application label, ignoring case |
| `--block-app`, `--block-ip` | Exclude matching applications or endpoints |
| `--block-domain video` | Exclude any observed domain containing the fragment |
| `--lbs 2`, `--fps 4` | Number of dispatchers (1–16) and flow workers (1–32) |

Keep filters combine with **AND**. Any exclusion wins. A domain fragment can match several unrelated names. Check the JSON `selected` and `blocked` fields before relying on an export. Skipped frames are absent even from an unfiltered export.

## Machine learning

The engine uses hostnames to identify services and numerical features to assess behavior. A YouTube connection carrying a short request looks different from one carrying a sustained video stream.

### From packets to 11 features

The [feature transformation](backend/analyzer/features.py) is shared by training and inference. Eight measurements come from the flow. Three ratios are calculated in Python.

| Group | Features | Values for frames 1–2 |
| --- | --- | --- |
| Timing | Duration and maximum gap in microseconds | 100,000 and 100,000 |
| Volume | Forward and reverse packet counts | 2 and 0 |
| Payload | Forward and reverse total payload bytes | 79 and 0 |
| Largest segment | Forward and reverse maximum payload bytes | 56 and 0 |
| Derived | Mean payload, reverse packet fraction and packets per second | 39.5, 0 and 20 |

The two Ethernet frames occupy 187 captured bytes but carry only 79 transport payload bytes. Using the full frame size would change the model input. The rate calculation floors duration at one millisecond to avoid division by zero.

### Reading a prediction

- **XGBoost** assigns a class to TCP and UDP flows. The top score is uncalibrated. The model does not use IP addresses, ports or hostnames as input.
- **TreeSHAP** explains the winning class for up to 25 of the largest scored flows. Expand **Why?** to see the strongest effects. A positive contribution raises the raw class margin. It cannot be read as a percentage increase in attack probability.
- **Isolation Forest** fits a new model when at least 20 flows are present. It uses log-transformed packet count, captured bytes, bytes per packet and duration. A large video transfer may stand out even when XGBoost predicts Benign.

A one-packet QUIC flow can receive a high DoS score because its observation is extremely short. The triage logic marks fewer than three packets or zero duration as **Insufficient observation**. For longer non-benign flows, a score below 0.90 produces **Uncertain prediction**. The cutoff is a review heuristic.

## Model evaluation

Both models used 79,481 training rows and 20,485 held-out rows sampled from CICIDS2017. Identical feature vectors stayed in the same split.

| Model | Accuracy | Macro F1 | Bot recall |
| --- | ---: | ---: | ---: |
| Random Forest baseline | 96.44% | 93.63% | 63.85% |
| XGBoost deployed model | 96.52% | 93.75% | 64.14% |

XGBoost missed 123 of 343 bot flows. Related sessions can appear on both sides of the split. Performance on a new network or future day remains unmeasured. See the [evaluation data](models/evaluation.json) and [training procedure](docs/guide.md#training-and-data-provenance).

### Where the model makes mistakes

| Traffic class | Test flows | Precision | Recall | F1 |
| --- | ---: | ---: | ---: | ---: |
| Benign | 9,864 | 96.70% | 96.09% | 96.39% |
| Bot | 343 | 96.49% | 64.14% | 77.06% |
| Brute force | 2,725 | 92.15% | 94.79% | 93.45% |
| DDoS | 2,395 | 99.75% | 99.83% | 99.79% |
| DoS | 2,452 | 94.15% | 97.88% | 95.98% |
| Port scan | 2,706 | 99.78% | 99.82% | 99.80% |

All 123 missed bot flows were classified as Benign. In the opposite direction, 386 of 9,864 benign flows received an attack label. These errors are why the dashboard shows class-level results alongside accuracy.

The training script read 2,830,743 rows and sampled 99,966 after filtering and class caps. It assigned groups by a deterministic hash of the final feature vector. This keeps exact duplicates together, but it cannot separate all related sessions. The original CSV flow boundaries can also differ from those produced by the live monitor.

<details>
<summary>View the evaluation dashboard</summary>

![Held-out model evaluation and class metrics](docs/images/evaluation.png)

</details>

## Local API

The dashboard and API share the same analyzer. Use the API for a one-off JSON result without adding a report to SQLite.

| Route | Method | Purpose |
| --- | --- | --- |
| `/` | GET or POST | Open the dashboard, save an analysis or export a filtered PCAP |
| `/api/analyze/` | POST | Analyze a multipart file named `capture` |
| `/api/live/` | POST | Dashboard controls and status for the session |
| `/reports/<id>/` | GET | Reopen a saved report |
| `/reports/<id>/download/` | GET | Download the full JSON report |
| `/models/` | GET | Compare classifiers and inspect confusion matrices |

With the server running, open a second terminal in the repository root. This Python example uses the standard library to keep the CSRF cookie and submit the same form as the dashboard.

```python
import json
from http.cookiejar import CookieJar
from pathlib import Path
from urllib.request import HTTPCookieProcessor, Request, build_opener
from uuid import uuid4

base = "http://127.0.0.1:8000/"
cookies = CookieJar()
client = build_opener(HTTPCookieProcessor(cookies))
client.open(base).close()
token = next(c.value for c in cookies if c.name == "csrftoken")

boundary = uuid4().hex
capture = Path("captures/sample.pcap")
body = (
    f"--{boundary}\r\n"
    f'Content-Disposition: form-data; name="capture"; filename="{capture.name}"\r\n'
    "Content-Type: application/octet-stream\r\n\r\n"
).encode() + capture.read_bytes() + f"\r\n--{boundary}--\r\n".encode()

request = Request(base + "api/analyze/", data=body, headers={
    "Content-Type": f"multipart/form-data; boundary={boundary}",
    "X-CSRFToken": token,
})
with client.open(request) as response:
    result = json.load(response)
print(result["total_packets"], result["parsed_packets"], result["flow_count"])
```

Expected output is `86 85 26`. For bad input, inspect the JSON `error` field. A missing CSRF token can cause Django to reject a request before it reaches the analyzer.

## Troubleshooting

| Symptom | What to check |
| --- | --- |
| Only synthetic replay is available | Verify Npcap on Windows, an active IPv4 address and capture permissions. Refresh adapters after installation. |
| A video is playing but the dashboard shows HTTPS | Start monitoring before a fresh connection. A reused session may have already sent its handshake. |
| A label disappears during playback | Look for packets in the latest window. A player may buffer content in bursts. |
| Outlier count is blank | Check the flow count. Isolation Forest needs at least 20 flows. |
| Capture stops after switching tabs | The session expires after about 30 seconds without dashboard updates or 15 minutes of runtime. |
| A file is rejected | Check that it is classic Ethernet PCAP within both size limits. Renaming PCAPNG does not convert it. |
| A Windows upgrade still shows an encoding error | Stop the old server and run `python scripts/run_local.py` from this version to rebuild the JAR. |

## Scope and privacy

Keep the server on localhost. It has no user authentication. Inspect only traffic you are authorized to capture. The dashboard stores report metadata, including IPs, domains and filenames, in local SQLite. Keep exported captures and JSON reports private.

Offline input supports classic Ethernet PCAP up to 32 MiB and 100,000 frames. IPv6 and PCAPNG are unsupported. The engine can read visible HTTP Host and TLS server names, including supported QUIC Initial packets. Encrypted ClientHello, missing handshakes and fragmented QUIC data can limit identification. Application payloads remain encrypted.

Capture is opt-in and non-promiscuous. Live filtering accepts untagged IPv4 traffic involving the selected adapter. Save the buffer before clearing it. Exported files may contain plaintext, so keep real captures out of source control.

## Development

In a fresh Python environment, run the following from the project root.

```sh
python -m pip install -r requirements-test.txt
python scripts/build_engine.py
python -m unittest discover -s tests
python backend/manage.py test analyzer
```

For Java-only analysis after building, run `java -jar engine/target/dpi-engine.jar captures/sample.pcap`.

### Measure the engine

```sh
python scripts/benchmark.py captures/sample.pcap --runs 3
```

The script starts a fresh Java process per run. One Linux run with OpenJDK 21 and the 86-frame fixture produced these medians.

| Workers | Java analysis | Process wall time |
| ---: | ---: | ---: |
| 1 | 92.27 ms | 174.01 ms |
| 2 | 90.77 ms | 165.46 ms |
| 4 | 82.37 ms | 149.58 ms |

Wall time includes JVM startup and output handling. This tiny input is useful for a smoke test. To measure scaling, repeat the experiment on a larger authorized capture with many independent flows and record the hardware, JVM and run count.

### Retrain the classifier

Use a separate Python 3.12 environment and the eight-CSV archive from the [CICIDS2017 mirror](https://www.kaggle.com/datasets/chethuhn/network-intrusion-dataset). Back up the existing model and evaluation first because the script replaces both files.

```sh
python -m pip install -r requirements-train.txt
python scripts/train_ids.py path/to/network-intrusion-dataset.zip
```

Restart Django after training. The [analysis guide](docs/guide.md) covers data provenance and optional independent validation. The repository includes the trained model and recorded evaluation. Download the training dataset separately.

### Source map

| Path | Contents |
| --- | --- |
| [engine](engine/src/main/java/dpi/) | Packet parsing, flow tables, service identification and filtering |
| [backend](backend/analyzer/) | Django views, live capture, feature extraction and inference |
| [scripts](scripts/) | Setup, sample generation, benchmarks, training and validation |
| [models](models/) | XGBoost model and recorded evaluation |
| [tests](tests/) | Engine and integration tests |

## Acknowledgments

The project was inspired by [Packet_analyzer](https://github.com/perryvegehan/Packet_analyzer). Dataset credit goes to the [Canadian Institute for Cybersecurity](https://www.unb.ca/cic/datasets/ids-2017.html).
