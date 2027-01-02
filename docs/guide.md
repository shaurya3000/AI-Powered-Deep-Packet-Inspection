# Analysis guide

## Application evidence

| Evidence | Meaning |
|---|---|
| TLS (SNI) or HTTP (Host) | A visible hostname on this flow matched a service suffix. This does not identify a specific page, video or process. |
| Reassembled | The engine recovered request metadata from a bounded TCP prefix. It orders segments by sequence, tolerates identical retransmissions and stops on gaps or conflicting bytes. It examines up to 48 payload segments per direction, 32 KiB of contiguous data and 16 KiB of HTTP headers. This is not full TCP reconstruction. |
| Earlier hostname | Same bidirectional flow previously had a named service. Live memory is session-local, limited to 8,192 entries, and expires after 90 seconds of inactivity. New SYN or observed FIN/RST flags clear previous attribution. Reused tuples and missed packets can still cause errors. |
| DNS estimate | A matching plaintext UDP/53 IPv4 A query and reply associated one name with this client and server before the web flow. The resolver follows CNAMEs and caps TTL at 120 seconds. Ambiguous mappings stay generic. Missing lookups, cached responses, shared CDNs and encrypted DNS limit coverage. Estimates do not participate in export rules. |
| QUIC v1/v2 Initial | Public long-header checks and supported client Initial SNI decoding within a single Initial packet. UDP port 443 alone remains a hint. |
| Port hint | The service is unknown. The analyzer does not infer a website solely from traffic volume. |

DNS correlation runs in Django after the Java engine, on the first 4,096 eligible DNS datagrams per analysis. The standalone Java CLI performs TCP prefix reconstruction and QUIC Initial processing. A live session can retain metadata after raw frames leave the buffer. Exporting the remaining frames and analyzing them later may give fewer labels.

The live buffer selector offers 4, 8, 16 and 24 MiB. The 12,000-frame ceiling always applies. Larger buffers can reduce evictions at the cost of memory. They do not extend the 15-second analysis window. No external hostname queries are made.
## Supervised learning

Run **python scripts/run_local.py** in the extracted project folder. Open the printed local URL and choose **View model evaluation** for both confusion matrices and per-class precision, recall and F1. Run synthetic replay for rolling predictions, or upload captures/sample.pcap and expand **Why?** in the flow table. The demo files are synthetic, not validation data.

The bundled XGBoost model scores TCP and UDP flows in Django, its API and live windows. Random Forest is the offline baseline. The Java CLI supplies features only. Isolation Forest still flags within-capture anomalies independently. No prediction triggers a drop rule. The displayed top-class score is uncalibrated. The 25 largest scored flows include native XGBoost TreeSHAP explanations in JSON. The UI shows the three largest absolute effects. Each contribution shifts the winning class's raw margin from its base value. It is neither a percentage nor proof of causality.

| Model | Accuracy | Macro precision | Macro recall | Macro F1 |
|---|---:|---:|---:|---:|
| Random Forest | 0.9644 | 0.9655 | 0.9183 | 0.9363 |
| XGBoost | 0.9652 | 0.9650 | 0.9209 | 0.9375 |

These numbers describe a held-out sample from CICIDS2017. XGBoost identified 220 of 343 bot flows and misclassified 386 of 9,864 benign flows. Some attack families occur on specific days. Related sessions may occur on both sides of this split. Neither a new network nor a future day was tested. No accuracy claim applies to live captures. Review findings manually.

### Training and data provenance

Source: [CICIDS2017, Canadian Institute for Cybersecurity, University of New Brunswick](https://www.unb.ca/cic/datasets/ids-2017.html) via the [Kaggle CSV mirror](https://www.kaggle.com/datasets/chethuhn/network-intrusion-dataset). Credit Iman Sharafaldin, Arash Habibi Lashkari and Ali A. Ghorbani, Toward Generating a New Intrusion Detection Dataset and Intrusion Traffic Characterization, ICISSP 2018. No raw training data is bundled.

The script read 2,830,743 rows from eight CSVs. It retained 2,828,401 rows with supported labels and finite, nonnegative inputs. Class sampling with seed 42 caps benign at 50,000 and each other class at 12,000. FTP and SSH Patator map to Brute force. Four DoS variants map to DoS. Other labels outside the six displayed classes are excluded. This changes the class mix relative to deployment.

Of 99,966 sampled rows, 79,481 were used for training and 20,485 for evaluation. A deterministic hash of each final feature vector assigns one fifth of groups to testing. Exact duplicates cannot straddle this boundary. Duplicate rows within groups still influence the metrics. The 71,891 unique feature patterns exclude addresses, port numbers, timestamps, filenames and labels. XGBoost was chosen for portable model storage and native TreeSHAP. Its small F1 advantage alone does not establish superiority.

The Java engine records duration and maximum packet gap in microseconds, directional packet counts, payload totals and maximum payload sizes. The shared Python transformation derives mean payload, reverse packet fraction and packets per second with a 1 ms duration floor. Forward is the first observed direction. Truncation, reused five-tuples and 15-second live windows can differ from CICFlowMeter segmentation. Exact feature parity on the original PCAPs has not been tested.

For optional retraining use Python 3.12, the original eight-CSV ZIP from the linked mirror, and a separate environment. Running this overwrites the model and evaluation. Restart the dashboard afterwards.

    python -m pip install -r requirements-train.txt
    python scripts/train_ids.py path/to/network-intrusion-dataset.zip

See models/evaluation.json for versions, source archive SHA-256, labels, matrices and full metrics. models/ids.ubj is the inference model. The training script fits both models and saves only XGBoost for deployment.

## Live capture limits

- Only one monitoring session runs per local server process. No monitor starts automatically. Adapter discovery runs separately. Non-promiscuous capture accepts untagged Ethernet IPv4 frames involving an address of the selected adapter. No traffic is modified or blocked. Re-select the adapter after an address change. On other systems, Scapy needs an available capture backend and permission to open the device.
- Dashboard status refreshes once per second via Django HTTP requests. Rates use the last second of observed frame bytes. The Java engine processes a rolling window of up to 15 seconds with about two seconds between analysis runs. Flow counts are observed tuples, not confirmed open connections. Isolation Forest needs at least 20 flows. Sampling and packet loss can affect these figures.
- The buffer holds at most 12,000 frames or the selected capacity (default 8 MiB), including record headers. Older frames are evicted. The dashboard counts evictions, not driver drops. Temporary PCAP snapshots are used while Java runs. The live panel does not store captures or reports in SQLite. Exported files can contain sensitive plaintext and should stay private.
- Monitoring stops after 15 minutes or about 30 seconds without dashboard updates. Browser background throttling can trigger this timeout. Save before replacing a session or closing the tab. The stopped buffer expires after roughly five minutes. Clear removes the current session. Stop the server with Ctrl+C.

## Offline application filtering

Upload **captures/applications.pcap** and type **YouTube** under **Exclude applications**. Analyze to see six packets, four selected and two excluded. Reselect the file and re-enter the rule to export. All examples use synthetic requests and documentation IPs.

    java -jar engine/target/dpi-engine.jar captures/applications.pcap output.pcap --block-app YouTube --block-app Facebook --lbs 2 --fps 4
    java -jar engine/target/dpi-engine.jar captures/applications.pcap --app GitHub

- Keep filters combine with AND. Use **--app** for one case-insensitive service name or exact application label. Repeat **--block-app**, **--block-ip** (either endpoint) or **--block-domain** (case-insensitive substring). Any exclusion wins. A fragment like book matches facebook.com and bookstore.test. The existing --domain keep filter still matches exact domains and subdomains.
- Exclusions apply to the entire bidirectional flow, including earlier packets. JSON reports all flows and counts exclusions independently of keep filters. Only selected frames enter the exported PCAP. No live traffic is affected.
- HTTP/1.0 and 1.1 headers are inspected within a 16 KiB prefix. HTTP Host and TLS SNI use domain suffix boundaries to infer 19 service names in Applications.java. DNS queries do not assign apps to unrelated flows. Shared hosting, spoofed names and multiple names on a connection can make labels ambiguous. Multiple services on one flow appear together in the application totals.
- **--lbs** sets 1–16 dispatchers. **--fps** or **--threads** sets 1–32 flow workers total. Dispatchers decode contiguous ranges, then route by a symmetric five-tuple hash. Workers own distinct flow tables. Bounded queues and barriers every 2,048 frames maintain order. A separate writer exports in capture order. Input is still held in memory.
- JSON adds per-dispatcher frame counts, worker packet counts, application totals and block rules. The API accepts app, block_app, block_ip, block_domain, lbs and fps. Separate multiple exclusions with commas.

## API

`POST /api/analyze/` accepts multipart form fields `capture` (required), `ip`, `domain`, `protocol` (optional). It returns JSON without creating a persistent report. For CSRF protection, obtain the `csrftoken` cookie from a GET of `/`, and send it back as a cookie and `X-CSRFToken` header. The normal dashboard does this automatically through form tokens. The API is intended for local use only.

## Independent validation

After installing the training requirements, run the following from the project root with independently sourced, labeled flows. Use a separate calibration file, or omit that option to evaluate raw scores.

    python scripts/validate_external.py independent.csv --calibration separate_calibration.csv

Match the eight input columns, units and direction conventions in the script. Use Benign or Attack for Label. The script evaluates binary attack detection. Its optional isotonic calibration stays offline. The bundled dashboard uses uncalibrated scores and a heuristic review threshold of 0.90. No independent dataset is included.

## Optional traffic model

Header detection works immediately. No trained VPN classifier is bundled. The existing CICIDS2017 threat results do not measure VPN detection. Use only local, authorized captures with independent ground truth. For example, record separate controlled sessions for video or voice and verify which outer flow carried that activity. Leave mixed or uncertain traffic unlabeled.

Download each analyzed report as JSON and create a CSV beside the files with columns `report,key,label,split,session`. Copy each key exactly from the report. Example rows illustrate the format only.

```csv
report,key,label,split,session
one.json,UDP 192.0.2.1:50001 <-> 203.0.113.1:29310,vpn/video,train,s1
two.json,TCP 192.0.2.1:50110 <-> 203.0.113.2:443,direct,train,s2
```

Add independent test sessions with every class and many examples per class. Use `direct` and `vpn` for binary training or `direct` and specific classes like `vpn/video` and `vpn/voice`. Keep sessions, duplicate traffic and related devices separate across splits. Assign each session to either `train` or `test`. Only TCP/UDP flows with five or more packets and positive duration qualify.

Run `python scripts/train_tunnel.py path/to/labels.csv` from the project root. This replaces the optional local weights in `models/tunnel-local.json`. The script fits standardized logistic regression to 11 log-transformed duration, gap, packet count, direction, payload size and rate features. It prints per-class precision, recall and F1 on your test sessions. Review the metrics on independent networks before relying on the estimates. Remove the local weights to disable inference.

New analyses show the experimental score in flow details. The score sums the weights assigned to VPN classes. A category is shown only if its model score reaches 0.8. These scores are uncalibrated. They cannot establish the identity of a hidden application and never change packet labels or exports. Historical reports retain their original results.

Header references include [WireGuard](https://www.wireguard.com/protocol/), [OpenVPN](https://community.openvpn.net/Archived/SecurityOverview), [IKEv2](https://www.rfc-editor.org/rfc/rfc7296) and [UDP encapsulation of ESP](https://www.rfc-editor.org/rfc/rfc3948).
